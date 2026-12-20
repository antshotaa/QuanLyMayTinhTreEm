from datetime import datetime, timezone
import json
from typing import Literal
from fastapi import APIRouter, Depends, HTTPException, Request, WebSocket, WebSocketDisconnect, status
from pydantic import BaseModel, Field

from server.auth import (
    LoginRequest,
    create_token,
    get_current_agent,
    get_current_parent,
    login,
    refresh_agent_tokens,
    register,
    verify_token,
)
from server.database import get_connection
from server.enroll import (
    EnrollRequest,
    EnrollResponse,
    PairingCodeResponse,
    create_pairing_code,
    enroll,
)
from server.events import Event, process_event
from server.policy import PolicyPayload, PolicyResponse, get_policy, save_policy

router = APIRouter()


class AgentConnectionManager:
    """Track active WebSocket connections keyed by device_id for low-latency commands."""

    def __init__(self):
        self._connections: dict[str, WebSocket] = {}

    async def connect(self, device_id: str, websocket: WebSocket):
        await websocket.accept()
        self._connections[device_id] = websocket

    def disconnect(self, device_id: str, websocket: WebSocket):
        if self._connections.get(device_id) is websocket:
            self._connections.pop(device_id, None)

    async def send_command(self, device_id: str, message: dict) -> bool:
        ws = self._connections.get(device_id)
        if ws is None:
            return False
        try:
            await ws.send_json(message)
            return True
        except Exception:
            self._connections.pop(device_id, None)
            return False


ws_manager = AgentConnectionManager()


class EventBatchResponse(BaseModel):
    accepted: int
    status: str = "ok"


def check_device_owner(device_id: str, user_id: int) -> str:
    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT d.child_id
            FROM devices d
            JOIN children c ON d.child_id = c.child_id
            WHERE d.device_id = ?
              AND c.parent_id = ?
            """,
            (device_id, user_id),
        ).fetchone()

    if row is None:
        raise HTTPException(
            status_code=403,
            detail="You do not own this device",
        )
    return row["child_id"]


def record_audit_log(
    actor_id: int,
    actor_role: str,
    action: str,
    target_id: str,
    ip_address: str = "",
    old_value: str = "",
    new_value: str = "",
):
    now_iso = datetime.now(timezone.utc).isoformat()
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO audit_logs (
                actor_id, actor_role, action, target_id,
                ip_address, old_value, new_value, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (actor_id, actor_role, action, target_id, ip_address, old_value, new_value, now_iso),
        )


@router.post(
    "/events/",
    response_model=EventBatchResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def receive_events(
    events: list[Event],
    current_agent: dict = Depends(get_current_agent),
) -> EventBatchResponse:
    for event in events:
        if event.device_id != current_agent["device_id"]:
            raise HTTPException(403, "Invalid device")
        child_id = check_device_owner(event.device_id, current_agent["user_id"])
        if child_id != event.child_id:
            raise HTTPException(403, "Invalid child for device")
    for event in events:
        process_event(event)

    return EventBatchResponse(accepted=len(events))


@router.get("/stats/daily")
async def get_daily_stats(
    device_id: str,
    stat_date: str,
    current_user: int = Depends(get_current_parent),
):
    check_device_owner(device_id, current_user)
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM daily_stats WHERE device_id = ? AND stat_date = ?",
            (device_id, stat_date),
        ).fetchall()

    return [dict(r) for r in rows]


class AuthResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


@router.post("/auth", response_model=AuthResponse)
async def authentication(request: LoginRequest) -> AuthResponse:
    user_id = login(request)
    if user_id is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )
    token = create_token(user_id)
    return AuthResponse(access_token=token)


class RefreshRequest(BaseModel):
    refresh_token: str


@router.post("/auth/refresh", response_model=EnrollResponse)
async def refresh_tokens(request: RefreshRequest):
    refreshed = refresh_agent_tokens(request.refresh_token)
    if refreshed is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired refresh token",
        )
    return EnrollResponse(
        device_id=refreshed["device_id"],
        access_token=refreshed["access_token"],
        refresh_token=refreshed["refresh_token"],
        status="refreshed",
    )


class RegisterResponse(BaseModel):
    status: str = "created"


@router.post(
    "/auth/register",
    response_model=RegisterResponse,
    status_code=status.HTTP_201_CREATED,
)
async def register_user(request: LoginRequest) -> RegisterResponse:
    if not register(request):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username already exists",
        )
    return RegisterResponse()


class CreateChildRequest(BaseModel):
    child_id: str


@router.post("/children", status_code=status.HTTP_201_CREATED)
async def create_child(
    request: CreateChildRequest,
    current_user: int = Depends(get_current_parent),
):
    child_id = request.child_id.strip()
    if not child_id:
        raise HTTPException(status_code=400, detail="child_id cannot be empty")
    with get_connection() as conn:
        existing = conn.execute(
            "SELECT child_id FROM children WHERE child_id = ?",
            (child_id,),
        ).fetchone()
        if existing is not None:
            raise HTTPException(status_code=409, detail="Child ID already exists")
        conn.execute(
            "INSERT INTO children (child_id, parent_id) VALUES (?, ?)",
            (child_id, current_user),
        )
    return {"child_id": child_id, "parent_id": current_user}


@router.post(
    "/children/{child_id}/pairing-code",
    response_model=PairingCodeResponse,
    status_code=status.HTTP_201_CREATED,
)
async def generate_pairing_code(
    child_id: str,
    current_user: int = Depends(get_current_parent),
) -> PairingCodeResponse:
    result = create_pairing_code(parent_id=current_user, child_id=child_id)
    if result is None:
        raise HTTPException(status_code=404, detail="Child not found")
    return result


@router.post(
    "/enroll",
    response_model=EnrollResponse,
    status_code=status.HTTP_201_CREATED,
)
async def enroll_device(request: EnrollRequest) -> EnrollResponse:
    return enroll(request)


@router.put("/policy/{device_id}", response_model=PolicyResponse)
async def update_policy(
    device_id: str,
    policy: PolicyPayload,
    request: Request,
    current_user: int = Depends(get_current_parent),
) -> PolicyResponse:
    check_device_owner(device_id, current_user)
    old_policy = get_policy(device_id)
    saved = save_policy(device_id, policy)
    client_ip = request.client.host if request.client else ""
    record_audit_log(
        actor_id=current_user,
        actor_role="parent",
        action="policy_update",
        target_id=device_id,
        ip_address=client_ip,
        old_value=old_policy.model_dump_json() if old_policy else "",
        new_value=saved.model_dump_json(),
    )
    return saved


@router.get("/policy/{device_id}", response_model=PolicyResponse)
async def read_policy(
    device_id: str,
    current_user: int = Depends(get_current_parent),
) -> PolicyResponse:
    check_device_owner(device_id, current_user)
    policy = get_policy(device_id)
    if policy is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Policy not found for device",
        )
    return policy


@router.get("/agent/policy", response_model=PolicyResponse)
async def read_agent_policy(
    current_agent: dict = Depends(get_current_agent),
) -> PolicyResponse:
    device_id = current_agent["device_id"]
    policy = get_policy(device_id)
    if policy is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Policy not found for device",
        )
    return policy


class HeartbeatRequest(BaseModel):
    status: str = "active"
    quota_used_sec: int = 0
    policy_version: int = 0
    client_time: datetime | None = None


class HeartbeatCommand(BaseModel):
    id: int
    command: str
    payload: dict
    created_at: str


class HeartbeatResponse(BaseModel):
    child_id: str = ""
    server_time: str
    clock_skew_sec: int
    policy_version: int
    policy_outdated: bool
    commands: list[HeartbeatCommand]


@router.post("/heartbeat", response_model=HeartbeatResponse)
async def agent_heartbeat(
    request: HeartbeatRequest,
    current_agent: dict = Depends(get_current_agent),
) -> HeartbeatResponse:
    device_id = current_agent["device_id"]
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()

    if request.client_time is not None:
        client_dt = request.client_time
        if client_dt.tzinfo is None:
            client_dt = client_dt.replace(tzinfo=timezone.utc)
        skew_sec = int((client_dt - now).total_seconds())
        client_iso = client_dt.isoformat()
    else:
        skew_sec = 0
        client_iso = now_iso

    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO device_heartbeats (
                device_id, status, quota_used_sec, policy_version,
                client_time, server_time, clock_skew_sec, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(device_id) DO UPDATE SET
                status = excluded.status,
                quota_used_sec = excluded.quota_used_sec,
                policy_version = excluded.policy_version,
                client_time = excluded.client_time,
                server_time = excluded.server_time,
                clock_skew_sec = excluded.clock_skew_sec,
                updated_at = excluded.updated_at
            """,
            (
                device_id,
                request.status,
                max(0, request.quota_used_sec),
                request.policy_version,
                client_iso,
                now_iso,
                skew_sec,
                now_iso,
            ),
        )
        device_row = conn.execute(
            "SELECT child_id FROM devices WHERE device_id = ?",
            (device_id,),
        ).fetchone()
        child_id = device_row["child_id"] if device_row else ""

        policy_row = conn.execute(
            "SELECT policy_version FROM policy WHERE device_id = ?",
            (device_id,),
        ).fetchone()
        latest_version = policy_row["policy_version"] if policy_row else 1

        pending_rows = conn.execute(
            """
            SELECT id, command, payload, created_at
            FROM device_commands
            WHERE device_id = ? AND acked_at IS NULL
            ORDER BY id ASC
            """,
            (device_id,),
        ).fetchall()
        conn.execute(
            """
            UPDATE device_commands
            SET delivered_at = COALESCE(delivered_at, ?)
            WHERE device_id = ? AND acked_at IS NULL
            """,
            (now_iso, device_id),
        )

    commands = [
        HeartbeatCommand(
            id=row["id"],
            command=row["command"],
            payload=json.loads(row["payload"]),
            created_at=row["created_at"],
        )
        for row in pending_rows
    ]
    return HeartbeatResponse(
        child_id=child_id,
        server_time=now_iso,
        clock_skew_sec=skew_sec,
        policy_version=latest_version,
        policy_outdated=(request.policy_version < latest_version),
        commands=commands,
    )


class CommandRequest(BaseModel):
    command: Literal["lock", "unlock", "add_time"]
    minutes: int = Field(default=15, ge=1, le=240)
    reason: str = ""


class CommandResponse(BaseModel):
    id: int
    device_id: str
    command: str
    delivered_realtime: bool


@router.post(
    "/commands/{device_id}",
    response_model=CommandResponse,
    status_code=status.HTTP_201_CREATED,
)
async def send_emergency_command(
    device_id: str,
    body: CommandRequest,
    request: Request,
    current_user: int = Depends(get_current_parent),
) -> CommandResponse:
    check_device_owner(device_id, current_user)
    now_iso = datetime.now(timezone.utc).isoformat()
    payload = {
        "minutes": body.minutes if body.command == "add_time" else 0,
        "reason": body.reason,
    }
    with get_connection() as conn:
        cur = conn.execute(
            """
            INSERT INTO device_commands (device_id, command, payload, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (device_id, body.command, json.dumps(payload), now_iso),
        )
        cmd_id = cur.lastrowid

    client_ip = request.client.host if request.client else ""
    record_audit_log(
        actor_id=current_user,
        actor_role="parent",
        action=f"command_{body.command}",
        target_id=device_id,
        ip_address=client_ip,
        new_value=json.dumps(payload),
    )

    ws_message = {
        "id": cmd_id,
        "command": body.command,
        "payload": payload,
        "created_at": now_iso,
    }
    delivered_realtime = await ws_manager.send_command(device_id, ws_message)
    if delivered_realtime:
        with get_connection() as conn:
            conn.execute(
                "UPDATE device_commands SET delivered_at = ? WHERE id = ?",
                (now_iso, cmd_id),
            )

    return CommandResponse(
        id=cmd_id,
        device_id=device_id,
        command=body.command,
        delivered_realtime=delivered_realtime,
    )


@router.get("/audit")
async def read_audit_logs(
    device_id: str | None = None,
    limit: int = 50,
    current_user: int = Depends(get_current_parent),
):
    safe_limit = max(1, min(limit, 200))
    if device_id is not None:
        check_device_owner(device_id, current_user)
        with get_connection() as conn:
            rows = conn.execute(
                """
                SELECT * FROM audit_logs
                WHERE target_id = ?
                ORDER BY id DESC
                LIMIT ?
                """,
                (device_id, safe_limit),
            ).fetchall()
    else:
        with get_connection() as conn:
            rows = conn.execute(
                """
                SELECT * FROM audit_logs
                WHERE actor_id = ?
                ORDER BY id DESC
                LIMIT ?
                """,
                (current_user, safe_limit),
            ).fetchall()
    return [dict(r) for r in rows]


@router.websocket("/ws/agent")
async def agent_websocket(websocket: WebSocket):
    token = websocket.query_params.get("token")
    if not token:
        auth_header = websocket.headers.get("authorization", "")
        if auth_header.lower().startswith("bearer "):
            token = auth_header[7:].strip()

    payload = verify_token(token, "agent_access") if token else None
    if payload is None or not payload.get("device_id"):
        await websocket.close(code=1008)
        return

    device_id = payload["device_id"]
    await ws_manager.connect(device_id, websocket)
    try:
        # Flush any queued unacked commands immediately upon connect
        now_iso = datetime.now(timezone.utc).isoformat()
        with get_connection() as conn:
            pending = conn.execute(
                """
                SELECT id, command, payload, created_at
                FROM device_commands
                WHERE device_id = ? AND acked_at IS NULL
                ORDER BY id ASC
                """,
                (device_id,),
            ).fetchall()
            conn.execute(
                """
                UPDATE device_commands
                SET delivered_at = COALESCE(delivered_at, ?)
                WHERE device_id = ? AND acked_at IS NULL
                """,
                (now_iso, device_id),
            )
        for row in pending:
            await websocket.send_json(
                {
                    "id": row["id"],
                    "command": row["command"],
                    "payload": json.loads(row["payload"]),
                    "created_at": row["created_at"],
                }
            )

        while True:
            msg = await websocket.receive_json()
            if isinstance(msg, dict) and msg.get("type") == "ack" and msg.get("command_id"):
                ack_iso = datetime.now(timezone.utc).isoformat()
                with get_connection() as conn:
                    conn.execute(
                        """
                        UPDATE device_commands
                        SET acked_at = ?
                        WHERE id = ? AND device_id = ?
                        """,
                        (ack_iso, int(msg["command_id"]), device_id),
                    )
    except WebSocketDisconnect:
        ws_manager.disconnect(device_id, websocket)
    except Exception:
        ws_manager.disconnect(device_id, websocket)
