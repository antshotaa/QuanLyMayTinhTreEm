from collections import defaultdict, deque
import csv
from datetime import datetime, timedelta, timezone
import io
import json
import secrets
import time
from typing import Literal
from fastapi import APIRouter, Depends, HTTPException, Request, Response, WebSocket, WebSocketDisconnect, status
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field
import ipaddress
import re
import uuid
from urllib.parse import urlsplit

from server.auth import (
    CSRF_COOKIE_NAME,
    LoginRequest,
    SESSION_COOKIE_NAME,
    create_token,
    get_current_agent,
    get_current_parent,
    get_current_viewer,
    get_user_record,
    login,
    refresh_agent_tokens,
    register,
    revoke_token,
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
from agent.network.domain_classifier import DomainClassifier

router = APIRouter()


class SimpleIPRateLimiter:
    """In-memory sliding-window IP rate limiter for auth and write endpoints (F5)."""

    def __init__(self, max_requests: int = 30, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str):
        now = time.monotonic()
        bucket = self._hits[key]
        while bucket and now - bucket[0] > self.window_seconds:
            bucket.popleft()
        if len(bucket) >= self.max_requests:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many requests from this IP, please try again later",
            )
        bucket.append(now)

    def reset(self):
        self._hits.clear()


auth_rate_limiter = SimpleIPRateLimiter(max_requests=30, window_seconds=60)
# Browser Test polls control state periodically; keep this separate from write/auth limits.
browser_control_rate_limiter = SimpleIPRateLimiter(max_requests=120, window_seconds=60)
browser_test_domain_classifier = DomainClassifier()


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
    duplicates_skipped: int = 0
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


def check_device_viewer(device_id: str, viewer: dict) -> str:
    role = viewer.get("role")
    if role == "child-view":
        linked_child = viewer.get("linked_child_id")
        if not linked_child:
            raise HTTPException(
                403,
                "No child profile linked to this account"
            )
        with get_connection() as conn:
            row = conn.execute(
                """
                SELECT child_id
                FROM devices
                WHERE device_id = ? AND child_id = ?
                """,
                (device_id, linked_child),
            ).fetchone()
        if row is None:
            raise HTTPException(
                403,
                "You cannot view this device"
            )
        return row["child_id"]
    if role == "admin":
        raise HTTPException(
            403,
            "Admin cannot access family data through this endpoint"
        )
    if role == "parent":
        return check_device_owner(device_id, viewer["user_id"])

    raise HTTPException(403, "Insufficient permissions")


def _json_safe_audit_value(value):
    """Normalize legacy SQLite BLOB values before returning audit rows as JSON.

    Older databases may contain bytes in TEXT columns (for example old_value or
    new_value). FastAPI's default bytes encoder assumes UTF-8 and raises
    UnicodeDecodeError for legacy Windows-1252 data. Preserve valid UTF-8 and
    decode legacy bytes with Windows-1252 as a compatibility fallback.
    """
    if isinstance(value, bytes):
        try:
            return value.decode("utf-8")
        except UnicodeDecodeError:
            return value.decode("cp1252", errors="replace")
    return value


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

    accepted = 0
    skipped = 0
    for event in events:
        if process_event(event):
            accepted += 1
        else:
            skipped += 1

    return EventBatchResponse(accepted=accepted, duplicates_skipped=skipped)

class BrowserTestVisitRequest(BaseModel):
    domain: str = Field(min_length=1, max_length=300)
    duration_sec: int = Field(default=0, ge=0, le=21600)


class BrowserTestBlockedRequest(BaseModel):
    domain: str = Field(min_length=1, max_length=300)


class BrowserTestCheckRequest(BaseModel):
    domain: str = Field(min_length=1, max_length=300)


def normalize_browser_test_domain(value: str) -> str:
    raw = value.strip()
    candidate = raw if "://" in raw else f"https://{raw}"
    parsed = urlsplit(candidate)

    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise HTTPException(400, "Website không hợp lệ")

    try:
        _ = parsed.port
    except ValueError as exc:
        raise HTTPException(400, "Cổng website không hợp lệ") from exc

    if parsed.username or parsed.password:
        raise HTTPException(400, "Không nhập thông tin đăng nhập trong URL")

    try:
        hostname = (
            parsed.hostname.rstrip(".")
            .encode("idna")
            .decode("ascii")
            .lower()
        )
    except UnicodeError as exc:
        raise HTTPException(400, "Tên miền không hợp lệ") from exc

    if len(hostname) > 253:
        raise HTTPException(400, "Tên miền quá dài")

    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        labels = hostname.split(".")
        pattern = re.compile(
            r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
        )

        if not labels or any(not pattern.fullmatch(x) for x in labels):
            raise HTTPException(400, "Tên miền không hợp lệ")

    return hostname


def normalize_policy_domain(value: str) -> str | None:
    """Normalize a policy entry such as facebook.com or *.facebook.com."""
    raw = str(value or "").strip().lower()
    if not raw:
        return None
    if raw.startswith("*."):
        raw = raw[2:]
    candidate = raw if "://" in raw else f"https://{raw}"
    try:
        parsed = urlsplit(candidate)
        hostname = parsed.hostname
        if not hostname:
            return None
        return hostname.rstrip(".").encode("idna").decode("ascii").lower()
    except (ValueError, UnicodeError):
        return None


def browser_test_domain_is_blocked(
    domain: str,
    blocked_domains: list[str],
    allowed_domains: list[str] | None = None,
    blocked_categories: list[str] | None = None,
) -> bool:
    """Use the same explicit-domain and default age-category rules as the Agent."""
    host = domain.lower().rstrip(".")
    if host == "edu.vn" or host.endswith(".edu.vn"):
        return False
    always_allowed = {
        "localhost",
        "111.gov.vn",
        "tongdai111.vn",
        "moet.gov.vn",
    }
    if any(host == allowed or host.endswith(f".{allowed}") for allowed in always_allowed):
        return False

    def longest_match(entries: list[str]) -> int:
        rules = (normalize_policy_domain(entry) for entry in entries)
        return max(
            (len(r) for r in rules if r and (host == r or host.endswith(f".{r}"))),
            default=0,
        )

    blocked_len = longest_match(blocked_domains)
    if longest_match(allowed_domains or []) > blocked_len:
        return False
    if blocked_len:
        return True

    # Same fallback as the Agent: None means the age 6-11 default categories.
    categories = (
        browser_test_domain_classifier.default_age_6_11_blocked
        if blocked_categories is None
        else set(blocked_categories)
    )
    return browser_test_domain_classifier.classify(host) in categories


def get_browser_test_device_and_policy(child_id: str):
    with get_connection() as conn:
        device = conn.execute(
            """
            SELECT device_id
            FROM devices
            WHERE child_id = ?
            ORDER BY device_id
            LIMIT 1
            """,
            (child_id,),
        ).fetchone()

    if device is None:
        raise HTTPException(409, "Hồ sơ trẻ chưa có thiết bị ghép đôi.")

    policy = get_policy(device["device_id"])
    if policy is None:
        raise HTTPException(404, "Thiết bị chưa có chính sách quản lý.")
    return device["device_id"], policy


def get_browser_test_child(viewer: dict) -> str:
    if viewer.get("role") != "child-view":
        raise HTTPException(403, "Chế độ thử trình duyệt chỉ dành cho tài khoản trẻ")
    child_id = viewer.get("linked_child_id")
    if not child_id:
        raise HTTPException(403, "Tài khoản trẻ chưa được liên kết hồ sơ")
    return child_id


@router.get("/browser-test/policy")
async def read_browser_test_policy(
    request: Request,
    viewer: dict = Depends(get_current_viewer),
):
    child_id = get_browser_test_child(viewer)
    client_ip = request.client.host if request.client else "unknown"
    auth_rate_limiter.check(f"browser-test-policy:{client_ip}")
    device_id, policy = get_browser_test_device_and_policy(child_id)
    return {
        "device_id": device_id,
        "policy_version": policy.policy_version,
        "blocked_domains": policy.blocked_domains,
    }


@router.get("/browser-test/control-state")
async def read_browser_test_control_state(
    request: Request,
    viewer: dict = Depends(get_current_viewer),
):
    """Return the latest parent lock command for the authenticated Browser Test child.

    This is a browser-only simulation. Real Windows enforcement is performed by the Agent.
    """
    child_id = get_browser_test_child(viewer)
    client_ip = request.client.host if request.client else "unknown"
    browser_control_rate_limiter.check(f"browser-control:{client_ip}:{child_id}")

    device_id, _policy = get_browser_test_device_and_policy(child_id)
    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT id, command, payload, created_at
            FROM device_commands
            WHERE device_id = ?
              AND command IN ('lock', 'unlock', 'add_time')
            ORDER BY id DESC
            LIMIT 1
            """,
            (device_id,),
        ).fetchone()

    if row is None:
        return {
            "device_id": device_id,
            "locked": False,
            "command_id": 0,
            "command": None,
            "reason": "",
            "updated_at": None,
            "mode": "browser-test-simulation",
        }

    try:
        payload = json.loads(row["payload"] or "{}")
    except (TypeError, json.JSONDecodeError):
        payload = {}

    command = row["command"]
    return {
        "device_id": device_id,
        "locked": command == "lock",
        "command_id": int(row["id"]),
        "command": command,
        "reason": str(payload.get("reason") or "Phụ huynh đã khóa chế độ thử trình duyệt."),
        "minutes": int(payload.get("minutes") or 0),
        "updated_at": row["created_at"],
        "mode": "browser-test-simulation",
    }


@router.post("/browser-test/check")
async def check_browser_test_domain(
    body: BrowserTestCheckRequest,
    request: Request,
    viewer: dict = Depends(get_current_viewer),
):
    """Check current policy before navigation; record denied attempts."""
    child_id = get_browser_test_child(viewer)
    client_ip = request.client.host if request.client else "unknown"
    auth_rate_limiter.check(f"browser-test-check:{client_ip}")

    domain = normalize_browser_test_domain(body.domain)
    device_id, policy = get_browser_test_device_and_policy(child_id)
    blocked = browser_test_domain_is_blocked(
        domain, policy.blocked_domains, policy.allowed_domains,
        policy.blocked_categories,
    )
    if blocked:
        event = Event(
            ts=datetime.now(timezone.utc),
            device_id=device_id,
            child_id=child_id,
            type="blocked_domain",
            subject=domain,
            duration_sec=0,
            policy_id=f"v{policy.policy_version}",
            event_id=f"browser-test-blocked-{uuid.uuid4().hex}",
        )
        process_event(event)

    return {
        "blocked": blocked,
        "domain": domain,
        "policy_version": policy.policy_version,
    }


@router.post(
    "/browser-test/visit",
    response_model=EventBatchResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def record_browser_test_visit(
    body: BrowserTestVisitRequest,
    request: Request,
    viewer: dict = Depends(get_current_viewer),
) -> EventBatchResponse:
    child_id = get_browser_test_child(viewer)
    client_ip = request.client.host if request.client else "unknown"
    auth_rate_limiter.check(f"browser-test:{client_ip}")

    domain = normalize_browser_test_domain(body.domain)
    device_id, policy = get_browser_test_device_and_policy(child_id)
    if browser_test_domain_is_blocked(
        domain, policy.blocked_domains, policy.allowed_domains,
        policy.blocked_categories,
    ):
        raise HTTPException(
            status_code=403,
            detail="Website này đang bị phụ huynh chặn; không thể ghi nhận là lượt truy cập được phép.",
        )

    event = Event(
        ts=datetime.now(timezone.utc),
        device_id=device_id,
        child_id=child_id,
        type="domain_query",
        subject=domain,
        duration_sec=body.duration_sec,
        policy_id=f"v{policy.policy_version}",
        event_id=f"browser-test-{uuid.uuid4().hex}",
    )
    accepted = process_event(event)
    return EventBatchResponse(
        accepted=1 if accepted else 0,
        duplicates_skipped=0 if accepted else 1,
    )


@router.post(
    "/browser-test/blocked",
    response_model=EventBatchResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def record_browser_test_blocked(
    body: BrowserTestBlockedRequest,
    request: Request,
    viewer: dict = Depends(get_current_viewer),
) -> EventBatchResponse:
    child_id = get_browser_test_child(viewer)
    client_ip = request.client.host if request.client else "unknown"
    auth_rate_limiter.check(f"browser-test-blocked:{client_ip}")

    domain = normalize_browser_test_domain(body.domain)
    device_id, policy = get_browser_test_device_and_policy(child_id)
    if not browser_test_domain_is_blocked(
        domain, policy.blocked_domains, policy.allowed_domains,
        policy.blocked_categories,
    ):
        raise HTTPException(400, "Tên miền này không nằm trong danh sách bị chặn.")

    event = Event(
        ts=datetime.now(timezone.utc),
        device_id=device_id,
        child_id=child_id,
        type="blocked_domain",
        subject=domain,
        duration_sec=0,
        policy_id=f"v{policy.policy_version}",
        event_id=f"browser-test-blocked-{uuid.uuid4().hex}",
    )
    accepted = process_event(event)
    return EventBatchResponse(
        accepted=1 if accepted else 0,
        duplicates_skipped=0 if accepted else 1,
    )

@router.get("/stats/daily")
async def get_daily_stats(
    device_id: str,
    stat_date: str,
    viewer: dict = Depends(get_current_viewer),
):
    check_device_viewer(device_id, viewer)
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM daily_stats WHERE device_id = ? AND stat_date = ?",
            (device_id, stat_date),
        ).fetchall()

    return [dict(r) for r in rows]


class AuthResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    username: str = ""
    role: str = "parent"
    linked_child_id: str | None = None


@router.post("/auth", response_model=AuthResponse)
async def authentication(
    body: LoginRequest,
    request: Request,
    response: Response,
) -> AuthResponse:
    client_ip = request.client.host if request.client else "unknown"
    auth_rate_limiter.check(f"auth:{client_ip}")

    user_id = login(body)
    if user_id is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password (or account temporarily locked)",
        )
    token = create_token(user_id, lifetime=timedelta(hours=12))
    user = get_user_record(user_id) or {"username": body.username, "role": "parent", "linked_child_id": None}

    is_https = request.url.scheme == "https"
    csrf_token = secrets.token_urlsafe(24)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        secure=is_https,
        samesite="lax",
        max_age=12 * 3600,
        path="/",
    )
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_token,
        httponly=False,
        secure=is_https,
        samesite="lax",
        max_age=12 * 3600,
        path="/",
    )
    return AuthResponse(
        access_token=token,
        username=user["username"],
        role=user["role"],
        linked_child_id=user["linked_child_id"],
    )


@router.get("/auth/me")
async def get_current_session(viewer: dict = Depends(get_current_viewer)):
    return {
        "username": viewer["username"],
        "role": viewer["role"],
        "linked_child_id": viewer["linked_child_id"],
    }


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
async def register_user(body: LoginRequest, request: Request) -> RegisterResponse:
    client_ip = request.client.host if request.client else "unknown"
    auth_rate_limiter.check(f"reg:{client_ip}")
    if len(body.password) < 10:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password must be at least 10 characters",
        )
    if not register(body):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username already exists",
        )
    return RegisterResponse()


@router.post("/auth/logout")
async def logout(
    request: Request,
    response: Response,
    viewer: dict = Depends(get_current_viewer),
):
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        revoke_token(auth_header[7:].strip())
    cookie_token = request.cookies.get(SESSION_COOKIE_NAME)
    if cookie_token:
        revoke_token(cookie_token)
    response.delete_cookie(SESSION_COOKIE_NAME, path="/")
    response.delete_cookie(CSRF_COOKIE_NAME, path="/")
    return {"status": "logged_out"}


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


@router.post("/children/{child_id}/viewer-account", status_code=status.HTTP_201_CREATED)
async def create_child_viewer_account(
    child_id: str,
    body: LoginRequest,
    current_user: int = Depends(get_current_parent),
):
    with get_connection() as conn:
        child = conn.execute(
            "SELECT child_id FROM children WHERE child_id = ? AND parent_id = ?",
            (child_id, current_user),
        ).fetchone()
    if child is None:
        raise HTTPException(status_code=404, detail="Child not found")
    if len(body.password) < 10:
        raise HTTPException(status_code=400, detail="Password must be at least 10 characters")
    if not register(body, role="child-view", linked_child_id=child_id):
        raise HTTPException(status_code=409, detail="Username already exists")
    return {"username": body.username, "role": "child-view", "linked_child_id": child_id}


@router.get("/children")
async def list_children(viewer: dict = Depends(get_current_viewer)):
    with get_connection() as conn:
        if viewer["role"] == "admin":
            raise HTTPException(403,"Admin cannot access family child lists")
        if viewer["role"] == "child-view":
            linked = viewer.get("linked_child_id")
            if not linked:
                return {"children": [], "devices": [], "role": "child-view"}
            devices = conn.execute(
                """
                SELECT d.device_id, d.child_id, COALESCE(ds.is_locked, 0) AS is_locked,
                       COALESCE(ds.reason, '') AS reason,
                       COALESCE(hb.updated_at, '') AS last_heartbeat_at
                FROM devices d
                LEFT JOIN device_state ds ON d.device_id = ds.device_id
                LEFT JOIN device_heartbeats hb ON d.device_id = hb.device_id
                WHERE d.child_id = ?
                ORDER BY d.device_id
                """,
                (linked,),
            ).fetchall()
            return {
                "children": [linked],
                "devices": [dict(row) for row in devices],
                "role": "child-view",
            }

        children = conn.execute(
            "SELECT child_id FROM children WHERE parent_id = ? ORDER BY child_id",
            (viewer["user_id"],),
        ).fetchall()
        devices = conn.execute(
            """
            SELECT d.device_id, d.child_id, COALESCE(ds.is_locked, 0) AS is_locked,
                   COALESCE(ds.reason, '') AS reason,
                   COALESCE(hb.updated_at, '') AS last_heartbeat_at
            FROM devices d
            JOIN children c ON d.child_id = c.child_id
            LEFT JOIN device_state ds ON d.device_id = ds.device_id
            LEFT JOIN device_heartbeats hb ON d.device_id = hb.device_id
            WHERE c.parent_id = ?
            ORDER BY d.child_id, d.device_id
            """,
            (viewer["user_id"],),
        ).fetchall()
    return {
        "children": [row["child_id"] for row in children],
        "devices": [dict(row) for row in devices],
        "role": viewer["role"],
    }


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
    viewer: dict = Depends(get_current_viewer),
) -> PolicyResponse:
    check_device_viewer(device_id, viewer)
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
    viewer: dict = Depends(get_current_viewer),
):
    safe_limit = max(1, min(limit, 200))
    if device_id is not None:
        check_device_viewer(device_id, viewer)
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
    elif viewer["role"] == "child-view":
        linked = viewer.get("linked_child_id")
        if not linked:
            return []
        with get_connection() as conn:
            rows = conn.execute(
                """
                SELECT a.* FROM audit_logs a
                WHERE a.target_id = ?
                   OR a.target_id IN (SELECT device_id FROM devices WHERE child_id = ?)
                ORDER BY a.id DESC
                LIMIT ?
                """,
                (linked, linked, safe_limit),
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
                (viewer["user_id"], safe_limit),
            ).fetchall()
    # SQLite can return bytes for legacy BLOB values even when the declared
    # column affinity is TEXT. Normalize every field so one old audit record
    # cannot make the entire dashboard fail during FastAPI JSON serialization.
    return [
        {key: _json_safe_audit_value(value) for key, value in dict(row).items()}
        for row in rows
    ]


@router.get("/reports/summary")
async def get_reports_summary(
    device_id: str,
    days: int = 7,
    viewer: dict = Depends(get_current_viewer),
):
    check_device_viewer(device_id, viewer)
    safe_days = max(1, min(days, 90))
    vn_today = (datetime.now(timezone.utc) + timedelta(hours=7)).date()
    today_str = vn_today.isoformat()
    since_date = (vn_today - timedelta(days=safe_days - 1)).isoformat()

    with get_connection() as conn:
        top_apps = conn.execute(
            """
            SELECT subject,
                   SUM(CASE WHEN event_type = 'app_stop' THEN duration_sec ELSE 0 END) AS total_sec,
                   SUM(CASE WHEN event_type = 'app_start' THEN count ELSE 0 END) AS launches
            FROM daily_stats
            WHERE device_id = ? AND stat_date >= ? AND event_type IN ('app_start', 'app_stop')
            GROUP BY subject
            ORDER BY total_sec DESC, launches DESC
            LIMIT 10
            """,
            (device_id, since_date),
        ).fetchall()
        today_apps = conn.execute(
            """
            SELECT subject,
                   SUM(CASE WHEN event_type = 'app_stop' THEN duration_sec ELSE 0 END) AS total_sec,
                   SUM(CASE WHEN event_type = 'app_start' THEN count ELSE 0 END) AS launches
            FROM daily_stats
            WHERE device_id = ? AND stat_date = ? AND event_type IN ('app_start', 'app_stop')
            GROUP BY subject
            ORDER BY total_sec DESC
            LIMIT 10
            """,
            (device_id, today_str),
        ).fetchall()
        weekly_rows = conn.execute(
            """
            SELECT stat_date,
                   SUM(CASE WHEN event_type = 'app_stop' THEN duration_sec ELSE 0 END) AS total_sec,
                   SUM(CASE WHEN event_type IN ('blocked_app', 'blocked_domain') THEN count ELSE 0 END) AS blocked_count
            FROM daily_stats
            WHERE device_id = ? AND stat_date >= ?
            GROUP BY stat_date
            ORDER BY stat_date ASC
            """,
            (device_id, since_date),
        ).fetchall()
        top_domains = conn.execute(
            """
            SELECT subject,
                   SUM(CASE WHEN event_type = 'domain_query' THEN count ELSE 0 END) AS queries,
                   SUM(CASE WHEN event_type = 'domain_usage' THEN duration_sec ELSE 0 END) AS duration_sec
            FROM daily_stats
            WHERE device_id = ? AND stat_date >= ? AND event_type IN ('domain_query', 'domain_usage')
            GROUP BY subject
            ORDER BY queries DESC, duration_sec DESC
            LIMIT 10
            """,
            (device_id, since_date),
        ).fetchall()
        blocked = conn.execute(
            """
            SELECT event_type, SUM(count) AS total
            FROM daily_stats
            WHERE device_id = ? AND stat_date >= ? AND event_type IN ('blocked_app', 'blocked_domain')
            GROUP BY event_type
            """,
            (device_id, since_date),
        ).fetchall()
        requests = conn.execute(
            """
            SELECT id, reason, request_type, status, requested_at
            FROM unlock_requests
            WHERE device_id = ?
            ORDER BY id DESC
            LIMIT 20
            """,
            (device_id,),
        ).fetchall()
        heartbeat = conn.execute(
            """
            SELECT quota_used_sec, updated_at
            FROM device_heartbeats
            WHERE device_id = ?
            """,
            (device_id,),
        ).fetchone()


    def safe_db_value(value):
        if isinstance(value, bytes):
            return value.decode("utf-8", errors="replace")

        if isinstance(value, dict):
            return {
                safe_db_value(k): safe_db_value(v)
                for k, v in value.items()
            }

        if isinstance(value, list):
            return [safe_db_value(v) for v in value]

        return value

    top_apps = [safe_db_value(dict(r)) for r in top_apps]
    today_apps = [safe_db_value(dict(r)) for r in today_apps]
    weekly_rows = [safe_db_value(dict(r)) for r in weekly_rows]
    top_domains = [safe_db_value(dict(r)) for r in top_domains]
    blocked = [safe_db_value(dict(r)) for r in blocked]
    requests = [safe_db_value(dict(r)) for r in requests]
    weekly_map = {r["stat_date"]: dict(r) for r in weekly_rows}

    today_total_sec = int((weekly_map.get(today_str) or {}).get("total_sec") or 0)
    if heartbeat and heartbeat["updated_at"]:
        try:
            heartbeat_time = datetime.fromisoformat(
                heartbeat["updated_at"]
            )

            if heartbeat_time.tzinfo is None:
                heartbeat_time = heartbeat_time.replace(
                    tzinfo=timezone.utc
                )

            heartbeat_date = heartbeat_time.astimezone(
                timezone(timedelta(hours=7))
            ).date().isoformat()

            if heartbeat_date == today_str:
                today_total_sec = max(
                    today_total_sec,
                    int(heartbeat["quota_used_sec"] or 0),
                )

        except (ValueError, TypeError):
            pass
    daily_series = []
    for offset in range(safe_days - 1, -1, -1):
        d = (vn_today - timedelta(days=offset)).isoformat()

        entry = weekly_map.get(
            d,
            {
                "stat_date": d,
                "total_sec": 0,
                "blocked_count": 0,
            },
        )

        daily_total_sec = (
            today_total_sec
            if d == today_str
            else int(entry["total_sec"] or 0)
        )

        daily_series.append({
            "date": d,
            "total_sec": daily_total_sec,
            "blocked_count": int(entry["blocked_count"] or 0),
        })
    return {
        "device_id": device_id,
        "today_date": today_str,
        "since_date": since_date,
        "today_total_sec": today_total_sec,
        "today_apps": [dict(r) for r in today_apps],
        "daily_series": daily_series,
        "top_apps": [dict(r) for r in top_apps],
        "top_domains": [dict(r) for r in top_domains],
        "blocked_counts": {r["event_type"]: r["total"] for r in blocked},
        "unlock_requests": [dict(r) for r in requests],
    }


@router.get("/reports/export.csv")
async def export_weekly_csv(
    device_id: str,
    days: int = 7,
    viewer: dict = Depends(get_current_viewer),
):
    check_device_viewer(device_id, viewer)
    safe_days = max(1, min(days, 90))
    vn_today = (datetime.now(timezone.utc) + timedelta(hours=7)).date()
    since_date = (vn_today - timedelta(days=safe_days - 1)).isoformat()

    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT stat_date, event_type, subject, count, duration_sec
            FROM daily_stats
            WHERE device_id = ? AND stat_date >= ?
            ORDER BY stat_date DESC, event_type, subject
            """,
            (device_id, since_date),
        ).fetchall()

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["date", "event_type", "subject", "count", "duration_sec"])
    for r in rows:
        writer.writerow([r["stat_date"], r["event_type"], r["subject"], r["count"], r["duration_sec"]])

    return PlainTextResponse(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="ogk-report-{device_id}.csv"'},
    )


def domain_from_child_report(value: str) -> str | None:
    """Lấy tên miền từ nội dung trẻ nhập; None nếu đó không phải tên miền."""
    host = normalize_policy_domain(value)
    if not host:
        return None
    host = host.removeprefix("www.")
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if not re.fullmatch(rf"(?:{label}\.)+(?:[a-z]{{2,}}|xn--[a-z0-9-]+)", host):
        return None
    if host.endswith(".exe"):
        return None
    return host


def allow_domain_for_device(device_id: str, domain: str):
    """Bỏ domain khỏi danh sách chặn và thêm vào danh sách ngoại lệ."""
    old_policy = get_policy(device_id)
    if old_policy is None:
        raise HTTPException(404, "Thiết bị chưa có chính sách quản lý.")

    def covered(entry: str) -> bool:
        rule = normalize_policy_domain(entry)
        return bool(rule) and (rule == domain or rule.endswith(f".{domain}"))

    data = old_policy.model_dump(include=set(PolicyPayload.model_fields))
    data["blocked_domains"] = [d for d in data["blocked_domains"] if not covered(d)]
    if domain not in data["allowed_domains"]:
        data["allowed_domains"] = data["allowed_domains"] + [domain]
    return old_policy, save_policy(device_id, PolicyPayload(**data))


class UnlockDecisionRequest(BaseModel):
    decision: Literal["Approved", "Rejected"]
    minutes: int = Field(default=15, ge=1, le=240)


@router.post("/unlock-requests/{request_id}/decision")
async def decide_unlock_request(
    request_id: int,
    body: UnlockDecisionRequest,
    request: Request,
    current_user: int = Depends(get_current_parent),
):
    with get_connection() as conn:
        row = conn.execute(
            "SELECT * FROM unlock_requests WHERE id = ?",
            (request_id,),
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Unlock request not found")

    device_id = row["device_id"]
    check_device_owner(device_id, current_user)

    request_type = row["request_type"] if "request_type" in row.keys() else "extra_time"
    reason = str(row["reason"])
    # Legacy rows created by older Agents encoded false-block reports in the reason.
    if reason.startswith("false_block:"):
        request_type = "false_block"
        reason = reason.split(":", 1)[1]

    client_ip = request.client.host if request.client else ""
    unblocked_domain = None
    if body.decision == "Approved" and request_type == "false_block":
        unblocked_domain = domain_from_child_report(reason)
        if unblocked_domain:
            old_policy, saved = allow_domain_for_device(device_id, unblocked_domain)
            record_audit_log(
                actor_id=current_user,
                actor_role="parent",
                action="policy_update",
                target_id=device_id,
                ip_address=client_ip,
                old_value=old_policy.model_dump_json(),
                new_value=saved.model_dump_json(),
            )

    with get_connection() as conn:
        conn.execute(
            "UPDATE unlock_requests SET status = ? WHERE id = ?",
            (body.decision, request_id),
        )

    if body.decision == "Approved" and request_type == "extra_time":
        now_iso = datetime.now(timezone.utc).isoformat()
        payload = {"minutes": body.minutes, "reason": f"Approved request #{request_id}"}
        with get_connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO device_commands (device_id, command, payload, created_at)
                VALUES (?, 'add_time', ?, ?)
                """,
                (device_id, json.dumps(payload), now_iso),
            )
            cmd_id = cur.lastrowid
        await ws_manager.send_command(
            device_id,
            {"id": cmd_id, "command": "add_time", "payload": payload, "created_at": now_iso},
        )

    record_audit_log(
        actor_id=current_user,
        actor_role="parent",
        action=f"unlock_request_{body.decision.lower()}",
        target_id=device_id,
        ip_address=client_ip,
        new_value=json.dumps({"request_id": request_id, "decision": body.decision}),
    )
    return {
        "id": request_id,
        "status": body.decision,
        "request_type": request_type,
        "unblocked_domain": unblocked_domain,
    }


@router.delete("/children/{child_id}/data")
async def delete_child_data(
    child_id: str,
    request: Request,
    current_user: int = Depends(get_current_parent),
):
    with get_connection() as conn:
        child = conn.execute(
            "SELECT child_id FROM children WHERE child_id = ? AND parent_id = ?",
            (child_id, current_user),
        ).fetchone()
        if child is None:
            raise HTTPException(status_code=404, detail="Child not found")

        device_rows = conn.execute(
            "SELECT device_id FROM devices WHERE child_id = ?",
            (child_id,),
        ).fetchall()
        # Xóa theo cả hồ sơ trẻ lẫn thiết bị của trẻ, vì báo cáo đọc theo device_id.
        match = (
            "child_id = ? OR device_id IN "
            "(SELECT device_id FROM devices WHERE child_id = ?)"
        )
        deleted = {
            table: conn.execute(
                f"DELETE FROM {table} WHERE {match}", (child_id, child_id)
            ).rowcount
            for table in ("events", "daily_stats", "active_sessions", "unlock_requests")
        }

        now_iso = datetime.now(timezone.utc).isoformat()
        wipe_commands = []
        for dev in device_rows:
            device_id = dev["device_id"]
            # Thời lượng hôm nay trên dashboard lấy từ heartbeat.
            conn.execute(
                "UPDATE device_heartbeats SET quota_used_sec = 0 WHERE device_id = ?",
                (device_id,),
            )
            # Xóa lịch sử lệnh, chỉ giữ lệnh khóa/mở gần nhất làm trạng thái hiện tại.
            conn.execute(
                """
                DELETE FROM device_commands
                WHERE device_id = ? AND id NOT IN (
                    SELECT id FROM device_commands
                    WHERE device_id = ? AND command IN ('lock', 'unlock', 'add_time')
                    ORDER BY id DESC LIMIT 1
                )
                """,
                (device_id, device_id),
            )
            cur = conn.execute(
                """
                INSERT INTO device_commands (device_id, command, payload, created_at)
                VALUES (?, 'wipe_local_data', '{}', ?)
                """,
                (device_id, now_iso),
            )
            wipe_commands.append((device_id, cur.lastrowid))

    for device_id, command_id in wipe_commands:
        # Có id thì Agent mới xác nhận (ack) được lệnh.
        await ws_manager.send_command(
            device_id,
            {"id": command_id, "command": "wipe_local_data", "payload": {}, "created_at": now_iso},
        )

    client_ip = request.client.host if request.client else ""
    record_audit_log(
        actor_id=current_user,
        actor_role="parent",
        action="delete_child_data",
        target_id=child_id,
        ip_address=client_ip,
    )
    return {
        "child_id": child_id,
        "status": "deleted",
        "devices": len(device_rows),
        "deleted": deleted,
    }


def purge_expired_records(retention_days: int = 90) -> dict:
    cutoff_dt = datetime.now(timezone.utc) - timedelta(days=retention_days)
    cutoff_iso = cutoff_dt.isoformat()
    cutoff_date = cutoff_dt.date().isoformat()
    with get_connection() as conn:
        ev = conn.execute("DELETE FROM events WHERE ts < ?", (cutoff_iso,)).rowcount
        st = conn.execute("DELETE FROM daily_stats WHERE stat_date < ?", (cutoff_date,)).rowcount
        au = conn.execute("DELETE FROM audit_logs WHERE created_at < ?", (cutoff_iso,)).rowcount
    return {"events_deleted": ev, "daily_stats_deleted": st, "audit_logs_deleted": au}


@router.post("/maintenance/purge-expired")
async def run_purge_expired(current_user: int = Depends(get_current_parent)):
    return purge_expired_records(90)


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
