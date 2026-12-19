from fastapi import APIRouter, status, HTTPException, Depends
from pydantic import BaseModel
from server.events import Event, process_event
from server.database import get_connection, init_db
from server.auth import login, LoginRequest, register, create_token, get_current_parent, get_current_agent
from server.enroll import (
    EnrollRequest,
    EnrollResponse,
    PairingCodeResponse,
    create_pairing_code,
    enroll,
)
from server.policy import PolicyResponse, PolicyPayload, save_policy, get_policy
import secrets


router = APIRouter()
class EventBatchResponse(BaseModel):
    accepted: int
    status: str = "ok"

def check_device_owner(device_id: str, user_id: int):
    with get_connection() as conn:
        row = conn.execute("""
            SELECT d.child_id
            FROM devices d
            JOIN children c ON d.child_id = c.child_id
            WHERE d.device_id = ?
            AND c.parent_id = ?
        """, (device_id, user_id)).fetchone()

    if row is None:
        raise HTTPException(
            status_code=403,
            detail="You do not own this device"
        )
    return row["child_id"]

@router.post(
    "/events/",
    response_model=EventBatchResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def receive_events(
    events: list[Event], 
    current_user: int = Depends(get_current_agent)
    ) -> EventBatchResponse:
    for event in events:
        if event.device_id != current_user["device_id"]:
            raise HTTPException(403, "Invalid device")
        child_id = check_device_owner(event.device_id, current_user)

        if child_id != event.child_id:
            raise HTTPException(403, "Invalid child for device")
    for event in events:    
        process_event(event)

    return EventBatchResponse(accepted=len(events))

@router.get("/stats/daily")
async def get_daily_stats(
    device_id: str, 
    stat_date: str, 
    current_user: int = Depends(get_current_parent)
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

@router.put("/policy/{device_id}",response_model=PolicyResponse)
async def update_policy(
    device_id: str,
    policy: PolicyPayload, 
    current_user: int = Depends(get_current_parent)
    ) -> PolicyResponse:
    check_device_owner(device_id, current_user)
    return save_policy(device_id, policy)

@router.get("/policy/{device_id}", response_model=PolicyResponse)
async def read_policy(
    device_id: str, 
    current_user: int = Depends(get_current_parent)
    ) -> PolicyResponse:
    check_device_owner(device_id, current_user)
    policy = get_policy(device_id)
    if policy is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Policy not found for device",
        )
    return policy