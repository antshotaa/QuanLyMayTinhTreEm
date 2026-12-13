from fastapi import APIRouter, status, HTTPException
from pydantic import BaseModel
from server.events import Event, process_event
from server.database import get_connection, init_db
from server.auth import login, LoginRequest, register
from server.enroll import EnrollRequest, EnrollResponse, enroll
from server.policy import PolicyResponse, PolicyPayload, update_policy, get_policy
import secrets


router = APIRouter()
class EventBatchResponse(BaseModel):
    accepted: int
    status: str = "ok"

@router.post(
    "/events/",
    response_model=EventBatchResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def receive_events(events: list[Event]) -> EventBatchResponse:
    for event in events:
        process_event(event)
    return EventBatchResponse(accepted=len(events))

@router.get("/stats/daily")
async def get_daily_stats(device_id: str, stat_date: str):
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
    if not login(request):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )
    token = secrets.token_urlsafe(32)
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

@router.post(
    "/enroll",
    response_model=EnrollResponse,
    status_code=status.HTTP_201_CREATED,
)
async def enroll_device(request: EnrollRequest) -> EnrollResponse:
    if not enroll(request):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Device already enrolled",
        )
    return EnrollResponse(request.device_id) 

@router.put("/policy/{device_id}",response_model=PolicyResponse)
async def update_policy(device_id: str, policy: PolicyPayload) -> PolicyResponse:
    return update_policy

@router.get("/policy/{device_id}", response_model=PolicyResponse)
async def read_policy(device_id: str) -> PolicyResponse:
    policy = get_policy(device_id)
    if policy is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Policy not found for device",
        )
    return policy