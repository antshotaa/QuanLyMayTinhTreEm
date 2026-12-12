from fastapi import APIRouter, status
from pydantic import BaseModel
from server.events import Event, process_event
from server.database import get_connection, init_db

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

@router.post("/auth")
async def authentication():
    ...