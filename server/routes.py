from fastapi import APIRouter, status
from pydantic import BaseModel
from server.events import Event, process_event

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

@router.post("/auth")
async def authentication():
    ...