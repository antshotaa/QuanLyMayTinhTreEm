from fastapi import FastAPI
import uvicorn
import sqlite3
from typing import Optional
from typing import Literal
from pydantic import BaseModel
from routes import router

app = FastAPI()
app.include_router(router)

allowed_event = Literal["app_start", 
                "app_stop", 
                "domain_query", 
                "blocked_app", 
                "blocked_domain", 
                "quota_warning", 
                "locked", 
                "unlock_request", 
                "override_granted"]

class Event(BaseModel):
    ts: str # thời gian xảy ra event
    device_id: str # mã thiết bị gửi event này
    child_id: str # mã đứa trẻ gắn với thiết bị này
    type: allowed_event # loại sự kiện
    subject: str # ứng dụng/web liên quan tới sự kiện
    duration_sec: int # thời lượng sự kiện
    policy_id: str # chính sách đang áp dụng tại thời điểm sự kiện diễn ra


# @app.post("/items/")
# async def post_items(item: Item):
#     return item

