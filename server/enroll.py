from datetime import datetime, timezone
from pydantic import BaseModel
from server.database import get_connection
import sqlite3

class EnrollRequest(BaseModel):
    device_id: str
    device_name: str | None = None

class EnrollResponse(BaseModel):
    device_id: str
    status: str = "enrolled"

def enroll(request: EnrollRequest):
    enrolled_at_time = datetime.now(timezone.utc).isoformat()
    try:
        with get_connection() as conn:
            conn.execute(
                """
                INSERT INTO devices_state (device_id, is_locked, updated_at)
                VALUES (?, ?, ?)
                """,
                (request.device_id, 0, enrolled_at_time),
            )
        return True
    except sqlite3.IntegrityError:
        return False