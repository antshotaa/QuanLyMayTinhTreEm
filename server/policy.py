from datetime import datetime, timezone
from pydantic import BaseModel
from server.database import get_connection
import sqlite3
import json

class PolicyPayload(BaseModel):
    daily_limit_minutes: int = 120
    blocked_apps: list[str] 

class PolicyResponse(PolicyPayload):
    device_id: str
    updated_at: str

def save_policy(device_id: str, policy: PolicyPayload) -> PolicyResponse:
    updated_at_time = datetime.now(timezone.utc).isoformat()
    blocked_apps_json = json.dumps(policy.blocked_apps) # dump thành string vì hiện tại blocked_apps là list string
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO policy (device_id, daily_limit_minutes, blocked_apps, updated_at)
            VALUES (?,?,?,?)
            ON CONFLICT (device_id) DO UPDATE SET
                blocked_apps = excluded.blocked_apps,
                daily_limit_minutes = excluded.daily_limit_minutes,
                updated_at = excluded.updated_at
            """,(
            device_id,
            policy.daily_limit_minutes,
            blocked_apps_json,
            updated_at_time,
            )
        )
    return PolicyResponse(
        device_id=device_id,
        daily_limit_minutes=policy.daily_limit_minutes,
        blocked_apps=policy.blocked_apps,
        updated_at=updated_at_time,
    )

def get_policy(device_id: str) -> PolicyResponse | None:
    with get_connection() as conn:
        row = conn.execute(
            "SELECT * FROM policies WHERE device_id = ?",
            (device_id,),
        ).fetchone()
    if row is None:
        return None
    return PolicyResponse(
        device_id=row["device_id"],
        daily_limit_minutes=row["daily_limit_minutes"],
        blocked_apps=json.loads(row["blocked_apps"]),
        updated_at=row["updated_at"],
    )