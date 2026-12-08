from server.database import get_connection,init_db
from pydantic import BaseModel
from datetime import datetime
from typing import Literal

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
    ts: datetime # thời gian xảy ra event
    device_id: str # mã thiết bị gửi event này
    child_id: str # mã đứa trẻ gắn với thiết bị này
    type: allowed_event # loại sự kiện
    subject: str # ứng dụng/web liên quan tới sự kiện
    duration_sec: int # thời lượng sự kiện
    policy_id: str # chính sách đang áp dụng tại thời điểm sự kiện diễn ra

def save_event_log(event: Event):
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO events (ts, device_id, child_id, event_type, subject, duration_sec, policy_id)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event.ts.isoformat(),
                event.device_id,
                event.child_id,
                event.type,
                event.subject,
                event.duration_sec,
                event.policy_id
            )
        )
        conn.commit()


def process_app_start(event: Event):
    save_event_log(event)
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO active_sessions (device_id, child_id, subject, started_at, policy_id)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(device_id, subject) DO UPDATE SET
                child_id = excluded.child_id,
                subject = excluded.subject,
                started_at = excluded.started_at,
                policy_id = excluded.policy_id
            """,
            (
                event.device_id,
                event.child_id,
                event.subject,
                event.ts.isoformat(),
                event.policy_id
            )
        )
        conn.commit()

def process_app_stop(event: Event):
    save_event_log(event)
    with get_connection() as conn:
        conn.execute(
            """
            DELETE FROM active_sessions 
            WHERE device_id = ? AND subject = ?
            """,
            (
                event.device_id,
                event.subject,
            )
        )
        conn.commit()

def process_domain_query(event: Event):
    save_event_log(event)

def process_blocked_app(event: Event):
    save_event_log(event)
    stat_date = event.ts.date().isoformat()
    with get_connection() as conn:
        # tăng bộ đếm lần mở app bị chặn
        conn.execute(
            """
            INSERT INTO daily_stats (stat_date, device_id, child_id, event_type, subject, count)
            VALUES (?, ?, ?, ?, ?, 1)
            ON CONFLICT(stat_date, device_id, event_type, subject) DO UPDATE SET
                count = daily_stats.count + 1
            """,
            (
                stat_date,
                event.device_id,
                event.child_id,
                event.type,
                event.subject,
            ),
        )
        conn.commit()

def process_blocked_domain(event: Event):
    save_event_log(event)
    stat_date = event.ts.date().isoformat()
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO daily_stats (stat_date, device_id, child_id, event_type, subject, count)
            VALUES (?, ?, ?, ?, ?, 1)
            ON CONFLICT(stat_date, device_id, event_type, subject) DO UPDATE SET
                count = daily_stats.count + 1
            """,
            (
                stat_date,
                event.device_id,
                event.child_id,
                event.type,
                event.subject,
            ),
        )
        conn.commit()
    # tăng bộ đếm lần mở domain bị chặn

def process_quota_warning(event: Event):
    save_event_log(event)
    # Tùy chọn: cập nhật cờ cảnh báo quota để tránh báo lặp hoặc gửi thông báo cho phụ huynh

def process_locked(event: Event):
    save_event_log(event)
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO device_state (device_id, child_id, is_locked, reason, policy_id, updated_at)
            VALUES (?, ?, TRUE, ?, ?, ?)
            ON CONFLICT(device_id) DO UPDATE SET
                child_id = excluded.child_id,
                is_locked = TRUE,
                reason = excluded.reason,
                policy_id = excluded.policy_id,
                updated_at = excluded.updated_at
            """,
            (
                event.device_id,
                event.child_id,
                event.subject,
                event.policy_id,
                event.ts.isoformat(),
            ),
        )
        conn.commit()

def process_unlock_request(event: Event):
    save_event_log(event)
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO unlock_requests (device_id, child_id, reason, policy_id, status, requested_at)
            VALUES (?, ?, ?, ?, 'Pending', ?)
            """,
            (
                event.device_id,
                event.child_id,
                event.subject,
                event.policy_id,
                event.ts.isoformat(),
            ),
        )
        conn.commit()

def process_override_granted(event: Event):
    save_event_log(event)
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO device_state (device_id, child_id, is_locked, reason, policy_id, updated_at)
            VALUES (?, ?, 0, ?, ?, ?)
            ON CONFLICT(device_id) DO UPDATE SET
                child_id = excluded.child_id,
                is_locked = 0,
                reason = excluded.reason,
                policy_id = excluded.policy_id,
                updated_at = excluded.updated_at
            """,
            (
                event.device_id,
                event.child_id,
                event.subject,
                event.policy_id,
                event.ts.isoformat(),
            ),
        )
        conn.commit()
    
def process_event(event: Event):
    if event.type == "app_start":
        process_app_start(event)
    elif event.type == "app_stop":
        process_app_stop(event)
    elif event.type == "domain_query":
        process_domain_query(event)
    elif event.type == "blocked_app":
        process_blocked_app(event)
    elif event.type == "blocked_domain":
        process_blocked_domain(event)
    elif event.type == "quota_warning":
        process_quota_warning(event)
    elif event.type == "locked":
        process_locked(event)
    elif event.type == "unlock_request":
        process_unlock_request(event)
    elif event.type == "override_granted":
        process_override_granted(event)