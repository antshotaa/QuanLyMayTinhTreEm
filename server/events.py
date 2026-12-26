import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Literal
from pydantic import BaseModel
from server.database import get_connection

VN_TZ = timezone(timedelta(hours=7))

allowed_event = Literal[
    "app_start",
    "app_stop",
    "domain_query",
    "domain_usage",
    "false_block_report",
    "blocked_app",
    "blocked_domain",
    "quota_warning",
    "locked",
    "unlock_request",
    "override_granted",
]

class Event(BaseModel):
    ts: datetime # thời gian xảy ra event
    device_id: str # mã thiết bị gửi event này
    child_id: str # mã đứa trẻ gắn với thiết bị này
    type: allowed_event # loại sự kiện
    subject: str # ứng dụng/web liên quan tới sự kiện
    duration_sec: int # thời lượng sự kiện
    policy_id: str # chính sách đang áp dụng tại thời điểm sự kiện diễn ra
    event_id: str | None = None # khóa chống trùng (idempotency key) cho đồng bộ ngoại tuyến

def to_vn_time(dt: datetime):
    if dt.tzinfo is None:
        return dt.replace(tzinfo=VN_TZ)
    return dt.astimezone(VN_TZ)

def is_duplicate_event(event: Event) -> bool:
    if not event.event_id:
        return False
    with get_connection() as conn:
        row = conn.execute(
            "SELECT 1 FROM events WHERE event_id = ?",
            (event.event_id,),
        ).fetchone()
    return row is not None


def save_event_log(event: Event):
    ts_vn = to_vn_time(event.ts).isoformat()
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO events (ts, device_id, child_id, event_type, subject, duration_sec, policy_id, event_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ts_vn,
                event.device_id,
                event.child_id,
                event.type,
                event.subject,
                event.duration_sec,
                event.policy_id,
                event.event_id,
            ),
        )
        conn.commit()

def increment_daily_stat(
    event: Event,
    stat_type: str,
    count_inc: int = 1,
    duration_inc: int = 0,
):
    stat_date = to_vn_time(event.ts).date().isoformat() # có định dạng ngày là YYYY/MM/DD
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO daily_stats (
                stat_date, device_id, child_id, event_type, subject, count, duration_sec
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(stat_date, device_id, event_type, subject) DO UPDATE SET
                count = daily_stats.count + excluded.count,
                duration_sec = daily_stats.duration_sec + excluded.duration_sec
            """,
            (
                stat_date,
                event.device_id,
                event.child_id,
                stat_type,
                event.subject,
                count_inc,
                duration_inc,
            ),
        )
        conn.commit()

def process_app_start(event: Event):
    save_event_log(event)
    started_vn = to_vn_time(event.ts).isoformat()
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO active_sessions (device_id, child_id, subject, started_at, policy_id)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(device_id, subject) DO UPDATE SET
                child_id = excluded.child_id,
                started_at = excluded.started_at,
                policy_id = excluded.policy_id
            """,
            (
                event.device_id,
                event.child_id,
                event.subject,
                started_vn,
                event.policy_id,
            ),
        )
        conn.commit()
    increment_daily_stat(event, "app_start", count_inc=1, duration_inc=0)

def process_app_stop(event: Event):
    elapsed_sec = max(0, event.duration_sec)
    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT started_at FROM active_sessions
            WHERE device_id = ? AND subject = ?
            """,
            (event.device_id, event.subject),
        ).fetchone()
        if row and elapsed_sec == 0:
            started_dt = datetime.fromisoformat(row["started_at"])
            stop_dt = to_vn_time(event.ts)
            elapsed_sec = max(0, int((stop_dt - started_dt).total_seconds()))

        conn.execute(
            """
            DELETE FROM active_sessions
            WHERE device_id = ? AND subject = ?
            """,
            (
                event.device_id,
                event.subject,
            ),
        )
        conn.commit()

    event_with_dur = event.model_copy(update={"duration_sec": elapsed_sec})
    save_event_log(event_with_dur)
    increment_daily_stat(event_with_dur, "app_stop", count_inc=1, duration_inc=elapsed_sec)

def process_domain_query(event: Event):
    save_event_log(event)
    increment_daily_stat(event, event.type, count_inc=1, duration_inc=0)


def process_domain_usage(event: Event):
    """Store an explicitly estimated DNS activity duration, separate from query counts."""
    save_event_log(event)
    increment_daily_stat(
        event,
        event.type,
        count_inc=0,
        duration_inc=max(0, event.duration_sec),
    )

def process_blocked_app(event: Event):
    save_event_log(event)
    increment_daily_stat(event, event.type, count_inc=1, duration_inc=0)

def process_blocked_domain(event: Event):
    save_event_log(event)
    increment_daily_stat(event, event.type, count_inc=1, duration_inc=0)

def process_quota_warning(event: Event):
    save_event_log(event)
    increment_daily_stat(event, event.type, count_inc=1, duration_inc=0)

def process_locked(event: Event):
    save_event_log(event)
    updated_vn = to_vn_time(event.ts).isoformat()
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
                updated_vn,
            ),
        )
        conn.commit()
    increment_daily_stat(event, event.type, count_inc=1, duration_inc=0)

def _save_child_request(event: Event, request_type: str, reason: str):
    requested_vn = to_vn_time(event.ts).isoformat()
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO unlock_requests (
                device_id, child_id, reason, request_type, policy_id, status, requested_at
            )
            VALUES (?, ?, ?, ?, ?, 'Pending', ?)
            """,
            (
                event.device_id,
                event.child_id,
                reason,
                request_type,
                event.policy_id,
                requested_vn,
            ),
        )
        conn.commit()


def process_unlock_request(event: Event):
    save_event_log(event)
    # Compatibility with events queued by older Agents.
    if event.subject.startswith("false_block:"):
        _save_child_request(event, "false_block", event.subject.split(":", 1)[1])
    else:
        _save_child_request(event, "extra_time", event.subject)
    increment_daily_stat(event, event.type, count_inc=1, duration_inc=0)


def process_false_block_report(event: Event):
    save_event_log(event)
    _save_child_request(event, "false_block", event.subject)
    increment_daily_stat(event, event.type, count_inc=1, duration_inc=0)

def process_override_granted(event: Event):
    save_event_log(event)
    updated_vn = to_vn_time(event.ts).isoformat()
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
                updated_vn,
            ),
        )
        conn.commit()
    increment_daily_stat(event, event.type, count_inc=1, duration_inc=0)

def process_event(event: Event) -> bool:
    if is_duplicate_event(event):
        return False
    try:
        if event.type == "app_start":
            process_app_start(event)
        elif event.type == "app_stop":
            process_app_stop(event)
        elif event.type == "domain_query":
            process_domain_query(event)
        elif event.type == "domain_usage":
            process_domain_usage(event)
        elif event.type == "false_block_report":
            process_false_block_report(event)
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
        return True
    except sqlite3.IntegrityError:
        return False