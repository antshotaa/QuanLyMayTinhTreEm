from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from server.database import get_connection
from server.events import Event, process_event, to_vn_time


def make_event(event_type="domain_query", *, ts=None, subject="example.edu", duration=0):
    return Event(
        ts=ts or datetime(2026, 12, 19, 10, 0, tzinfo=timezone.utc),
        device_id="device-001",
        child_id="child-001",
        type=event_type,
        subject=subject,
        duration_sec=duration,
        policy_id="policy-001",
    )


def test_event_rejects_unknown_event_type():
    with pytest.raises(ValidationError):
        make_event(event_type="unknown_event")


def test_to_vn_time_converts_utc_to_vietnam_timezone():
    result = to_vn_time(datetime(2026, 12, 19, 3, 0, tzinfo=timezone.utc))
    assert result.hour == 10
    assert result.utcoffset() == timedelta(hours=7)


def test_to_vn_time_assumes_naive_datetime_is_vietnam_time():
    value = datetime(2026, 12, 19, 10, 0)
    result = to_vn_time(value)
    assert result.hour == 10
    assert result.utcoffset() == timedelta(hours=7)


def test_domain_query_is_logged_and_counted():
    process_event(make_event())
    with get_connection() as conn:
        event = conn.execute("SELECT * FROM events").fetchone()
        stat = conn.execute("SELECT * FROM daily_stats").fetchone()
    assert event["event_type"] == "domain_query"
    assert event["subject"] == "example.edu"
    assert stat["event_type"] == "domain_query"
    assert stat["count"] == 1


def test_repeated_events_increment_daily_count():
    event = make_event()
    process_event(event)
    process_event(event)
    with get_connection() as conn:
        row = conn.execute("SELECT count FROM daily_stats").fetchone()
    assert row["count"] == 2


def test_app_start_creates_active_session():
    process_event(make_event("app_start", subject="notepad.exe"))
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM active_sessions").fetchone()
    assert row["subject"] == "notepad.exe"
    assert row["child_id"] == "child-001"


def test_app_start_again_replaces_existing_session_start_time():
    first_time = datetime(2026, 12, 19, 10, 0, tzinfo=timezone.utc)
    second_time = first_time + timedelta(minutes=5)
    process_event(make_event("app_start", ts=first_time, subject="notepad.exe"))
    process_event(make_event("app_start", ts=second_time, subject="notepad.exe"))
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM active_sessions").fetchall()
    assert len(rows) == 1
    assert datetime.fromisoformat(rows[0]["started_at"]) == second_time.astimezone(
        timezone(timedelta(hours=7))
    )


def test_app_stop_uses_provided_duration_and_removes_session():
    process_event(make_event("app_start", subject="notepad.exe"))
    process_event(make_event("app_stop", subject="notepad.exe", duration=125))
    with get_connection() as conn:
        session = conn.execute("SELECT * FROM active_sessions").fetchone()
        event = conn.execute(
            "SELECT * FROM events WHERE event_type = 'app_stop'"
        ).fetchone()
        stat = conn.execute(
            "SELECT * FROM daily_stats WHERE event_type = 'app_stop'"
        ).fetchone()
    assert session is None
    assert event["duration_sec"] == 125
    assert stat["duration_sec"] == 125


def test_app_stop_calculates_duration_when_not_provided():
    start = datetime(2026, 12, 19, 10, 0, tzinfo=timezone(timedelta(hours=7)))
    stop = start + timedelta(seconds=75)
    process_event(make_event("app_start", ts=start, subject="notepad.exe"))
    process_event(make_event("app_stop", ts=stop, subject="notepad.exe", duration=0))
    with get_connection() as conn:
        event = conn.execute(
            "SELECT duration_sec FROM events WHERE event_type = 'app_stop'"
        ).fetchone()
    assert event["duration_sec"] == 75


def test_locked_event_updates_device_state():
    process_event(make_event("locked", subject="Daily quota exceeded"))
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM device_state").fetchone()
    assert row["is_locked"] == 1
    assert row["reason"] == "Daily quota exceeded"


def test_override_granted_unlocks_device():
    process_event(make_event("locked", subject="Quota exceeded"))
    process_event(make_event("override_granted", subject="Extra time granted"))
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM device_state").fetchone()
    assert row["is_locked"] == 0
    assert row["reason"] == "Extra time granted"


def test_unlock_request_is_saved_as_pending():
    process_event(make_event("unlock_request", subject="Please allow 10 more minutes"))
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM unlock_requests").fetchone()
    assert row["status"] == "Pending"
    assert row["reason"] == "Please allow 10 more minutes"


@pytest.mark.parametrize("event_type", [
    "blocked_app", "blocked_domain", "quota_warning"
])
def test_other_supported_events_are_logged_and_counted(event_type):
    process_event(make_event(event_type))
    with get_connection() as conn:
        event = conn.execute("SELECT * FROM events").fetchone()
        stat = conn.execute("SELECT * FROM daily_stats").fetchone()
    assert event["event_type"] == event_type
    assert stat["event_type"] == event_type
    assert stat["count"] == 1


def test_domain_usage_is_stored_separately_from_dns_query_count():
    process_event(make_event("domain_query", subject="example.com", duration=0))
    process_event(make_event("domain_usage", subject="example.com", duration=45))
    with get_connection() as conn:
        query = conn.execute(
            "SELECT count, duration_sec FROM daily_stats WHERE event_type = 'domain_query'"
        ).fetchone()
        usage = conn.execute(
            "SELECT count, duration_sec FROM daily_stats WHERE event_type = 'domain_usage'"
        ).fetchone()
    assert query["count"] == 1 and query["duration_sec"] == 0
    assert usage["count"] == 0 and usage["duration_sec"] == 45


def test_false_block_report_is_not_an_extra_time_request():
    process_event(make_event("false_block_report", subject="example.com"))
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM unlock_requests").fetchone()
    assert row["request_type"] == "false_block"
    assert row["reason"] == "example.com"
