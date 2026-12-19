import json

from server.database import get_connection
from server.policy import PolicyPayload, save_policy, get_policy


def test_get_policy_returns_none_when_missing():
    assert get_policy("missing-device") is None


def test_save_policy_creates_policy():
    payload = PolicyPayload(daily_limit_minutes=90, blocked_apps=["game.exe", "social.exe"])
    result = save_policy("device-001", payload)

    assert result.device_id == "device-001"
    assert result.daily_limit_minutes == 90
    assert result.blocked_apps == ["game.exe", "social.exe"]
    assert result.updated_at

    with get_connection() as conn:
        row = conn.execute(
            "SELECT * FROM policy WHERE device_id = ?", ("device-001",)
        ).fetchone()
    assert row["daily_limit_minutes"] == 90
    assert json.loads(row["blocked_apps"]) == ["game.exe", "social.exe"]


def test_get_policy_returns_saved_policy():
    payload = PolicyPayload(daily_limit_minutes=60, blocked_apps=["game.exe"])
    save_policy("device-001", payload)

    result = get_policy("device-001")
    assert result is not None
    assert result.daily_limit_minutes == 60
    assert result.blocked_apps == ["game.exe"]


def test_save_policy_updates_existing_policy_instead_of_duplicating():
    save_policy("device-001", PolicyPayload(
        daily_limit_minutes=120, blocked_apps=["old.exe"]
    ))
    updated = save_policy("device-001", PolicyPayload(
        daily_limit_minutes=45, blocked_apps=["new.exe", "game.exe"]
    ))

    assert updated.daily_limit_minutes == 45
    assert updated.blocked_apps == ["new.exe", "game.exe"]
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT COUNT(*) AS total FROM policy WHERE device_id = ?",
            ("device-001",),
        ).fetchone()
    assert rows["total"] == 1


def test_save_policy_with_empty_blocked_apps():
    result = save_policy("device-001", PolicyPayload(
        daily_limit_minutes=120, blocked_apps=[]
    ))
    assert result.blocked_apps == []
    assert get_policy("device-001").blocked_apps == []


def test_policy_for_different_devices_is_independent():
    save_policy("device-001", PolicyPayload(
        daily_limit_minutes=30, blocked_apps=["a.exe"]
    ))
    save_policy("device-002", PolicyPayload(
        daily_limit_minutes=90, blocked_apps=["b.exe"]
    ))

    assert get_policy("device-001").daily_limit_minutes == 30
    assert get_policy("device-002").daily_limit_minutes == 90
