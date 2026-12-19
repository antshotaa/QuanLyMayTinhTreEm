from datetime import datetime, timedelta, timezone

import pytest
from fastapi import HTTPException

from server.database import get_connection
from server.enroll import (
    EnrollRequest,
    create_pairing_code,
    enroll,
)
from server.auth import verify_token


def test_create_pairing_code_for_child_owned_by_parent(parent_id, child_id):
    result = create_pairing_code(parent_id, child_id)
    assert len(result.pairing_code) == 8
    assert result.pairing_code == result.pairing_code.upper()
    assert datetime.fromisoformat(result.expires_at) > datetime.now(timezone.utc)


def test_create_pairing_code_for_child_not_owned_returns_none(parent_id):
    assert create_pairing_code(parent_id, "not_owned_child") is None


def test_enroll_success_creates_device_policy_state_and_tokens(parent_id, child_id):
    code = create_pairing_code(parent_id, child_id)
    result = enroll(EnrollRequest(
        pairing_code=code.pairing_code,
        device_fingerprint="0123456789abcdef-device-test",
    ))
    verify_access = verify_token(result.access_token, "agent_access")
    verify_refresh = verify_token(result.refresh_token, "agent_refresh")
    assert result.device_id
    assert result.status == "enrolled"
    assert verify_access["user_id"] == parent_id
    assert verify_refresh["user_id"] == parent_id

    with get_connection() as conn:
        device = conn.execute(
            "SELECT * FROM devices WHERE device_id = ?", (result.device_id,)
        ).fetchone()
        state = conn.execute(
            "SELECT * FROM device_state WHERE device_id = ?", (result.device_id,)
        ).fetchone()
        policy = conn.execute(
            "SELECT * FROM policy WHERE device_id = ?", (result.device_id,)
        ).fetchone()
        pairing = conn.execute(
            "SELECT used FROM pairing_codes WHERE code = ?", (code.pairing_code,)
        ).fetchone()

    assert device["child_id"] == child_id
    assert state["is_locked"] == 0
    assert policy["daily_limit_minutes"] == 120
    assert pairing["used"] == 1


def test_enroll_rejects_unknown_pairing_code():
    with pytest.raises(HTTPException) as exc:
        enroll(EnrollRequest(
            pairing_code="ABCDEFGH",
            device_fingerprint="0123456789abcdef-device-test",
        ))
    assert exc.value.status_code == 400


def test_enroll_rejects_expired_pairing_code(parent_id, child_id):
    with get_connection() as conn:
        conn.execute(
            "INSERT INTO pairing_codes (code, parent_id, child_id, expires_at, used) VALUES (?, ?, ?, ?, 0)",
            ("EXPIRED1", parent_id, child_id,
             (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()),
        )

    with pytest.raises(HTTPException) as exc:
        enroll(EnrollRequest(
            pairing_code="EXPIRED1",
            device_fingerprint="0123456789abcdef-device-test",
        ))
    assert exc.value.status_code == 400
    assert "expired" in exc.value.detail.lower()


def test_enroll_rejects_already_used_code(parent_id, child_id):
    code = create_pairing_code(parent_id, child_id)
    enroll(EnrollRequest(
        pairing_code=code.pairing_code,
        device_fingerprint="0123456789abcdef-device-test",
    ))

    with pytest.raises(HTTPException) as exc:
        enroll(EnrollRequest(
            pairing_code=code.pairing_code,
            device_fingerprint="fedcba9876543210-another-device",
        ))
    assert exc.value.status_code == 400


def test_enroll_rejects_device_assigned_to_another_child(parent_id, child_id):
    other_child = "child_test_002"
    with get_connection() as conn:
        conn.execute(
            "INSERT INTO children (child_id, parent_id) VALUES (?, ?)",
            (other_child, parent_id),
        )

    first_code = create_pairing_code(parent_id, child_id)
    first = enroll(EnrollRequest(
        pairing_code=first_code.pairing_code,
        device_fingerprint="0123456789abcdef-device-test",
    ))
    second_code = create_pairing_code(parent_id, other_child)

    with pytest.raises(HTTPException) as exc:
        enroll(EnrollRequest(
            pairing_code=second_code.pairing_code,
            device_fingerprint="0123456789abcdef-device-test",
        ))
    assert exc.value.status_code == 409

    with get_connection() as conn:
        row = conn.execute(
            "SELECT child_id FROM devices WHERE device_id = ?", (first.device_id,)
        ).fetchone()
    assert row["child_id"] == child_id


def test_reenroll_same_device_revokes_old_agent_tokens(parent_id, child_id):
    first_code = create_pairing_code(parent_id, child_id)
    first = enroll(EnrollRequest(
        pairing_code=first_code.pairing_code,
        device_fingerprint="0123456789abcdef-device-test",
    ))
    second_code = create_pairing_code(parent_id, child_id)
    second = enroll(EnrollRequest(
        pairing_code=second_code.pairing_code,
        device_fingerprint="0123456789abcdef-device-test",
    ))

    assert second.device_id == first.device_id
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT token_hash, revoked_at FROM auth_tokens WHERE device_id = ?",
            (first.device_id,),
        ).fetchall()
    verify_access = verify_token(first.access_token, "agent_access")
    verify_refresh = verify_token(first.refresh_token, "agent_refresh")
    assert sum(row["revoked_at"] is None for row in rows) == 2
    assert verify_access is None
    assert verify_refresh is None


def test_pairing_code_request_requires_eight_characters():
    with pytest.raises(ValueError):
        EnrollRequest(pairing_code="SHORT", device_fingerprint="0123456789abcdef")
