from datetime import datetime, timezone
import sqlite3
from fastapi.testclient import TestClient

from server.main import app


def _setup_family(client: TestClient, suffix: str):
    u = f"parent_{suffix}"
    p = "StrongPassword2026!"
    assert client.post("/auth/register", json={"username": u, "password": p}).status_code == 201
    login_resp = client.post("/auth", json={"username": u, "password": p})
    assert login_resp.status_code == 200
    token = login_resp.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    child_id = f"child_{suffix}"
    assert client.post("/children", json={"child_id": child_id}, headers=headers).status_code == 201
    code = client.post(f"/children/{child_id}/pairing-code", headers=headers).json()["pairing_code"]
    enrolled = client.post(
        "/enroll",
        json={"pairing_code": code, "device_fingerprint": f"fp-{suffix}-0123456789abcdef"},
    ).json()
    return token, headers, child_id, enrolled


def test_event_idempotency_key_skips_duplicates():
    with TestClient(app) as client:
        _, _, child_id, enrolled = _setup_family(client, "idem")
        agent_headers = {"Authorization": f"Bearer {enrolled['access_token']}"}
        event = {
            "ts": datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc).isoformat(),
            "device_id": enrolled["device_id"],
            "child_id": child_id,
            "type": "domain_query",
            "subject": "khanacademy.org",
            "duration_sec": 0,
            "policy_id": "v1",
            "event_id": "evt-unique-0001",
        }
        r1 = client.post("/events/", json=[event], headers=agent_headers)
        assert r1.status_code == 202
        assert r1.json()["accepted"] == 1
        assert r1.json()["duplicates_skipped"] == 0

        r2 = client.post("/events/", json=[event], headers=agent_headers)
        assert r2.status_code == 202
        assert r2.json()["accepted"] == 0
        assert r2.json()["duplicates_skipped"] == 1


def test_cookie_session_requires_csrf_on_write_and_works_with_header():
    with TestClient(app) as client:
        assert client.post(
            "/auth/register", json={"username": "cookie_parent", "password": "StrongPassword2026!"}
        ).status_code == 201
        login_resp = client.post(
            "/auth", json={"username": "cookie_parent", "password": "StrongPassword2026!"}
        )
        assert login_resp.status_code == 200
        assert "ogk_session" in login_resp.cookies
        csrf = login_resp.cookies["ogk_csrf"]
        assert csrf

        # Read with cookie succeeds
        me = client.get("/auth/me")
        assert me.status_code == 200
        assert me.json()["username"] == "cookie_parent"

        # Write with cookie but without X-CSRF-Token is rejected (403)
        no_csrf = client.post("/children", json={"child_id": "child_csrf_1"})
        assert no_csrf.status_code == 403

        # Write with matching X-CSRF-Token succeeds
        with_csrf = client.post(
            "/children",
            json={"child_id": "child_csrf_1"},
            headers={"X-CSRF-Token": csrf},
        )
        assert with_csrf.status_code == 201


def test_child_view_can_read_reports_and_audit_but_cannot_write():
    with TestClient(app) as client:
        _, parent_headers, child_id, enrolled = _setup_family(client, "viewer")
        create_viewer = client.post(
            f"/children/{child_id}/viewer-account",
            json={"username": "kid_viewer_1", "password": "ChildViewPass2026!"},
            headers=parent_headers,
        )
        assert create_viewer.status_code == 201

        kid_login = client.post(
            "/auth", json={"username": "kid_viewer_1", "password": "ChildViewPass2026!"}
        )
        assert kid_login.status_code == 200
        kid_headers = {"Authorization": f"Bearer {kid_login.json()['access_token']}"}

        # Child-view can read own devices, summary charts, CSV, and audit
        ch = client.get("/children", headers=kid_headers)
        assert ch.status_code == 200
        assert len(ch.json()["devices"]) == 1

        summary = client.get(
            f"/reports/summary?device_id={enrolled['device_id']}&days=7",
            headers=kid_headers,
        )
        assert summary.status_code == 200
        assert len(summary.json()["daily_series"]) == 7

        csv_resp = client.get(
            f"/reports/export.csv?device_id={enrolled['device_id']}&days=7",
            headers=kid_headers,
        )
        assert csv_resp.status_code == 200
        assert "date,event_type,subject,count,duration_sec" in csv_resp.text

        # Child-view is blocked from modifying policy or sending commands (403)
        put_resp = client.put(
            f"/policy/{enrolled['device_id']}",
            json={"daily_limit_minutes": 999, "blocked_apps": []},
            headers=kid_headers,
        )
        assert put_resp.status_code == 403

        cmd_resp = client.post(
            f"/commands/{enrolled['device_id']}",
            json={"command": "unlock"},
            headers=kid_headers,
        )
        assert cmd_resp.status_code == 403


def test_five_failed_logins_lock_account():
    with TestClient(app) as client:
        assert client.post(
            "/auth/register", json={"username": "lockout_user", "password": "StrongPassword2026!"}
        ).status_code == 201
        for _ in range(5):
            resp = client.post(
                "/auth", json={"username": "lockout_user", "password": "WrongPassword9999!"}
            )
            assert resp.status_code == 401

        # 6th attempt even with correct password is rejected while locked
        locked_resp = client.post(
            "/auth", json={"username": "lockout_user", "password": "StrongPassword2026!"}
        )
        assert locked_resp.status_code == 401


def test_audit_endpoint_handles_legacy_non_utf8_blob_values():
    from server.database import get_connection

    with TestClient(app) as client:
        _, headers, _, enrolled = _setup_family(client, "audit_blob")
        with get_connection() as conn:
            conn.execute(
                """
                INSERT INTO audit_logs (
                    actor_id, actor_role, action, target_id, ip_address,
                    old_value, new_value, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    1,
                    "parent",
                    "legacy_test",
                    enrolled["device_id"],
                    "127.0.0.1",
                    sqlite3.Binary(b"legacy: caf\xf6"),
                    sqlite3.Binary(b"legacy: r\xe9sum\xe9"),
                    "2026-12-26T10:00:00+00:00",
                ),
            )

        response = client.get(
            f"/audit?device_id={enrolled['device_id']}", headers=headers
        )
        assert response.status_code == 200
        row = next(item for item in response.json() if item["action"] == "legacy_test")
        assert "ö" in row["old_value"]
        assert "é" in row["new_value"]
