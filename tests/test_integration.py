from datetime import datetime, timezone
from fastapi.testclient import TestClient

from agent.enforcement.policy_enforcer import PolicyEnforcer
from agent.monitor.process_monitor import ProcessMonitor
from agent.monitor.usage_tracker import UsageTracker
from agent.network.dns_proxy import LocalDNSProxy
from server.main import app


def _register_and_login(client: TestClient, username: str = "parent_int", password: str = "strongpass123") -> str:
    reg = client.post("/auth/register", json={"username": username, "password": password})
    assert reg.status_code == 201
    auth = client.post("/auth", json={"username": username, "password": password})
    assert auth.status_code == 200
    return auth.json()["access_token"]


def _enroll_device(client: TestClient, parent_token: str, child_id: str = "child_int_01") -> dict:
    headers = {"Authorization": f"Bearer {parent_token}"}
    child_resp = client.post("/children", json={"child_id": child_id}, headers=headers)
    assert child_resp.status_code == 201
    code_resp = client.post(f"/children/{child_id}/pairing-code", headers=headers)
    assert code_resp.status_code == 201
    enroll_resp = client.post(
        "/enroll",
        json={
            "pairing_code": code_resp.json()["pairing_code"],
            "device_fingerprint": "0123456789abcdef-integration-fp",
        },
    )
    assert enroll_resp.status_code == 201
    return enroll_resp.json()


def test_integration_1_enrollment_issues_signed_initial_policy():
    with TestClient(app) as client:
        parent_token = _register_and_login(client, "parent_s1")
        enrolled = _enroll_device(client, parent_token, "child_s1")
        assert enrolled["child_id"] == "child_s1"

        agent_headers = {"Authorization": f"Bearer {enrolled['access_token']}"}
        policy_resp = client.get("/agent/policy", headers=agent_headers)
        assert policy_resp.status_code == 200
        policy = policy_resp.json()
        assert policy["policy_version"] == 1
        assert policy["signature"]

        enforcer = PolicyEnforcer(LocalDNSProxy(), ProcessMonitor(), UsageTracker())
        assert enforcer.verify_signature(policy) is True


def test_integration_2_policy_update_heartbeat_and_audit_log(tmp_path, monkeypatch):
    from dataclasses import replace
    from agent import config
    from agent.storage import local_store

    monkeypatch.setattr(local_store, "settings", replace(config.settings, data_dir=tmp_path))
    with TestClient(app) as client:
        parent_token = _register_and_login(client, "parent_s2")
        enrolled = _enroll_device(client, parent_token, "child_s2")
        parent_headers = {"Authorization": f"Bearer {parent_token}"}
        agent_headers = {"Authorization": f"Bearer {enrolled['access_token']}"}

        # Parent updates policy with blocked domain and app
        put_resp = client.put(
            f"/policy/{enrolled['device_id']}",
            json={
                "daily_limit_minutes": 60,
                "weekend_limit_minutes": 90,
                "blocked_apps": ["game.exe"],
                "blocked_domains": ["social.example"],
                "schedule": [],
            },
            headers=parent_headers,
        )
        assert put_resp.status_code == 200
        assert put_resp.json()["policy_version"] == 2

        # Agent heartbeat detects outdated policy (version 1 < 2)
        hb_resp = client.post(
            "/heartbeat",
            json={"status": "active", "quota_used_sec": 120, "policy_version": 1},
            headers=agent_headers,
        )
        assert hb_resp.status_code == 200
        hb = hb_resp.json()
        assert hb["policy_outdated"] is True
        assert hb["child_id"] == "child_s2"

        # Agent fetches and enforces policy
        policy = client.get("/agent/policy", headers=agent_headers).json()
        dns = LocalDNSProxy()
        enforcer = PolicyEnforcer(dns, ProcessMonitor(), UsageTracker())
        enforcer.apply_policy(policy, verify=True)
        assert dns.is_blocked("sub.social.example") is True
        assert dns.is_blocked("111.gov.vn") is False

        # Audit log recorded the policy update
        audit_resp = client.get(f"/audit?device_id={enrolled['device_id']}", headers=parent_headers)
        assert audit_resp.status_code == 200
        assert any(row["action"] == "policy_update" for row in audit_resp.json())


def test_integration_3_event_batch_and_daily_stats():
    with TestClient(app) as client:
        parent_token = _register_and_login(client, "parent_s3")
        enrolled = _enroll_device(client, parent_token, "child_s3")
        parent_headers = {"Authorization": f"Bearer {parent_token}"}
        agent_headers = {"Authorization": f"Bearer {enrolled['access_token']}"}

        ts = datetime(2026, 12, 20, 9, 0, tzinfo=timezone.utc).isoformat()
        events = [
            {
                "ts": ts,
                "device_id": enrolled["device_id"],
                "child_id": "child_s3",
                "type": "domain_query",
                "subject": "school.edu.vn",
                "duration_sec": 0,
                "policy_id": "v1",
            },
            {
                "ts": ts,
                "device_id": enrolled["device_id"],
                "child_id": "child_s3",
                "type": "blocked_domain",
                "subject": "social.example",
                "duration_sec": 0,
                "policy_id": "v1",
            },
        ]
        ev_resp = client.post("/events/", json=events, headers=agent_headers)
        assert ev_resp.status_code == 202
        assert ev_resp.json()["accepted"] == 2

        stats_resp = client.get(
            f"/stats/daily?device_id={enrolled['device_id']}&stat_date=2026-12-20",
            headers=parent_headers,
        )
        assert stats_resp.status_code == 200
        assert len(stats_resp.json()) == 2


def test_integration_4_emergency_command_over_websocket_and_ack():
    with TestClient(app) as client:
        parent_token = _register_and_login(client, "parent_s4")
        enrolled = _enroll_device(client, parent_token, "child_s4")
        parent_headers = {"Authorization": f"Bearer {parent_token}"}

        with client.websocket_connect(f"/ws/agent?token={enrolled['access_token']}") as ws:
            cmd_resp = client.post(
                f"/commands/{enrolled['device_id']}",
                json={"command": "add_time", "minutes": 15, "reason": "Homework"},
                headers=parent_headers,
            )
            assert cmd_resp.status_code == 201
            assert cmd_resp.json()["delivered_realtime"] is True

            msg = ws.receive_json()
            assert msg["command"] == "add_time"
            assert msg["payload"]["minutes"] == 15
            ws.send_json({"type": "ack", "command_id": msg["id"]})


def test_integration_5_refresh_token_rotation():
    with TestClient(app) as client:
        parent_token = _register_and_login(client, "parent_s5")
        enrolled = _enroll_device(client, parent_token, "child_s5")

        refresh_resp = client.post(
            "/auth/refresh",
            json={"refresh_token": enrolled["refresh_token"]},
        )
        assert refresh_resp.status_code == 200
        new_tokens = refresh_resp.json()
        assert new_tokens["access_token"] != enrolled["access_token"]
        assert new_tokens["refresh_token"] != enrolled["refresh_token"]

        # Old refresh token must be rejected after rotation
        reuse_resp = client.post(
            "/auth/refresh",
            json={"refresh_token": enrolled["refresh_token"]},
        )
        assert reuse_resp.status_code == 401


def test_approving_false_block_report_does_not_create_add_time_command():
    with TestClient(app) as client:
        parent_token = _register_and_login(client, "falseblock_parent")
        enrolled = _enroll_device(client, parent_token, "falseblock_child")
        parent_headers = {"Authorization": f"Bearer {parent_token}"}
        agent_headers = {"Authorization": f"Bearer {enrolled['access_token']}"}
        event = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "device_id": enrolled["device_id"],
            "child_id": "falseblock_child",
            "type": "false_block_report",
            "subject": "school.example",
            "duration_sec": 0,
            "policy_id": "v1",
            "event_id": "false-block-report-unique",
        }
        response = client.post("/events/", json=[event], headers=agent_headers)
        assert response.status_code == 202

        from server.database import get_connection
        with get_connection() as conn:
            request_row = conn.execute("SELECT id, request_type FROM unlock_requests").fetchone()
        assert request_row["request_type"] == "false_block"

        decision = client.post(
            f"/unlock-requests/{request_row['id']}/decision",
            json={"decision": "Approved", "minutes": 15},
            headers=parent_headers,
        )
        assert decision.status_code == 200
        assert decision.json()["request_type"] == "false_block"
        with get_connection() as conn:
            commands = conn.execute(
                "SELECT command FROM device_commands WHERE device_id = ?",
                (enrolled["device_id"],),
            ).fetchall()
        assert not any(row["command"] == "add_time" for row in commands)


def test_report_summary_does_not_add_domain_estimates_to_screen_time():
    with TestClient(app) as client:
        parent_token = _register_and_login(client, "summary_consistency_parent")
        enrolled = _enroll_device(client, parent_token, "summary_consistency_child")
        parent_headers = {"Authorization": f"Bearer {parent_token}"}
        agent_headers = {"Authorization": f"Bearer {enrolled['access_token']}"}
        now = datetime.now(timezone.utc).isoformat()
        common = {
            "ts": now,
            "device_id": enrolled["device_id"],
            "child_id": "summary_consistency_child",
            "policy_id": "v1",
        }
        events = [
            {**common, "type": "app_start", "subject": "notepad.exe", "duration_sec": 0, "event_id": "summary-app-start"},
            {**common, "type": "app_stop", "subject": "notepad.exe", "duration_sec": 120, "event_id": "summary-app-stop"},
            {**common, "type": "domain_query", "subject": "example.com", "duration_sec": 0, "event_id": "summary-domain-query"},
            {**common, "type": "domain_usage", "subject": "example.com", "duration_sec": 300, "event_id": "summary-domain-usage"},
        ]
        posted = client.post("/events/", json=events, headers=agent_headers)
        assert posted.status_code == 202

        summary = client.get(
            f"/reports/summary?device_id={enrolled['device_id']}&days=7",
            headers=parent_headers,
        )
        assert summary.status_code == 200
        body = summary.json()
        assert body["today_total_sec"] == 120
        assert body["daily_series"][-1]["total_sec"] == 120
        app_row = next(row for row in body["today_apps"] if row["subject"] == "notepad.exe")
        assert app_row["launches"] == 1
        domain_row = next(row for row in body["top_domains"] if row["subject"] == "example.com")
        assert domain_row["queries"] == 1
        assert domain_row["duration_sec"] == 300


def test_policy_enforcer_applies_blocked_domain_to_dns_proxy():
    dns = LocalDNSProxy()
    enforcer = PolicyEnforcer(dns, ProcessMonitor(), UsageTracker(persist=False))
    policy = {
        "device_id": "device-dns-test",
        "policy_version": 1,
        "daily_limit_minutes": 120,
        "weekend_limit_minutes": 120,
        "blocked_apps": [],
        "blocked_domains": ["social.example"],
        "schedule": [],
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "signature": "",
    }
    enforcer.apply_policy(policy, verify=False)
    assert dns.is_blocked("social.example") is True
    assert dns.is_blocked("sub.social.example") is True
    assert dns.is_blocked("111.gov.vn") is False
