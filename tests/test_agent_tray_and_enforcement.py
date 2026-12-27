from dataclasses import replace
from datetime import datetime, timedelta, timezone
import urllib.error

import pytest

from agent import config
from agent.core.agent import OpenGuardAgent
from agent.enforcement.policy_enforcer import PolicyEnforcer
from agent.ipc import LocalIPCClient, LocalIPCServer
from agent.monitor.process_monitor import ProcessMonitor
from agent.monitor.usage_tracker import UsageTracker
from agent.network.dns_proxy import LocalDNSProxy
from agent.network.domain_usage import DomainUsageTracker
from agent.storage import local_store
from agent.ui.tray_app import TRANSPARENCY_TEXT, format_block_explanation, format_remaining_time


def test_local_ipc_status_notifications_and_child_requests(tmp_path, monkeypatch):
    monkeypatch.setattr(local_store, "settings", replace(config.settings, data_dir=tmp_path))
    agent = OpenGuardAgent(child_id="be_an_01", enforce_os_lock=False)

    ipc = LocalIPCServer(
        get_status=agent.get_status,
        on_child_request=agent.submit_child_request,
        pop_notifications=agent.pop_notifications,
        port=0,
    )
    ipc.start()
    try:
        # Unauthorized client rejected with 401
        bad_client = LocalIPCClient(token="wrong-token", port=ipc.port)
        with pytest.raises(urllib.error.HTTPError) as exc:
            bad_client.get_status()
        assert exc.value.code == 401

        client = LocalIPCClient(token=ipc.token, port=ipc.port)
        status = client.get_status()
        assert status["is_locked"] is False
        assert status["remaining_seconds"] > 0

        # Trigger a blocked domain & app -> Tray UI polls explanation notices (NT4)
        agent._on_dns_event("blocked_domain", "sim-restricted-01.example")
        agent._dns_event_queue.join()
        agent._on_monitor_event("blocked_app", "game.exe", 0)
        notices = client.pop_notifications()
        assert len(notices) == 2
        assert notices[0]["kind"] == "blocked_domain"
        assert notices[1]["kind"] == "blocked_app"
        assert client.pop_notifications() == []

        # Child submits extra time and false-block requests (NT3)
        r1 = client.request_extra_time("Em xin 15 phút học Tiếng Anh")
        r2 = client.report_false_block("olm.vn")
        assert r1["status"] == "queued"
        assert r2["status"] == "queued"

        updated = client.get_status()
        assert len(updated["recent_requests"]) == 2
    finally:
        ipc.stop()


def test_usage_tracker_prevents_clock_rollback_and_pauses_on_idle():
    events = []
    tracker = UsageTracker(
        daily_limit_minutes=60,
        idle_timeout_sec=300,
        on_event=lambda t, s, d: events.append((t, s, d)),
    )
    tracker._used_sec = 1800.0  # 30 minutes already used

    # Simulate turning Windows clock backward by 3 hours (-10800s)
    tracker._last_wall_ts += 10800
    tracker.tick(idle_sec=0.0, session_locked=False)
    assert tracker.clock_tamper_detected is True
    assert tracker.used_seconds >= 1800  # Quota MUST NOT decrease
    assert any(e[1] == "system_clock_tampered" for e in events)

    # Idle >= 300s must not accumulate active time
    before_idle = tracker._used_sec
    tracker._last_tick_mono -= 60.0
    tracker.tick(idle_sec=350.0, session_locked=False)
    assert tracker._used_sec == before_idle


def test_policy_enforcer_wipe_local_data_and_offline_expiry(tmp_path, monkeypatch):
    monkeypatch.setattr(local_store, "settings", replace(config.settings, data_dir=tmp_path))
    local_store.init_db()
    with local_store.get_connection() as conn:
        conn.execute(
            "INSERT INTO event_queue (event_id, payload, created_at, attempts) VALUES ('e1', '{}', '2026-12-20', 0)"
        )

    tracker = UsageTracker(daily_limit_minutes=60)
    enforcer = PolicyEnforcer(
        LocalDNSProxy(),
        ProcessMonitor(),
        tracker,
        offline_expiry_days=3,
        fail_mode="fail_closed",
    )
    enforcer.handle_command({"command": "wipe_local_data", "payload": {}})

    with local_store.get_connection() as conn:
        remaining = conn.execute("SELECT COUNT(*) AS c FROM event_queue").fetchone()["c"]
    assert remaining == 0

    enforcer.last_sync_at = datetime.now(timezone.utc) - timedelta(days=4)
    assert enforcer.check_offline_policy_expiry() is True
    assert tracker.is_locked is True


def test_tray_ui_text_and_formatting_meet_nt1_nt4_nt6():
    assert "111" in TRANSPARENCY_TEXT
    assert "20-20-20" in TRANSPARENCY_TEXT
    assert format_remaining_time(3660) == "1 giờ 1 phút"
    assert format_remaining_time(95) == "1 phút 35 giây"
    explanation = format_block_explanation("game.exe", "Nằm trong danh sách chặn", "Phụ huynh")
    assert "game.exe" in explanation
    assert "Phụ huynh" in explanation


def test_usage_state_is_isolated_per_enrolled_device(tmp_path, monkeypatch):
    monkeypatch.setattr(local_store, "settings", replace(config.settings, data_dir=tmp_path))
    first = UsageTracker(device_id="device-A")
    first._used_sec = 1320.0
    first._save_state()

    second = UsageTracker(device_id="device-B")
    assert second.used_seconds == 0

    reloaded_first = UsageTracker(device_id="device-A")
    assert reloaded_first.used_seconds == 1320


def test_domain_usage_tracker_emits_estimated_nonzero_session_duration():
    emitted = []
    tracker = DomainUsageTracker(
        on_session=lambda domain, seconds: emitted.append((domain, seconds)),
        idle_timeout_sec=10,
        minimum_estimated_sec=30,
    )
    tracker.record("example.com", now=100.0)
    tracker.record("example.com", now=105.0)
    tracker.flush_expired(now=116.0)
    assert emitted == [("example.com", 35)]


def test_unscoped_legacy_quota_is_not_assigned_to_new_device(tmp_path, monkeypatch):
    monkeypatch.setattr(local_store, "settings", replace(config.settings, data_dir=tmp_path))
    local_store.init_db()
    with local_store.get_connection() as conn:
        conn.execute(
            "INSERT INTO usage_state (id, current_date, used_sec, extra_sec, updated_at) "
            "VALUES (1, ?, 1320, 0, ?)",
            (UsageTracker._today_local_iso(), "2026-12-26T00:00:00+07:00"),
        )
    tracker = UsageTracker(device_id="newly-paired-device")
    assert tracker.used_seconds == 0
