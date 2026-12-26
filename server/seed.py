"""Idempotent demo data seeder for OpenGuard Kids Server (Section 8)."""

from datetime import datetime, timedelta, timezone
import json

from server.auth import LoginRequest, register, hash_password
from server.database import get_connection, init_db
from server.events import Event, process_event
from server.policy import PolicyPayload, save_policy

DEMO_PARENT_USER = "parent_demo"
DEMO_PARENT_PASS = "ParentDemo1"
DEMO_CHILD_VIEW_USER = "child_demo"
DEMO_CHILD_VIEW_PASS = "ChildDemo1"
DEMO_CHILD_ID = "be_an_01"
DEMO_DEVICE_ID = "demo-device-win11-001"
DEMO_FINGERPRINT = "demo-fingerprint-0123456789abcdef"

def set_demo_user(username, password, role, linked_child_id=None):
    if len(password) < 10:
        raise ValueError(f"Mật khẩu của {username} phải có ít nhất 10 ký tự.")

    password_hash = hash_password(password)

    with get_connection() as conn:
        cursor = conn.execute(
            """
            UPDATE users
            SET password = ?,
                role = ?,
                linked_child_id = ?,
                failed_attempts = 0,
                locked_until = NULL
            WHERE username = ?
            """,
            (password_hash, role, linked_child_id, username),
        )

        if cursor.rowcount == 0:
            conn.execute(
                """
                INSERT INTO users (
                    username, password, role, linked_child_id
                )
                VALUES (?, ?, ?, ?)
                """,
                (username, password_hash, role, linked_child_id),
            )

def seed_demo_data() -> dict:
    init_db()

    set_demo_user(
        DEMO_PARENT_USER,
        DEMO_PARENT_PASS,
        "parent",
    )

    set_demo_user(
        DEMO_CHILD_VIEW_USER,
        DEMO_CHILD_VIEW_PASS,
        "child-view",
        DEMO_CHILD_ID,
    )
    with get_connection() as conn:
        conn.execute(
            "UPDATE users SET linked_child_id = ? WHERE username = ?",
            (DEMO_CHILD_ID, DEMO_CHILD_VIEW_USER),
        )

    with get_connection() as conn:
        parent_row = conn.execute(
            "SELECT id FROM users WHERE username = ?",
            (DEMO_PARENT_USER,),
        ).fetchone()
        parent_id = parent_row["id"]

        conn.execute(
            "INSERT OR IGNORE INTO children (child_id, parent_id) VALUES (?, ?)",
            (DEMO_CHILD_ID, parent_id),
        )
        conn.execute(
            """
            INSERT OR IGNORE INTO devices (device_id, child_id, device_fingerprint)
            VALUES (?, ?, ?)
            """,
            (DEMO_DEVICE_ID, DEMO_CHILD_ID, DEMO_FINGERPRINT),
        )
        now_iso = datetime.now(timezone.utc).isoformat()
        conn.execute(
            """
            INSERT OR IGNORE INTO device_state (
                device_id, child_id, is_locked, reason, policy_id, updated_at
            )
            VALUES (?, ?, 0, 'Demo active', 'v1', ?)
            """,
            (DEMO_DEVICE_ID, DEMO_CHILD_ID, now_iso),
        )
        existing_events = conn.execute(
            "SELECT COUNT(*) AS cnt FROM events WHERE device_id = ?",
            (DEMO_DEVICE_ID,),
        ).fetchone()["cnt"]

    # Always ensure an HMAC-signed policy exists for the demo device
    if existing_events == 0:
        # Default 7x48 schedule: allow 07:00-21:00 (slots 14..41), block overnight
        default_schedule = [
            [1 if 14 <= slot < 42 else 0 for slot in range(48)]
            for _ in range(7)
        ]
        policy = save_policy(
            DEMO_DEVICE_ID,
            PolicyPayload(
                daily_limit_minutes=90,
                weekend_limit_minutes=120,
                blocked_apps=["game.exe", "robloxplayerbeta.exe"],
                blocked_domains=["facebook.com", "tiktok.com", "sim-restricted-01.example"],
                schedule=default_schedule,
            ),
        )
        with get_connection() as conn:
            conn.execute(
                """
                INSERT INTO audit_logs (
                    actor_id, actor_role, action, target_id,
                    ip_address, old_value, new_value, created_at
                )
                VALUES (?, 'parent', 'policy_update', ?, '127.0.0.1', '', ?, ?)
                """,
                (
                    parent_id,
                    DEMO_DEVICE_ID,
                    policy.model_dump_json(),
                    datetime.now(timezone.utc).isoformat(),
                ),
            )

        now = datetime.now(timezone.utc)
        sample_apps = [
            ("chrome.exe", 1800),
            ("winword.exe", 1200),
            ("scratch.exe", 1500),
        ]
        sample_domains = ["khanacademy.org", "hcmus.edu.vn", "vi.wikipedia.org", "youtubekids.com"]

        for day_offset in range(6, -1, -1):
            base_ts = now - timedelta(days=day_offset, hours=2)
            for app_name, dur in sample_apps:
                process_event(
                    Event(
                        ts=base_ts,
                        device_id=DEMO_DEVICE_ID,
                        child_id=DEMO_CHILD_ID,
                        type="app_start",
                        subject=app_name,
                        duration_sec=0,
                        policy_id=f"v{policy.policy_version}",
                    )
                )
                process_event(
                    Event(
                        ts=base_ts + timedelta(seconds=dur),
                        device_id=DEMO_DEVICE_ID,
                        child_id=DEMO_CHILD_ID,
                        type="app_stop",
                        subject=app_name,
                        duration_sec=dur,
                        policy_id=f"v{policy.policy_version}",
                    )
                )
            for dom in sample_domains:
                process_event(
                    Event(
                        ts=base_ts + timedelta(minutes=5),
                        device_id=DEMO_DEVICE_ID,
                        child_id=DEMO_CHILD_ID,
                        type="domain_query",
                        subject=dom,
                        duration_sec=0,
                        policy_id=f"v{policy.policy_version}",
                    )
                )
            process_event(
                Event(
                    ts=base_ts + timedelta(minutes=15),
                    device_id=DEMO_DEVICE_ID,
                    child_id=DEMO_CHILD_ID,
                    type="blocked_domain",
                    subject="sim-restricted-01.example",
                    duration_sec=0,
                    policy_id=f"v{policy.policy_version}",
                )
            )

        process_event(
            Event(
                ts=now - timedelta(minutes=20),
                device_id=DEMO_DEVICE_ID,
                child_id=DEMO_CHILD_ID,
                type="unlock_request",
                subject="Em xin thêm 15 phút làm xong bài tập Toán trên OLM",
                duration_sec=0,
                policy_id=f"v{policy.policy_version}",
            )
        )

    return {
        "parent_username": DEMO_PARENT_USER,
        "parent_password": DEMO_PARENT_PASS,
        "child_view_username": DEMO_CHILD_VIEW_USER,
        "child_view_password": DEMO_CHILD_VIEW_PASS,
        "child_id": DEMO_CHILD_ID,
        "device_id": DEMO_DEVICE_ID,
    }


if __name__ == "__main__":
    info = seed_demo_data()
    print(json.dumps(info, indent=2, ensure_ascii=False))
