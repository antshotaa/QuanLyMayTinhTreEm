import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "events.db"

def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn

def init_db():
    with get_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'parent',
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                locked_until TEXT
            )
            """
        )
        existing_user_cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(users)").fetchall()
        }
        user_migrations = {
            "role": "TEXT NOT NULL DEFAULT 'parent'",
            "failed_attempts": "INTEGER NOT NULL DEFAULT 0",
            "locked_until": "TEXT",
            "linked_child_id": "TEXT",
        }
        for col_name, col_def in user_migrations.items():
            if col_name not in existing_user_cols:
                conn.execute(f"ALTER TABLE users ADD COLUMN {col_name} {col_def}")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS events (
                ts TEXT NOT NULL,
                device_id TEXT NOT NULL,
                child_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                subject TEXT NOT NULL,
                duration_sec INTEGER NOT NULL DEFAULT 0,
                policy_id TEXT NOT NULL,
                event_id TEXT
            )
            """
        )
        existing_event_cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(events)").fetchall()
        }
        if "event_id" not in existing_event_cols:
            conn.execute("ALTER TABLE events ADD COLUMN event_id TEXT")
        conn.execute(
            """
            CREATE UNIQUE INDEX IF NOT EXISTS idx_events_event_id
            ON events(event_id)
            WHERE event_id IS NOT NULL
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS active_sessions (
                device_id TEXT NOT NULL,
                child_id TEXT NOT NULL,
                subject TEXT NOT NULL,
                started_at TEXT NOT NULL,
                policy_id TEXT NOT NULL,
                PRIMARY KEY (device_id, subject)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS daily_stats (
                stat_date TEXT NOT NULL,
                device_id TEXT NOT NULL,
                child_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                subject TEXT NOT NULL,
                count INTEGER NOT NULL DEFAULT 0,
                duration_sec INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (stat_date, device_id, event_type, subject)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS device_state (
                device_id TEXT NOT NULL PRIMARY KEY,
                child_id TEXT NOT NULL,
                is_locked INTEGER NOT NULL DEFAULT 0,
                reason TEXT NOT NULL,
                policy_id TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS unlock_requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id TEXT NOT NULL,
                child_id TEXT NOT NULL,
                reason TEXT NOT NULL,
                request_type TEXT NOT NULL DEFAULT 'extra_time',
                policy_id TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'Pending',
                requested_at TEXT NOT NULL
            )
            """
        )
        request_cols = {row["name"] for row in conn.execute("PRAGMA table_info(unlock_requests)").fetchall()}
        if "request_type" not in request_cols:
            conn.execute("ALTER TABLE unlock_requests ADD COLUMN request_type TEXT NOT NULL DEFAULT 'extra_time'")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS policy (
                device_id TEXT PRIMARY KEY,
                daily_limit_minutes INTEGER NOT NULL DEFAULT 120,
                weekend_limit_minutes INTEGER NOT NULL DEFAULT 120,
                blocked_apps TEXT NOT NULL DEFAULT '[]',
                blocked_domains TEXT NOT NULL DEFAULT '[]',
                schedule TEXT NOT NULL DEFAULT '[]',
                policy_id TEXT NOT NULL DEFAULT 'default',
                policy_version INTEGER NOT NULL DEFAULT 1,
                signature TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL
            )
            """
        )
        # Safe column migration for existing databases created with older schema
        existing_policy_cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(policy)").fetchall()
        }
        policy_migrations = {
            "weekend_limit_minutes": "INTEGER NOT NULL DEFAULT 120",
            "blocked_domains": "TEXT NOT NULL DEFAULT '[]'",
            "schedule": "TEXT NOT NULL DEFAULT '[]'",
            "policy_version": "INTEGER NOT NULL DEFAULT 1",
            "signature": "TEXT NOT NULL DEFAULT ''",
        }
        for col_name, col_def in policy_migrations.items():
            if col_name not in existing_policy_cols:
                conn.execute(f"ALTER TABLE policy ADD COLUMN {col_name} {col_def}")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS auth_tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                token_type TEXT NOT NULL DEFAULT 'parent_access',
                device_id TEXT,
                expires_at TEXT NOT NULL,
                revoked_at TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS children (
                child_id TEXT PRIMARY KEY,
                parent_id INTEGER NOT NULL,
                FOREIGN KEY (parent_id) REFERENCES users(id)
            )
            """
        )

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS devices (
                device_id TEXT PRIMARY KEY,
                child_id TEXT NOT NULL,
                device_fingerprint TEXT NOT NULL UNIQUE,
                FOREIGN KEY (child_id) REFERENCES children(child_id)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS pairing_codes (
                code TEXT PRIMARY KEY,
                parent_id INTEGER NOT NULL,
                child_id TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                used INTEGER DEFAULT 0
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS device_heartbeats (
                device_id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                quota_used_sec INTEGER NOT NULL DEFAULT 0,
                policy_version INTEGER NOT NULL DEFAULT 1,
                client_time TEXT NOT NULL,
                server_time TEXT NOT NULL,
                clock_skew_sec INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS daily_device_usage (
                device_id TEXT NOT NULL,
                child_id TEXT NOT NULL,
                stat_date TEXT NOT NULL,
                total_sec INTEGER NOT NULL DEFAULT 0,
                last_quota_used_sec INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (device_id, stat_date)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS device_commands (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id TEXT NOT NULL,
                command TEXT NOT NULL,
                payload TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL,
                delivered_at TEXT,
                acked_at TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor_id INTEGER NOT NULL,
                actor_role TEXT NOT NULL,
                action TEXT NOT NULL,
                target_id TEXT NOT NULL,
                ip_address TEXT NOT NULL DEFAULT '',
                old_value TEXT NOT NULL DEFAULT '',
                new_value TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            )
            """
        )
        conn.commit()