import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "events.db"

def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with get_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                password TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS events (
                ts TEXT NOT NULL,
                device_id TEXT NOT NULL,
                child_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                subject TEXT NOT NULL,
                duration_sec INTEGER NOT NULL DEFAULT 0,
                policy_id TEXT NOT NULL
            )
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
                policy_id TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'Pending',
                requested_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS policies (
                device_id TEXT PRIMARY KEY,
                daily_limit_minutes INTEGER NOT NULL DEFAULT 120,
                blocked_apps TEXT NOT NULL DEFAULT '[]',
                updated_at TEXT NOT NULL
            )
            """
        )
                
        conn.commit()