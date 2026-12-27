import sqlite3
from contextlib import contextmanager
from agent.config import settings


@contextmanager
def get_connection():
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(settings.database_path)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def command_was_processed(key: str) -> bool:
    with get_connection() as conn:
        row = conn.execute(
            "SELECT 1 FROM processed_commands WHERE command_key = ?", (key,)
        ).fetchone()
    return row is not None


def mark_command_processed(key: str):
    with get_connection() as conn:
        conn.execute(
            "INSERT OR IGNORE INTO processed_commands (command_key) VALUES (?)",
            (key,),
        )


def init_db():
    with get_connection() as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS processed_commands (command_key TEXT PRIMARY KEY)"
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS agent_credentials (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                device_id TEXT NOT NULL,
                access_token BLOB,
                refresh_token BLOB,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS policy_cache (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                policy_version INTEGER NOT NULL,
                payload TEXT NOT NULL,
                signature TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS event_queue (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL UNIQUE,
                payload TEXT NOT NULL,
                created_at TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS usage_state (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                current_date TEXT NOT NULL,
                used_sec REAL NOT NULL DEFAULT 0.0,
                extra_sec REAL NOT NULL DEFAULT 0.0,
                updated_at TEXT NOT NULL
            )
            """
        )
        # Quota state must be isolated by enrolled device. The legacy usage_state
        # row has no device_id, so it is intentionally not copied into this table:
        # attributing it to a newly paired device could transfer another child's quota.
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS usage_state_by_device (
                device_id TEXT PRIMARY KEY,
                current_date TEXT NOT NULL,
                used_sec REAL NOT NULL DEFAULT 0.0,
                extra_sec REAL NOT NULL DEFAULT 0.0,
                updated_at TEXT NOT NULL
            )
            """
        )
