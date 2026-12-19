import os
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

def get_positive_int(name: str, default: int) -> int:
    """Read a positive integer from environment variables."""
    value = os.getenv(name)

    if value is None:
        return default

    try:
        result = int(value)
    except ValueError as exc:
        raise ValueError(
            f"{name} must be a valid integer"
        ) from exc
    if result <= 0:
        raise ValueError(f"{name} must be greater than 0")
    return result

def get_data_directory() -> Path:
    """Get the directory used to store local Agent data."""
    custom_path = os.getenv("OGK_DATA_DIR")
    if custom_path:
        return Path(custom_path).expanduser()

    if os.name == "nt":
        program_data = os.getenv("PROGRAMDATA")

        if program_data:
            return Path(program_data) / "OpenGuardKids"

    return Path.home() / ".openguard-kids"

def validate_server_url(url: str) -> str:
    """Validate and normalize the Server URL."""
    url = url.strip().rstrip("/")
    parsed = urlsplit(url)

    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Invalid Server URL")

    if parsed.query or parsed.fragment:
        raise ValueError("Server URL must not contain query or fragment")

    try:
        _ = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid Server URL port") from exc

    return url


@dataclass(frozen=True)
class AgentSettings:
    server_url: str
    request_timeout: int
    heartbeat_interval: int
    reconnect_initial_delay: int
    reconnect_max_delay: int
    event_batch_size: int
    data_dir: Path

    @property
    def database_path(self) -> Path:
        return self.data_dir / "agent.db"


def load_settings() -> AgentSettings:
    return AgentSettings(
        server_url=validate_server_url(
            os.getenv(
                "OGK_SERVER_URL",
                "http://127.0.0.1:8000"
            )
        ),
        request_timeout=get_positive_int("OGK_REQUEST_TIMEOUT", 10),
        heartbeat_interval=get_positive_int("OGK_HEARTBEAT_INTERVAL", 60),
        reconnect_initial_delay=get_positive_int("OGK_RECONNECT_INITIAL_DELAY", 5),
        reconnect_max_delay=get_positive_int("OGK_RECONNECT_MAX_DELAY", 60),
        event_batch_size=get_positive_int("OGK_EVENT_BATCH_SIZE", 100),
        data_dir=get_data_directory()
    )

settings = load_settings()
