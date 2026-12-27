from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Callable


@dataclass
class _DomainSession:
    started_mono: float
    last_seen_mono: float


class DomainUsageTracker:
    """Estimate domain activity from DNS lookups; this is not browser foreground time."""

    IDLE_TIMEOUT_SEC = 90.0
    MIN_ESTIMATED_SEC = 30

    def __init__(
        self,
        on_session: Callable[[str, int], None],
        idle_timeout_sec: float = IDLE_TIMEOUT_SEC,
        minimum_estimated_sec: int = MIN_ESTIMATED_SEC,
    ):
        self.on_session = on_session
        self.idle_timeout_sec = max(1.0, float(idle_timeout_sec))
        self.minimum_estimated_sec = max(1, int(minimum_estimated_sec))
        self._lock = threading.Lock()
        self._sessions: dict[str, _DomainSession] = {}

    def record(self, domain: str, now: float | None = None):
        key = str(domain or "").strip().lower().rstrip(".")
        if not key:
            return
        current = time.monotonic() if now is None else float(now)
        expired: list[tuple[str, int]] = []
        with self._lock:
            previous = self._sessions.get(key)
            if previous and current - previous.last_seen_mono >= self.idle_timeout_sec:
                expired.append((key, self._duration(previous)))
                self._sessions[key] = _DomainSession(current, current)
            elif previous:
                previous.last_seen_mono = current
            else:
                self._sessions[key] = _DomainSession(current, current)
        for item in expired:
            self.on_session(*item)

    def _duration(self, session: _DomainSession) -> int:
        observed = max(0.0, session.last_seen_mono - session.started_mono)
        return max(self.minimum_estimated_sec, int(observed) + self.minimum_estimated_sec)

    def clear(self):
        """Bỏ các phiên đang mở mà không ghi lại."""
        with self._lock:
            self._sessions.clear()

    def flush_expired(self, now: float | None = None, force: bool = False):
        current = time.monotonic() if now is None else float(now)
        completed: list[tuple[str, int]] = []
        with self._lock:
            for domain, session in list(self._sessions.items()):
                if force or current - session.last_seen_mono >= self.idle_timeout_sec:
                    completed.append((domain, self._duration(session)))
                    del self._sessions[domain]
        for item in completed:
            self.on_session(*item)
