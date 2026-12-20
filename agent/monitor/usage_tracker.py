from datetime import datetime
import time
from typing import Callable


WARNING_THRESHOLDS_SEC = (600, 300, 60)  # 10 min, 5 min, 1 min


class UsageTracker:
    """Tracks active screen time using a monotonic clock to prevent clock tampering."""

    def __init__(
        self,
        daily_limit_minutes: int = 120,
        weekend_limit_minutes: int = 120,
        idle_timeout_sec: int = 300,
        grace_period_sec: int = 60,
        on_event: Callable[[str, str, int], None] | None = None,
    ):
        self.daily_limit_minutes = daily_limit_minutes
        self.weekend_limit_minutes = weekend_limit_minutes
        self.idle_timeout_sec = idle_timeout_sec
        self.grace_period_sec = grace_period_sec
        self.on_event = on_event

        self._used_sec: float = 0.0
        self._extra_sec: float = 0.0
        self._last_tick_mono: float = time.monotonic()
        self._current_date: str = datetime.now().date().isoformat()
        self._warned_thresholds: set[int] = set()
        self._grace_started_mono: float | None = None
        self._locked: bool = False
        self._lock_reason: str = ""

    def update_limits(self, daily_limit_minutes: int, weekend_limit_minutes: int | None = None):
        self.daily_limit_minutes = daily_limit_minutes
        self.weekend_limit_minutes = (
            weekend_limit_minutes if weekend_limit_minutes is not None else daily_limit_minutes
        )

    def current_limit_sec(self, now: datetime | None = None) -> int:
        dt = now or datetime.now()
        is_weekend = dt.weekday() >= 5
        limit_min = self.weekend_limit_minutes if is_weekend else self.daily_limit_minutes
        return int(limit_min * 60 + self._extra_sec)

    @property
    def used_seconds(self) -> int:
        return int(self._used_sec)

    @property
    def remaining_seconds(self) -> int:
        return max(0, self.current_limit_sec() - self.used_seconds)

    @property
    def is_locked(self) -> bool:
        return self._locked

    def add_extra_minutes(self, minutes: int, reason: str = "Parent granted extra time"):
        self._extra_sec += max(0, minutes) * 60
        self._locked = False
        self._grace_started_mono = None
        self._lock_reason = ""
        if self.on_event:
            self.on_event("override_granted", reason, minutes * 60)

    def force_lock(self, reason: str = "Locked by parent"):
        self._locked = True
        self._lock_reason = reason
        if self.on_event:
            self.on_event("locked", reason, 0)

    def force_unlock(self, reason: str = "Unlocked by parent"):
        self._locked = False
        self._grace_started_mono = None
        self._lock_reason = ""
        if self.on_event:
            self.on_event("override_granted", reason, 0)

    def tick(self, idle_sec: float = 0.0, session_locked: bool = False):
        now_mono = time.monotonic()
        elapsed = max(0.0, now_mono - self._last_tick_mono)
        self._last_tick_mono = now_mono

        today = datetime.now().date().isoformat()
        if today != self._current_date:
            self._current_date = today
            self._used_sec = 0.0
            self._extra_sec = 0.0
            self._warned_thresholds.clear()
            self._grace_started_mono = None
            self._locked = False

        if self._locked or session_locked or idle_sec >= self.idle_timeout_sec:
            return

        self._used_sec += elapsed
        remaining = self.remaining_seconds

        for threshold in WARNING_THRESHOLDS_SEC:
            if remaining <= threshold and threshold not in self._warned_thresholds:
                self._warned_thresholds.add(threshold)
                if self.on_event:
                    self.on_event("quota_warning", f"{threshold // 60}m_remaining", remaining)

        if remaining <= 0:
            if self._grace_started_mono is None:
                self._grace_started_mono = now_mono
            elif now_mono - self._grace_started_mono >= self.grace_period_sec:
                self.force_lock("Daily screen-time quota reached")
