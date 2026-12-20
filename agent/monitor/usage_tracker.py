from datetime import datetime, timezone
import time
from typing import Callable


WARNING_THRESHOLDS_SEC = (600, 300, 60)  # 10 min, 5 min, 1 min
CLOCK_TAMPER_THRESHOLD_SEC = 300  # 5 minutes backward/forward jump


class UsageTracker:
    """Tracks active screen time using a monotonic clock to prevent clock tampering (F1/M6)."""

    def __init__(
        self,
        daily_limit_minutes: int = 120,
        weekend_limit_minutes: int = 120,
        idle_timeout_sec: int = 300,
        grace_period_sec: int = 60,
        on_event: Callable[[str, str, int], None] | None = None,
        on_lock_action: Callable[[str], None] | None = None,
    ):
        self.daily_limit_minutes = daily_limit_minutes
        self.weekend_limit_minutes = weekend_limit_minutes
        self.idle_timeout_sec = idle_timeout_sec
        self.grace_period_sec = grace_period_sec
        self.on_event = on_event
        self.on_lock_action = on_lock_action

        self._used_sec: float = 0.0
        self._extra_sec: float = 0.0
        self._last_tick_mono: float = time.monotonic()
        self._last_wall_ts: float = time.time()
        self._current_date: str = datetime.now(timezone.utc).date().isoformat()
        self._warned_thresholds: set[int] = set()
        self._grace_started_mono: float | None = None
        self._locked: bool = False
        self._lock_reason: str = ""
        self.clock_tamper_detected: bool = False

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

    @property
    def lock_reason(self) -> str:
        return self._lock_reason

    def sync_server_time(self, server_time_iso: str, clock_skew_sec: int):
        """Use trusted server date for daily rollover and flag large clock tampering (M6)."""
        if abs(clock_skew_sec) >= CLOCK_TAMPER_THRESHOLD_SEC:
            self.clock_tamper_detected = True
            if self.on_event:
                self.on_event("quota_warning", f"clock_skew_detected:{clock_skew_sec}s", abs(clock_skew_sec))
        try:
            server_date = datetime.fromisoformat(server_time_iso).date().isoformat()
            # Only roll over forward when server confirms a newer calendar day
            if server_date > self._current_date:
                self._reset_daily_counters(server_date)
        except ValueError:
            pass

    def _reset_daily_counters(self, new_date: str):
        self._current_date = new_date
        self._used_sec = 0.0
        self._extra_sec = 0.0
        self._warned_thresholds.clear()
        self._grace_started_mono = None
        self._locked = False
        self._lock_reason = ""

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
        if self.on_lock_action:
            self.on_lock_action(reason)

    def force_unlock(self, reason: str = "Unlocked by parent"):
        self._locked = False
        self._grace_started_mono = None
        self._lock_reason = ""
        if self.on_event:
            self.on_event("override_granted", reason, 0)

    def tick(self, idle_sec: float = 0.0, session_locked: bool = False):
        now_mono = time.monotonic()
        now_wall = time.time()
        elapsed = max(0.0, now_mono - self._last_tick_mono)
        wall_delta = now_wall - self._last_wall_ts
        self._last_tick_mono = now_mono
        self._last_wall_ts = now_wall

        # Detect backward or excessive forward system clock jumps (F1/M6)
        if abs(wall_delta - elapsed) >= CLOCK_TAMPER_THRESHOLD_SEC:
            self.clock_tamper_detected = True
            if self.on_event:
                self.on_event("quota_warning", "system_clock_tampered", int(abs(wall_delta - elapsed)))

        # Only advance calendar day forward (never reset quota if user turns clock backward!)
        today = datetime.now(timezone.utc).date().isoformat()
        if today > self._current_date and not self.clock_tamper_detected:
            self._reset_daily_counters(today)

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
