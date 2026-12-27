from datetime import datetime
import traceback
import time
from typing import Callable

from agent.storage.local_store import get_connection, init_db


WARNING_THRESHOLDS_SEC = (600, 300, 60)  # 10 min, 5 min, 1 min
CLOCK_TAMPER_THRESHOLD_SEC = 300  # 5 minutes backward/forward jump


class UsageTracker:
    """Tracks active screen time using a monotonic clock and persists daily quota locally (F1/M6)."""

    def __init__(
        self,
        daily_limit_minutes: int = 120,
        weekend_limit_minutes: int = 120,
        idle_timeout_sec: int = 300,
        grace_period_sec: int = 60,
        on_event: Callable[[str, str, int], None] | None = None,
        on_lock_action: Callable[[str], None] | None = None,
        persist: bool = True,
        device_id: str | None = None,
    ):
        self.daily_limit_minutes = daily_limit_minutes
        self.weekend_limit_minutes = weekend_limit_minutes
        self.idle_timeout_sec = idle_timeout_sec
        self.grace_period_sec = grace_period_sec
        self.on_event = on_event
        self.on_lock_action = on_lock_action
        self.persist = persist
        self.device_id = (device_id or "__unpaired__").strip() or "__unpaired__"

        self._used_sec: float = 0.0
        self._extra_sec: float = 0.0
        self._last_tick_mono: float = time.monotonic()
        self._last_wall_ts: float = time.time()
        self._last_persist_mono: float = self._last_tick_mono
        self._current_date: str = self._today_local_iso()
        self._warned_thresholds: set[int] = set()
        self._grace_started_mono: float | None = None
        self._locked: bool = False
        self._lock_reason: str = ""
        self.clock_tamper_detected: bool = False

        if self.persist:
            init_db()
            self._load_state()

    @staticmethod
    def _today_local_iso() -> str:
        """Use local system date (e.g. Asia/Ho_Chi_Minh UTC+7) instead of UTC for daily rollover."""
        return datetime.now().astimezone().date().isoformat()

    def _load_state(self):
        with get_connection() as conn:
            row = conn.execute(
                """SELECT current_date, used_sec, extra_sec
                   FROM usage_state_by_device WHERE device_id = ?""",
                (self.device_id,),
            ).fetchone()
        if row is None:
            return
        saved_date = str(row["current_date"])
        today = self._today_local_iso()
        if saved_date == today:
            self._current_date = saved_date
            self._used_sec = float(row["used_sec"] or 0.0)
            self._extra_sec = float(row["extra_sec"] or 0.0)
        elif saved_date > today:
            # Clock was turned backward across midnight; keep previous usage to prevent bypass
            self._current_date = saved_date
            self._used_sec = float(row["used_sec"] or 0.0)
            self._extra_sec = float(row["extra_sec"] or 0.0)
            self.clock_tamper_detected = True

    def _save_state(self):
        if not self.persist:
            return
        now_iso = datetime.now().astimezone().isoformat()
        with get_connection() as conn:
            conn.execute(
                """
                INSERT INTO usage_state_by_device (
                    device_id, current_date, used_sec, extra_sec, updated_at
                )
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(device_id) DO UPDATE SET
                    current_date = excluded.current_date,
                    used_sec = excluded.used_sec,
                    extra_sec = excluded.extra_sec,
                    updated_at = excluded.updated_at
                """,
                (self.device_id, self._current_date, float(self._used_sec), float(self._extra_sec), now_iso),
            )

    def update_limits(self, daily_limit_minutes: int, weekend_limit_minutes: int | None = None):
        self.daily_limit_minutes = daily_limit_minutes
        self.weekend_limit_minutes = (
            weekend_limit_minutes if weekend_limit_minutes is not None else daily_limit_minutes
        )

    def current_limit_sec(self, now: datetime | None = None) -> int:
        dt = now or datetime.now().astimezone()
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
    def extra_seconds_remaining(self) -> int:
        """Số giây thuộc phần thời gian được cộng thêm vẫn còn."""
        dt = datetime.now().astimezone()
        is_weekend = dt.weekday() >= 5

        base_limit_minutes = (
            self.weekend_limit_minutes
            if is_weekend
            else self.daily_limit_minutes
        )
        base_remaining = max(
            0,
            base_limit_minutes * 60 - self.used_seconds
        )
        total_remaining = self.remaining_seconds
        return max(0, total_remaining - base_remaining)
    
    @property
    def has_extra_time(self) -> bool:
        """Kiểm tra còn thời gian được phụ huynh cộng thêm hay không."""
        return self.extra_seconds_remaining > 0
    
    @property
    def is_locked(self) -> bool:
        return self._locked

    @property
    def lock_reason(self) -> str:
        return self._lock_reason

    def sync_server_time(self, server_time_iso: str, clock_skew_sec: int):
        """Use trusted server date (converted to local timezone) for daily rollover and flag tampering."""
        if abs(clock_skew_sec) >= CLOCK_TAMPER_THRESHOLD_SEC:
            self.clock_tamper_detected = True
            if self.on_event:
                self.on_event("quota_warning", f"clock_skew_detected:{clock_skew_sec}s", abs(clock_skew_sec))
        try:
            server_dt = datetime.fromisoformat(server_time_iso)
            if server_dt.tzinfo is not None:
                server_date = server_dt.astimezone().date().isoformat()
            else:
                server_date = server_dt.date().isoformat()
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
        self._save_state()

    def reset_usage(self):
        """Phụ huynh xóa dữ liệu: bộ đếm hôm nay về 0, giữ lệnh khóa thủ công."""
        self._used_sec = 0.0
        self._extra_sec = 0.0
        self._warned_thresholds.clear()
        self._grace_started_mono = None
        if self._lock_reason == "Daily screen-time quota reached":
            self._locked = False
            self._lock_reason = ""
        self._save_state()

    def add_extra_minutes(self, minutes: int, reason: str = "Parent granted extra time"):
        self._extra_sec += max(0, minutes) * 60
        self._locked = False
        self._grace_started_mono = None
        self._lock_reason = ""
        self._save_state()
        if self.on_event:
            self.on_event("override_granted", reason, minutes * 60)

    def force_lock(self, reason: str = "Locked by parent"):
        self._locked = True
        self._lock_reason = reason
        self._save_state()

        if self.on_event:
            self.on_event("locked", reason, 0)

        if self.on_lock_action:
            self.on_lock_action(reason)

    def force_unlock(self, reason: str = "Unlocked by parent"):
        self._locked = False
        self._grace_started_mono = None
        self._lock_reason = ""
        self._save_state()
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

        # Only advance calendar day forward using local timezone
        today = self._today_local_iso()
        if today > self._current_date and not self.clock_tamper_detected:
            self._reset_daily_counters(today)

        if self._locked or session_locked or idle_sec >= self.idle_timeout_sec:
            return

        self._used_sec += elapsed
        if now_mono - self._last_persist_mono >= 15.0:
            self._save_state()
            self._last_persist_mono = now_mono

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
