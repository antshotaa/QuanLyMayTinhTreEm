from collections import deque
from datetime import datetime, timezone
import threading
import time

from agent.api.client import APIClientError, AgentAPIClient
from agent.api.command_listener import CommandListener
from agent.config import settings
from agent.enforcement.policy_enforcer import PolicyEnforcer, PolicyVerificationError
from agent.monitor.process_monitor import ProcessMonitor
from agent.monitor.usage_tracker import UsageTracker
from agent.monitor.windows_platform import (
    get_idle_seconds,
    is_workstation_locked,
    lock_workstation,
)
from agent.network.dns_proxy import LocalDNSProxy
from agent.network.domain_usage import DomainUsageTracker
from agent.network.windows_dns import WindowsDNSManager, WindowsDNSConfigurationError
from agent.storage.local_store import init_db


class OpenGuardAgent:
    """Main agent coordinator connecting policy, monitoring, DNS proxy, IPC, and server sync."""

    def __init__(
        self,
        child_id: str = "",
        dns_port: int = 53,
        enforce_os_lock: bool = True,
    ):
        init_db()
        self.child_id = child_id
        self.enforce_os_lock = enforce_os_lock
        self.api = AgentAPIClient()
        credentials = self.api.get_credentials()
        device_id = credentials.get("device_id", "") if credentials else ""
        self._notif_lock = threading.Lock()
        self._notifications: deque[dict] = deque(maxlen=50)
        self._recent_requests: deque[dict] = deque(maxlen=15)
        self._processed_command_ids: deque[str] = deque(maxlen=200)
        self._processed_command_set: set[str] = set()
        self._schedule_locked: bool = False

        self.dns_proxy = LocalDNSProxy(
            listen_port=dns_port,
            on_event=self._on_dns_event,
        )
        self.windows_dns = WindowsDNSManager(
            settings.data_dir / "windows_dns_state.json"
        )
        self._windows_dns_active = False
        self.process_monitor = ProcessMonitor(on_event=self._on_monitor_event)
        self.usage_tracker = UsageTracker(
            on_event=self._on_monitor_event,
            on_lock_action=self._on_lock_action,
            device_id=device_id,
        )
        self.domain_usage = DomainUsageTracker(on_session=self._on_domain_usage)
        self.enforcer = PolicyEnforcer(
            dns_proxy=self.dns_proxy,
            process_monitor=self.process_monitor,
            usage_tracker=self.usage_tracker,
        )
        self.command_listener = CommandListener(
            token_provider=self._get_access_token,
            on_command=self.enforcer.handle_command,
        )
        self._stop_event = threading.Event()

    def _get_access_token(self) -> str | None:
        creds = self.api.get_credentials()
        return creds["access_token"] if creds else None

    def _push_notification(
        self,
        kind: str,
        title: str,
        subject: str,
        reason: str,
        rule_owner: str = "Phụ huynh",
    ):
        item = {
            "kind": kind,
            "title": title,
            "subject": subject,
            "reason": reason,
            "rule_owner": rule_owner,
            "ts": datetime.now(timezone.utc).isoformat(),
        }
        with self._notif_lock:
            self._notifications.append(item)

    def pop_notifications(self) -> list[dict]:
        with self._notif_lock:
            items = list(self._notifications)
            self._notifications.clear()
            return items

    def get_status(self) -> dict:
        with self._notif_lock:
            reqs = list(self._recent_requests)
        return {
            "is_locked": self.usage_tracker.is_locked,
            "lock_reason": self.usage_tracker.lock_reason,
            "used_seconds": self.usage_tracker.used_seconds,
            "remaining_seconds": self.usage_tracker.remaining_seconds,
            "policy_version": self.enforcer.current_version,
            "dashboard_url": f"{settings.server_url}/dashboard/",
            "recent_requests": reqs,
        }

    def submit_child_request(self, event_type: str, subject: str):
        with self._notif_lock:
            self._recent_requests.appendleft(
                {
                    "type": event_type,
                    "subject": subject,
                    "status": "Đã gửi tới ba mẹ",
                    "ts": datetime.now(timezone.utc).isoformat(),
                }
            )
        self._emit_event(event_type, subject, 0)

    def _on_lock_action(self, reason: str):
        self._push_notification(
            kind="locked",
            title="Hết giờ hoặc máy tạm khóa",
            subject="Màn hình máy tính",
            reason=reason,
            rule_owner="Phụ huynh",
        )
        lock_workstation(dry_run=not self.enforce_os_lock)

    def _emit_event(self, event_type: str, subject: str, duration_sec: int = 0):
        creds = self.api.get_credentials()
        if not creds or not creds.get("device_id") or not self.child_id:
            return
        event = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "device_id": creds["device_id"],
            "child_id": self.child_id,
            "type": event_type,
            "subject": subject,
            "duration_sec": duration_sec,
            "policy_id": f"v{self.enforcer.current_version}",
        }
        self.api.enqueue_event(event)

    def _on_domain_usage(self, subject: str, duration_sec: int):
        self._emit_event("domain_usage", subject, duration_sec)

    def _on_dns_event(self, event_type: str, subject: str):
        if event_type == "domain_query":
            self.domain_usage.record(subject)
        if event_type == "blocked_domain":
            self._push_notification(
                kind="blocked_domain",
                title="Trang web tạm thời bị chặn",
                subject=subject,
                reason="Tên miền thuộc danh sách hoặc nhóm nội dung hạn chế theo độ tuổi.",
                rule_owner="Phụ huynh",
            )
        self._emit_event(event_type, subject, 0)

    def _on_monitor_event(self, event_type: str, subject: str, duration_sec: int):
        if event_type == "blocked_app":
            self._push_notification(
                kind="blocked_app",
                title="Ứng dụng tạm thời bị chặn",
                subject=subject,
                reason="Ứng dụng nằm trong danh sách hạn chế do phụ huynh cài đặt.",
                rule_owner="Phụ huynh",
            )
        elif event_type == "quota_warning":
            self._push_notification(
                kind="quota_warning",
                title="Cảnh báo thời gian sử dụng",
                subject=subject,
                reason=f"Sắp hết thời gian dùng máy hôm nay ({subject}). Hãy lưu bài làm nhé!",
                rule_owner="Hệ thống OpenGuard Kids",
            )
        elif event_type == "override_granted":
            self._push_notification(
                kind="override_granted",
                title="Phản hồi từ ba mẹ",
                subject=subject,
                reason=f"Ba mẹ đã cập nhật quyền sử dụng: {subject}",
                rule_owner="Phụ huynh",
            )
        self._emit_event(event_type, subject, duration_sec)

    def sync_with_server(self):
        try:
            hb = self.api.send_heartbeat(
                status="locked" if self.usage_tracker.is_locked else "active",
                quota_used_sec=self.usage_tracker.used_seconds,
                policy_version=self.enforcer.current_version,
            )
            self.enforcer.last_sync_at = datetime.now(timezone.utc)
            if hb.get("child_id"):
                self.child_id = hb["child_id"]
            if hb.get("server_time"):
                self.usage_tracker.sync_server_time(
                    hb["server_time"], int(hb.get("clock_skew_sec", 0))
                )
            for cmd in hb.get("commands", []):
                cmd_id = str(cmd.get("id") or cmd.get("command_id") or "")
                if cmd_id and cmd_id in self._processed_command_set:
                    continue
                self.enforcer.handle_command(cmd)
                if cmd_id:
                    if len(self._processed_command_ids) >= self._processed_command_ids.maxlen:
                        oldest = self._processed_command_ids.popleft()
                        self._processed_command_set.discard(oldest)
                    self._processed_command_ids.append(cmd_id)
                    self._processed_command_set.add(cmd_id)
            if hb.get("policy_outdated"):
                policy = self.api.fetch_policy()
                self.enforcer.apply_policy(policy, verify=True)
                if self._windows_dns_active:
                    try:
                        self.windows_dns.flush_cache()
                    except WindowsDNSConfigurationError as exc:
                        print(f"Cảnh báo: không thể xóa DNS cache sau khi cập nhật policy: {exc}")
            self.api.flush_event_queue()
        except (APIClientError, PolicyVerificationError):
            self.enforcer.check_offline_policy_expiry()

    def start(self, enable_dns_proxy: bool = True):
        self.enforcer.load_cached_policy()
        # Fetch the enrolled device's current policy before redirecting Windows DNS.
        # Otherwise a freshly paired device can start the proxy with an empty blocklist.
        self.sync_with_server()
        if enable_dns_proxy:
            self.dns_proxy.start()
            try:
                self._windows_dns_active = self.windows_dns.apply()
                if self._stop_event.is_set():
                    self.windows_dns.restore()
                    self._windows_dns_active = False
                    self.dns_proxy.stop()
                    return
                self._push_notification(
                    kind="dns_filter_active",
                    title="Đã bật lọc website toàn hệ thống",
                    subject="Windows DNS",
                    reason="DNS của Windows đang được chuyển qua OpenGuard Kids DNS Proxy.",
                    rule_owner="OpenGuard Kids",
                )
            except WindowsDNSConfigurationError as exc:
                message = (
                    "DNS Proxy đang chạy nội bộ nhưng chưa được gắn vào DNS Windows. "
                    "Hãy chạy Agent/Service bằng quyền Administrator. "
                    f"Chi tiết: {exc}"
                )
                print(f"Cảnh báo: {message}")
                self._windows_dns_active = False
                
                self._push_notification(
                    kind="dns_filter_warning",
                    title="Chưa bật được lọc website toàn hệ thống",
                    subject="Windows DNS",
                    reason=message,
                    rule_owner="OpenGuard Kids",
                )
        else:
            # If DNS filtering was disabled for this run, remove a stale NRPT
            # redirection left by a previous unclean shutdown (when elevated).
            try:
                self.windows_dns.restore()
            except WindowsDNSConfigurationError as exc:
                print(f"Cảnh báo: không thể khôi phục cấu hình DNS cũ: {exc}")

        self.command_listener.start()

        last_heartbeat = 0.0
        while not self._stop_event.is_set():
            session_locked = is_workstation_locked()
            self.process_monitor.poll_once()
            self.domain_usage.flush_expired()
            self.usage_tracker.tick(
                idle_sec=get_idle_seconds(),
                session_locked=session_locked,
            )

            in_schedule = self.enforcer.is_within_allowed_schedule()
            schedule_lock_reason = "Ngoài khung giờ cho phép trong lịch tuần"
            if not in_schedule and self.usage_tracker.has_extra_time:
                # Còn thời gian được cộng thêm: cho phép vượt lịch tuần
                self._schedule_locked = False

            elif not in_schedule:
                if not self.usage_tracker.is_locked:
                    self._schedule_locked = True
                    self.usage_tracker.force_lock(schedule_lock_reason)

            elif self._schedule_locked:
                # Chỉ mở khóa nếu nguyên nhân khóa thực sự là lịch tuần
                if (
                    self.usage_tracker.is_locked
                    and self.usage_tracker.lock_reason == schedule_lock_reason
                ):
                    self.usage_tracker.force_unlock(
                        "Đã đến khung giờ cho phép trong lịch tuần"
                    )

                self._schedule_locked = False

            # Re-enforce OS lock if agent is in locked state but child unlocked Windows manually
            if self.usage_tracker.is_locked and not session_locked and self.enforce_os_lock:
                lock_workstation(dry_run=False)

            now = time.monotonic()
            if now - last_heartbeat >= settings.heartbeat_interval:
                self.sync_with_server()
                last_heartbeat = now

            self._stop_event.wait(5.0)

    def stop(self):
        self._stop_event.set()
        self.command_listener.stop()
        self.process_monitor.stop()
        try:
            self.windows_dns.restore()
            self._windows_dns_active = False
        except WindowsDNSConfigurationError as exc:
            # The managed NRPT rule may still point to localhost. Warn loudly so
            # the administrator can run `python -m agent.network.windows_dns --restore`.
            print(f"LỖI: không khôi phục được DNS Windows khi Agent dừng: {exc}")
        self.dns_proxy.stop()
        # Stop DNS input before closing pending estimated domain sessions.
        self.domain_usage.flush_expired(force=True)
