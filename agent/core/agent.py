from collections import deque
from datetime import datetime, timezone
import threading
import time
import ctypes
import os
import queue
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
from agent.storage.local_store import command_was_processed, init_db, mark_command_processed


# Một trang web có thể gửi hàng chục truy vấn DNS tới cùng một miền bị chặn.
BLOCK_POPUP_COOLDOWN_SEC = 300
BLOCK_EVENT_COOLDOWN_SEC = 60
CATEGORY_LABELS = {
    "social_media": "Mạng xã hội",
    "games": "Trò chơi",
    "age_inappropriate": "Nội dung không phù hợp lứa tuổi",
}


class OpenGuardAgent:
    """Main agent coordinator connecting policy, monitoring, DNS proxy, IPC, and server sync."""

    def __init__(
        self,
        child_id: str = "",
        dns_port: int = 53,
        enforce_os_lock: bool = True,
    ):
        init_db()
        self._instance_mutex_handle = None
        self._instance_mutex_kernel32 = None
        self._instance_mutex_conflict = False
        self.child_id = child_id
        self.enforce_os_lock = enforce_os_lock
        self.api = AgentAPIClient()
        credentials = self.api.get_credentials()
        device_id = credentials.get("device_id", "") if credentials else ""
        self.device_id = device_id
        self._notif_lock = threading.Lock()
        self._notifications: deque[dict] = deque(maxlen=50)
        self._recent_requests: deque[dict] = deque(maxlen=15)
        self._command_lock = threading.Lock()
        self._schedule_locked: bool = False
        self._policy_sync_ok = False
        self._blocked_popup_at: dict[str, float] = {}
        self._blocked_event_at: dict[str, float] = {}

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
            on_command=self._run_command,
        )
        self._stop_event = threading.Event()
        self._dns_event_queue = queue.Queue(maxsize=4096)
        self._dns_events_stop = threading.Event()

        self._dns_event_thread = threading.Thread(
            target=self._dns_event_worker,
            name="ogk-dns-events",
            daemon=True,
        )
        self._dns_event_thread.start()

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
        """
        Không thực hiện SQLite hoặc xử lý nặng trong DNS worker.
        Chỉ đưa sự kiện vào hàng đợi trong bộ nhớ.
        """
        try:
            self._dns_event_queue.put_nowait(
                (event_type, subject)
            )
        except queue.Full:
            # Chỉ mất một bản ghi thống kê, không làm DNS bị treo.
            pass


    def _dns_event_worker(self):
        while (
            not self._dns_events_stop.is_set()
            or not self._dns_event_queue.empty()
        ):
            try:
                event_type, subject = self._dns_event_queue.get(
                    timeout=0.2
                )
            except queue.Empty:
                continue

            try:
                self._process_dns_event(event_type, subject)
            except Exception as exc:
                print(f"[DNS] Event worker error: {exc}")
            finally:
                self._dns_event_queue.task_done()


    def _process_dns_event(self, event_type: str, subject: str):
        if event_type == "domain_query":
            self.domain_usage.record(subject)

        elif event_type == "blocked_domain":
            now = time.monotonic()
            if self._cooldown_passed(
                self._blocked_popup_at, subject, now, BLOCK_POPUP_COOLDOWN_SEC
            ):
                category = self.dns_proxy.category_block(subject)
                rule_owner = "Phụ huynh"
                reason = "Tên miền nằm trong danh sách hạn chế."
                if category:
                    label = CATEGORY_LABELS.get(category, category)
                    reason = f"Tên miền thuộc nhóm {label} đang bị chặn."
                    if self.enforcer.current_policy.get("blocked_categories") is None:
                        rule_owner = "Mặc định cho lứa tuổi 6–11"
                self._push_notification(
                    kind="blocked_domain",
                    title="Trang web tạm thời bị chặn",
                    subject=subject,
                    reason=(
                        f"{reason} Có thể trang em đang xem hoặc "
                        "Windows tự kết nối tới miền này."
                    ),
                    rule_owner=rule_owner,
                )
            if not self._cooldown_passed(
                self._blocked_event_at, subject, now, BLOCK_EVENT_COOLDOWN_SEC
            ):
                return

        self._emit_event(event_type, subject, 0)

    @staticmethod
    def _cooldown_passed(
        seen: dict[str, float], key: str, now: float, cooldown: float
    ) -> bool:
        last = seen.get(key)
        if last is not None and now - last < cooldown:
            return False
        seen[key] = now
        return True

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

    def _run_command(self, cmd: dict):
        """Chạy mỗi lệnh đúng một lần, kể cả sau khi Agent khởi động lại."""
        cmd_id = cmd.get("id") or cmd.get("command_id")
        key = f"{self.device_id}|{cmd_id}" if cmd_id else ""
        with self._command_lock:
            if key and command_was_processed(key):
                return
            if cmd.get("command") == "wipe_local_data":
                self._forget_activity()
            self.enforcer.handle_command(cmd)
            if key:
                mark_command_processed(key)

    def _forget_activity(self):
        """Xóa dấu vết hoạt động đang nằm trong bộ nhớ Agent."""
        while True:
            try:
                self._dns_event_queue.get_nowait()
            except queue.Empty:
                break
            self._dns_event_queue.task_done()
        self.domain_usage.clear()
        self.process_monitor.reset_session()
        with self._notif_lock:
            self._notifications.clear()
            self._recent_requests.clear()
        self._blocked_popup_at.clear()
        self._blocked_event_at.clear()

    def sync_with_server(self, force_policy_refresh: bool = False) -> bool:
        refresh_required = force_policy_refresh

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
                    hb["server_time"],
                    int(hb.get("clock_skew_sec", 0)),
                )

            # Xử lý lệnh từ phụ huynh.
            for cmd in hb.get("commands", []):
                self._run_command(cmd)

            refresh_required = (
                refresh_required or bool(hb.get("policy_outdated"))
            )

            if refresh_required:
                # Không tiếp tục dùng lịch cache nếu Server báo cần cập nhật
                # nhưng việc tải chính sách mới chưa hoàn tất.
                self._policy_sync_ok = False

                policy = self.api.fetch_policy()

                if policy.get("device_id") != self.device_id:
                    raise PolicyVerificationError(
                        "Policy không thuộc thiết bị Agent hiện tại."
                    )

                # Xác minh HMAC và cập nhật cache + các module
                self.enforcer.apply_policy(policy, verify=True)
                # Luật có thể vừa đổi: cho phép thông báo lại ngay.
                self._blocked_popup_at.clear()
                schedule = policy.get("schedule") or []
                all_allowed = (
                    isinstance(schedule, list)
                    and len(schedule) == 7
                    and all(
                        isinstance(day, list)
                        and len(day) == 48
                        and all(bool(slot) for slot in day)
                        for day in schedule
                    )
                )

                self._policy_sync_ok = True

                if self._windows_dns_active:
                    try:
                        self.windows_dns.flush_cache()
                    except WindowsDNSConfigurationError as exc:
                        print(f"Cảnh báo DNS cache: {exc}")

            self.api.flush_event_queue()
            return True

        except (APIClientError, PolicyVerificationError) as exc:
            if refresh_required:
                self._policy_sync_ok = False

            self.enforcer.check_offline_policy_expiry()
            return False

    def start_impl(self, enable_dns_proxy: bool = True):
        self._policy_sync_ok = False
        self.enforcer.load_cached_policy(
            expected_device_id=self.device_id
        )
        sync_ok = self.sync_with_server(
            force_policy_refresh=True
        )

        if not sync_ok:
            print(
                "[WARNING] Chưa xác thực được policy mới. "
                "Tạm thời không áp dụng lịch tuần từ cache cũ."
            )
        if enable_dns_proxy:
            proxy_started = False
            nrpt_may_be_active = os.name == "nt"

            try:
                # Bước 1: Khởi động Proxy trước để xử lý NRPT cũ còn sót.
                self.dns_proxy.start()
                proxy_started = True

                # Bước 2: Khôi phục cấu hình DNS từ lần chạy trước.
                restored = self.windows_dns.restore()

                if os.name == "nt" and not restored:
                    raise WindowsDNSConfigurationError(
                        "Không xác nhận được việc khôi phục DNS Windows cũ."
                    )

                nrpt_may_be_active = False
                self._windows_dns_active = False

                # Bước 3: Lấy DNS server IPv4 của Windows.
                upstream_servers = (
                    self.windows_dns.get_upstream_dns_servers()
                )

                # Bước 4: Cấu hình upstream cho DNS Proxy.
                self.dns_proxy.set_upstream_dns_servers(
                    upstream_servers
                )

                print(
                    "[DNS] Windows upstream DNS: "
                    + (
                        ", ".join(upstream_servers)
                        if upstream_servers
                        else "Không tìm thấy DNS IPv4, sử dụng resolver dự phòng."
                    )
                )

                # Bước 5: Kiểm tra phân giải DNS thực tế.
                self.dns_proxy.check_upstream()

                print("[DNS] Upstream health check: OK")

                if self._stop_event.is_set():
                    self.dns_proxy.stop()
                    return

                # Bước 6: Áp dụng NRPT sau khi Proxy đã hoạt động.
                nrpt_may_be_active = os.name == "nt"

                self._windows_dns_active = (
                    self.windows_dns.apply()
                )

                if os.name == "nt" and not self._windows_dns_active:
                    raise WindowsDNSConfigurationError(
                        "Windows không áp dụng được NRPT."
                    )

                nrpt_may_be_active = self._windows_dns_active

                if self._stop_event.is_set():
                    restored = self.windows_dns.restore()

                    if os.name == "nt" and not restored:
                        raise WindowsDNSConfigurationError(
                            "Không thể khôi phục NRPT khi Agent đang dừng."
                        )

                    nrpt_may_be_active = False
                    self._windows_dns_active = False
                    self.dns_proxy.stop()
                    return

                self._push_notification(
                    kind="dns_filter_active",
                    title="Đã bật lọc website toàn hệ thống",
                    subject="Windows DNS",
                    reason=(
                        "DNS của Windows đang được chuyển qua "
                        "OpenGuard Kids DNS Proxy."
                    ),
                    rule_owner="OpenGuard Kids",
                )

            except Exception as exc:
                restore_ok = not nrpt_may_be_active

                # Nếu NRPT có thể đã được cài, phải thử gỡ trước.
                if nrpt_may_be_active:
                    try:
                        restored = self.windows_dns.restore()
                        restore_ok = (
                            os.name != "nt" or restored
                        )
                    except Exception as restore_exc:
                        restore_ok = False
                        print(
                            "[DNS] LỖI khôi phục DNS Windows: "
                            f"{restore_exc}"
                        )

                if restore_ok:
                    self._windows_dns_active = False

                    if proxy_started:
                        self.dns_proxy.stop()

                    print(
                        "[DNS] Đã khôi phục DNS Windows. "
                        "DNS filtering không được bật."
                    )

                else:
                    # NRPT có thể vẫn trỏ đến localhost.
                    # Không chủ động tắt Proxy nếu nó đã khởi động.
                    self._windows_dns_active = True

                    print(
                        "[DNS] CẢNH BÁO NGHIÊM TRỌNG: "
                        "Không xác nhận được việc gỡ NRPT. "
                        "Giữ DNS Proxy hoạt động để tránh làm mất "
                        "DNS khi Windows vẫn chuyển truy vấn về localhost."
                    )

                message = (
                    "Không thể bật DNS filtering. "
                    f"Chi tiết: {exc}"
                )

                if not restore_ok:
                    message += (
                        " Không khôi phục được NRPT. "
                        "Cần kiểm tra cấu hình DNS Windows."
                    )

                print(f"[DNS] {message}")

                self._push_notification(
                    kind="dns_filter_warning",
                    title="Chưa bật được lọc website toàn hệ thống",
                    subject="Windows DNS",
                    reason=message,
                    rule_owner="OpenGuard Kids",
                )

        else:
            try:
                self.windows_dns.restore()
            except WindowsDNSConfigurationError as exc:
                print(
                    f"Cảnh báo: không thể khôi phục cấu hình DNS cũ: {exc}"
                )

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

            if self._policy_sync_ok:
                now_local = datetime.now().astimezone()

                in_schedule = self.enforcer.is_within_allowed_schedule(
                    now_local
                )

                schedule_lock_reason = (
                    "Ngoài khung giờ cho phép trong lịch tuần"
                )

                if not in_schedule:
                    schedule = self.enforcer.current_policy.get("schedule") or []

                    day_index = now_local.weekday()
                    slot_index = (
                        now_local.hour * 2
                        + (1 if now_local.minute >= 30 else 0)
                    )

                    raw_value = None

                    if (
                        len(schedule) == 7
                        and len(schedule[day_index]) == 48
                    ):
                        raw_value = schedule[day_index][slot_index]

                    if self.usage_tracker.has_extra_time:
                        if (
                            self.usage_tracker.is_locked
                            and self.usage_tracker.lock_reason == schedule_lock_reason
                        ):
                            self.usage_tracker.force_unlock(
                                "Được sử dụng thời gian cộng thêm"
                            )

                    elif not self.usage_tracker.is_locked:
                        self.usage_tracker.force_lock(schedule_lock_reason)

                else:
                    if (
                        self.usage_tracker.is_locked
                        and self.usage_tracker.lock_reason == schedule_lock_reason
                    ):
                        self.usage_tracker.force_unlock(
                            "Đã đến khung giờ cho phép trong lịch tuần"
                        )

            else:
                # Chưa có policy mới đã xác thực: không khóa theo lịch cache cũ.
                pass
            # Re-enforce OS lock if agent is in locked state but child unlocked Windows manually
            if self.usage_tracker.is_locked and not session_locked and self.enforce_os_lock:
                lock_workstation(dry_run=False)

            now = time.monotonic()
            if now - last_heartbeat >= settings.heartbeat_interval:
                self.sync_with_server(force_policy_refresh=not self._policy_sync_ok)
                last_heartbeat = now

            self._stop_event.wait(5.0)

    def start(self, enable_dns_proxy: bool = True):
        self._acquire_instance_mutex()
        try:
            self.start_impl(enable_dns_proxy)
        finally:
            self._release_instance_mutex()

    def stop(self):
        if self._instance_mutex_conflict:
            return
            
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

        self._dns_events_stop.set()
        self._dns_event_queue.join()
        self._dns_event_thread.join(timeout=5)

        self.domain_usage.flush_expired(force=True)
    def _acquire_instance_mutex(self):
        if os.name != "nt":
            return

        if self._instance_mutex_handle is not None:
            return

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

        kernel32.CreateMutexW.argtypes = [
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.c_wchar_p,
        ]
        kernel32.CreateMutexW.restype = ctypes.c_void_p

        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_int

        name = "Global\\OpenGuardKidsAgentSingleton"

        handle = kernel32.CreateMutexW(None, False, name)

        if not handle:
            error = ctypes.get_last_error()
            self._instance_mutex_conflict = True
            raise OSError(
                error,
                "Không thể tạo mutex bảo vệ Agent."
            )

        error = ctypes.get_last_error()

        if error == 183:  # ERROR_ALREADY_EXISTS
            kernel32.CloseHandle(handle)
            self._instance_mutex_conflict = True

            raise RuntimeError(
                "OpenGuard Kids Agent đã chạy ở một tiến trình khác. "
                "Không khởi chạy Agent thứ hai."
            )

        self._instance_mutex_kernel32 = kernel32
        self._instance_mutex_handle = handle


    def _release_instance_mutex(self):
        if self._instance_mutex_handle is None:
            return

        self._instance_mutex_kernel32.CloseHandle(
            self._instance_mutex_handle
        )

        self._instance_mutex_handle = None
        self._instance_mutex_kernel32 = None