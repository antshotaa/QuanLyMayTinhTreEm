import hashlib
import os
import subprocess
import threading
import time
from typing import Callable
import ctypes
from ctypes import wintypes

from agent.monitor.windows_platform import get_idle_seconds

try:
    import psutil  # type: ignore
except ImportError:
    psutil = None


PROTECTED_SYSTEM_PROCS = {
    "system",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "explorer.exe",
    "ogk-agent.exe",
}


class ProcessMonitor:
    """Monitors running processes, enforces app allow/block rules by name and SHA-256."""

    def __init__(self, on_event: Callable[[str, str, int], None] | None = None):
        self.on_event = on_event
        self._blocked_names: set[str] = set()
        self._blocked_hashes: set[str] = set()
        self._hash_cache: dict[tuple[str, float], str] = {}
        self._foreground_name: str | None = None
        self._foreground_started_mono: float | None = None
        self._lock = threading.RLock()

    def update_rules(self, blocked_apps: list[str]):
        names: set[str] = set()
        hashes: set[str] = set()
        for item in blocked_apps:
            val = item.strip().lower()
            if not val:
                continue
            if val.startswith("sha256:"):
                hashes.add(val.split(":", 1)[1])
            else:
                names.add(val)
        with self._lock:
            self._blocked_names = names
            self._blocked_hashes = hashes

    def compute_sha256(self, exe_path: str) -> str | None:
        try:
            mtime = os.path.getmtime(exe_path)
        except OSError:
            return None
        key = (exe_path, mtime)
        if key in self._hash_cache:
            return self._hash_cache[key]
        h = hashlib.sha256()
        try:
            with open(exe_path, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    h.update(chunk)
        except OSError:
            return None
        digest = h.hexdigest().lower()
        self._hash_cache[key] = digest
        return digest

    def _iter_processes(self) -> list[tuple[int, str, str | None]]:
        if psutil is not None:
            result = []
            for proc in psutil.process_iter(["pid", "name", "exe"]):
                try:
                    info = proc.info
                    name = (info.get("name") or "").lower()
                    if name:
                        result.append((info["pid"], name, info.get("exe")))
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
            return result

        # Fallback using Windows tasklist when psutil is not installed
        try:
            out = subprocess.check_output(
                ["tasklist", "/FO", "CSV", "/NH"],
                text=True,
                stderr=subprocess.DEVNULL,
            )
            result = []
            for line in out.splitlines():
                parts = [p.strip('"') for p in line.split('","')]
                if len(parts) >= 2 and parts[1].isdigit():
                    result.append((int(parts[1]), parts[0].lower(), None))
            return result
        except Exception:
            return []

    @staticmethod
    def _terminate_pid(pid: int):
        if psutil is not None:
            try:
                proc = psutil.Process(pid)
                proc.terminate()
                return
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                return
        try:
            subprocess.run(
                ["taskkill", "/F", "/PID", str(pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        except Exception:
            pass

    def poll_once(self):
        now_mono = time.monotonic()

        with self._lock:
            blocked_names = set(self._blocked_names)
            blocked_hashes = set(self._blocked_hashes)

        # Vẫn quét tất cả tiến trình để thực thi chính sách chặn.
        for pid, name, exe_path in self._iter_processes():

            if name in PROTECTED_SYSTEM_PROCS:
                continue

            is_blocked = name in blocked_names

            if not is_blocked and exe_path and blocked_hashes:
                digest = self.compute_sha256(exe_path)

                if digest and digest in blocked_hashes:
                    is_blocked = True

            if is_blocked:
                self._terminate_pid(pid)

                if self.on_event:
                    self.on_event("blocked_app", name, 0)

        # Chỉ thống kê ứng dụng đang thực sự ở foreground.
        foreground_name = self._get_foreground_process_name()

        self._set_foreground_app(
            foreground_name,
            now_mono,
        )
    @staticmethod
    def _get_foreground_process_name() -> str | None:
        if os.name != "nt" or psutil is None:
            return None

        # Không ghi nhận thời gian khi người dùng không hoạt động.
        if get_idle_seconds() >= 300:
            return None

        try:
            user32 = ctypes.WinDLL("user32", use_last_error=True)

            get_foreground_window = user32.GetForegroundWindow
            get_foreground_window.argtypes = []
            get_foreground_window.restype = wintypes.HWND

            get_window_thread_process_id = user32.GetWindowThreadProcessId
            get_window_thread_process_id.argtypes = [
                wintypes.HWND,
                ctypes.POINTER(wintypes.DWORD),
            ]
            get_window_thread_process_id.restype = wintypes.DWORD

            hwnd = get_foreground_window()
            if not hwnd:
                return None

            pid = wintypes.DWORD()

            thread_id = get_window_thread_process_id(
                hwnd,
                ctypes.byref(pid),
            )

            if not thread_id or not pid.value:
                return None

            name = psutil.Process(pid.value).name().lower()

            ignored = PROTECTED_SYSTEM_PROCS | {
                "lockapp.exe",
                "logonui.exe",
                "winlogon.exe",
            }

            if name in ignored:
                return None

            return name

        except Exception:
            return None


    def _set_foreground_app(self, new_name: str | None, now_mono: float):
        if new_name == self._foreground_name:
            return

        # Kết thúc phiên ứng dụng trước.
        if (
            self._foreground_name
            and self._foreground_started_mono is not None
        ):
            duration = max(
                0,
                int(now_mono - self._foreground_started_mono),
            )

            if duration > 0 and self.on_event:
                self.on_event(
                    "app_stop",
                    self._foreground_name,
                    duration,
                )

        self._foreground_name = new_name
        self._foreground_started_mono = (
            now_mono if new_name else None
        )

        # Bắt đầu phiên ứng dụng mới.
        if new_name and self.on_event:
            self.on_event("app_start", new_name, 0)


    def reset_session(self):
        """Quên phiên đang mở để không ghi thời lượng từ trước lúc xóa."""
        self._foreground_name = None
        self._foreground_started_mono = None

    def stop(self):
        """Đóng phiên ứng dụng foreground khi Agent dừng."""
        self._set_foreground_app(None, time.monotonic())
