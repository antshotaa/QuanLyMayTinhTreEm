import hashlib
import os
import subprocess
import threading
import time
from typing import Callable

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
        self._active_procs: dict[int, tuple[str, float]] = {}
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
        current_pids: dict[int, str] = {}

        with self._lock:
            blocked_names = set(self._blocked_names)
            blocked_hashes = set(self._blocked_hashes)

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
                continue

            current_pids[pid] = name
            if pid not in self._active_procs:
                self._active_procs[pid] = (name, now_mono)
                if self.on_event:
                    self.on_event("app_start", name, 0)

        ended = [pid for pid in self._active_procs if pid not in current_pids]
        for pid in ended:
            name, start_mono = self._active_procs.pop(pid)
            duration = max(0, int(now_mono - start_mono))
            if self.on_event:
                self.on_event("app_stop", name, duration)
