"""Windows platform helpers for idle detection and workstation locking (F1)."""

import ctypes
import os


class _LASTINPUTINFO(ctypes.Structure):
    _fields_ = [
        ("cbSize", ctypes.c_uint),
        ("dwTime", ctypes.c_uint),
    ]


def get_idle_seconds() -> float:
    """Return seconds since last keyboard/mouse input using Win32 GetLastInputInfo."""
    if os.name != "nt":
        return 0.0
    try:
        info = _LASTINPUTINFO()
        info.cbSize = ctypes.sizeof(_LASTINPUTINFO)
        if not ctypes.windll.user32.GetLastInputInfo(ctypes.byref(info)):
            return 0.0
        tick_count = ctypes.windll.kernel32.GetTickCount()
        elapsed_ms = (tick_count - info.dwTime) & 0xFFFFFFFF
        return elapsed_ms / 1000.0
    except Exception:
        return 0.0


def is_workstation_locked() -> bool:
    """Detect if the current Windows desktop is locked/switched to Winlogon."""
    if os.name != "nt":
        return False
    try:
        user32 = ctypes.windll.user32
        hwnd = user32.GetForegroundWindow()
        return hwnd == 0
    except Exception:
        return False


def lock_workstation(dry_run: bool = False) -> bool:
    """Lock the Windows workstation without blocking OS emergency calls (F1/NT6)."""
    if dry_run or os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.user32.LockWorkStation())
    except Exception:
        return False
