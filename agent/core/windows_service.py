import sys
import threading

from agent.core.agent import OpenGuardAgent
from agent.ipc import LocalIPCServer

try:
    import servicemanager  # type: ignore
    import win32event  # type: ignore
    import win32service  # type: ignore
    import win32serviceutil  # type: ignore
    HAS_PYWIN32 = True
except ImportError:
    HAS_PYWIN32 = False


if HAS_PYWIN32:

    class OGKAgentService(win32serviceutil.ServiceFramework):
        """Windows Service running OpenGuardAgent under LocalSystem."""

        _svc_name_ = "OpenGuardKidsAgent"
        _svc_display_name_ = "OpenGuard Kids Companion Service"
        _svc_description_ = (
            "Enforces family screen-time, app, and DNS policies transparently for OpenGuard Kids."
        )

        def __init__(self, args):
            super().__init__(args)
            self.hWaitStop = win32event.CreateEvent(None, 0, 0, None)
            self.agent = OpenGuardAgent()
            self.ipc = LocalIPCServer(
                get_status=self._get_status,
                on_child_request=self._on_child_request,
            )

        def _get_status(self) -> dict:
            return {
                "is_locked": self.agent.usage_tracker.is_locked,
                "used_seconds": self.agent.usage_tracker.used_seconds,
                "remaining_seconds": self.agent.usage_tracker.remaining_seconds,
                "policy_version": self.agent.enforcer.current_version,
            }

        def _on_child_request(self, event_type: str, subject: str):
            self.agent._emit_event(event_type, subject, 0)

        def SvcStop(self):  # noqa: N802
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            self.agent.stop()
            self.ipc.stop()
            win32event.SetEvent(self.hWaitStop)

        def SvcDoRun(self):  # noqa: N802
            servicemanager.LogMsg(
                servicemanager.EVENTLOG_INFORMATION_TYPE,
                servicemanager.PYS_SERVICE_STARTED,
                (self._svc_name_, ""),
            )
            self.ipc.start()
            worker = threading.Thread(target=self.agent.start, daemon=True)
            worker.start()
            win32event.WaitForSingleObject(self.hWaitStop, win32event.INFINITE)


def main():
    if HAS_PYWIN32 and len(sys.argv) > 1:
        win32serviceutil.HandleCommandLine(OGKAgentService)
        return

    # Foreground fallback for local development and testing
    agent = OpenGuardAgent()
    ipc = LocalIPCServer(
        get_status=lambda: {
            "is_locked": agent.usage_tracker.is_locked,
            "used_seconds": agent.usage_tracker.used_seconds,
            "remaining_seconds": agent.usage_tracker.remaining_seconds,
            "policy_version": agent.enforcer.current_version,
        },
        on_child_request=lambda event_type, subject: agent._emit_event(event_type, subject, 0),
    )
    ipc.start()
    try:
        agent.start(enable_dns_proxy=False)
    except KeyboardInterrupt:
        agent.stop()
        ipc.stop()


if __name__ == "__main__":
    main()
