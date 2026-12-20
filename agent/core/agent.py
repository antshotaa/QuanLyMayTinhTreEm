from datetime import datetime, timezone
import threading
import time

from agent.api.client import APIClientError, AgentAPIClient
from agent.api.command_listener import CommandListener
from agent.config import settings
from agent.enforcement.policy_enforcer import PolicyEnforcer, PolicyVerificationError
from agent.monitor.process_monitor import ProcessMonitor
from agent.monitor.usage_tracker import UsageTracker
from agent.network.dns_proxy import LocalDNSProxy
from agent.storage.local_store import init_db


class OpenGuardAgent:
    """Main agent coordinator connecting policy, monitoring, DNS proxy, and server sync."""

    def __init__(
        self,
        child_id: str = "default-child",
        dns_port: int = 53,
    ):
        init_db()
        self.child_id = child_id
        self.api = AgentAPIClient()
        self.dns_proxy = LocalDNSProxy(
            listen_port=dns_port,
            on_event=self._on_dns_event,
        )
        self.process_monitor = ProcessMonitor(on_event=self._on_monitor_event)
        self.usage_tracker = UsageTracker(on_event=self._on_monitor_event)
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

    def _on_dns_event(self, event_type: str, subject: str):
        self._emit_event(event_type, subject, 0)

    def _on_monitor_event(self, event_type: str, subject: str, duration_sec: int):
        self._emit_event(event_type, subject, duration_sec)

    def sync_with_server(self):
        try:
            hb = self.api.send_heartbeat(
                status="locked" if self.usage_tracker.is_locked else "active",
                quota_used_sec=self.usage_tracker.used_seconds,
                policy_version=self.enforcer.current_version,
            )
            if hb.get("child_id"):
                self.child_id = hb["child_id"]
            for cmd in hb.get("commands", []):
                self.enforcer.handle_command(cmd)
            if hb.get("policy_outdated"):
                policy = self.api.fetch_policy()
                self.enforcer.apply_policy(policy, verify=True)
            self.api.flush_event_queue()
        except (APIClientError, PolicyVerificationError):
            pass

    def start(self, enable_dns_proxy: bool = True):
        self.enforcer.load_cached_policy()
        if enable_dns_proxy:
            self.dns_proxy.start()
        self.command_listener.start()

        last_heartbeat = 0.0
        while not self._stop_event.is_set():
            self.process_monitor.poll_once()
            self.usage_tracker.tick()

            if not self.enforcer.is_within_allowed_schedule() and not self.usage_tracker.is_locked:
                self.usage_tracker.force_lock("Outside allowed schedule")

            now = time.monotonic()
            if now - last_heartbeat >= settings.heartbeat_interval:
                self.sync_with_server()
                last_heartbeat = now

            self._stop_event.wait(5.0)

    def stop(self):
        self._stop_event.set()
        self.command_listener.stop()
        self.dns_proxy.stop()
