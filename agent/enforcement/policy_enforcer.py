from datetime import datetime, timezone
import hashlib
import hmac
import json
import os

from agent.api.crypto import encrypt_text, decrypt_text, CryptoError, is_encrypted
from agent.monitor.process_monitor import ProcessMonitor
from agent.monitor.usage_tracker import UsageTracker
from agent.network.dns_proxy import LocalDNSProxy
from agent.storage.local_store import get_connection, init_db


class PolicyVerificationError(Exception):
    """Raised when a policy payload fails HMAC integrity verification."""


class PolicyEnforcer:
    """Verifies, caches, and enforces policies across DNS, processes, and screen time."""

    def __init__(
        self,
        dns_proxy: LocalDNSProxy,
        process_monitor: ProcessMonitor,
        usage_tracker: UsageTracker,
        offline_expiry_days: int = 7,
        fail_mode: str = "fail_open",
    ):
        self.dns_proxy = dns_proxy
        self.process_monitor = process_monitor
        self.usage_tracker = usage_tracker
        self.offline_expiry_days = offline_expiry_days
        self.fail_mode = fail_mode
        self.current_version: int = 0
        self.current_policy: dict = {}
        self.last_sync_at: datetime | None = None
        init_db()

    @staticmethod
    def _get_policy_secret() -> bytes:
        secret = os.getenv("OGK_POLICY_SECRET", "ogk-dev-policy-secret-change-in-prod")
        return secret.encode("utf-8")

    def verify_signature(self, policy: dict) -> bool:
        sig = policy.get("signature", "")
        if not sig:
            return False
        data = {
            "device_id": policy.get("device_id", ""),
            "policy_version": policy.get("policy_version", 1),
            "daily_limit_minutes": policy.get("daily_limit_minutes", 120),
            "weekend_limit_minutes": policy.get("weekend_limit_minutes", 120),
            "blocked_apps": policy.get("blocked_apps", []),
            "blocked_domains": policy.get("blocked_domains", []),
            "schedule": policy.get("schedule", []),
            "updated_at": policy.get("updated_at", ""),
        }
        # Chỉ ký khi có dữ liệu, để chữ ký của chính sách cũ vẫn hợp lệ.
        if policy.get("allowed_domains"):
            data["allowed_domains"] = policy["allowed_domains"]
        if policy.get("blocked_categories") is not None:
            data["blocked_categories"] = policy["blocked_categories"]
        canonical = json.dumps(
            data,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        expected = hmac.new(self._get_policy_secret(), canonical, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, sig)

    def load_cached_policy(
        self,
        expected_device_id: str | None = None,
    ) -> dict | None:
        with get_connection() as conn:
            row = conn.execute(
                """
                SELECT policy_version, payload, signature
                FROM policy_cache
                WHERE id = 1
                """
            ).fetchone()

        if row is None:
            return None
        raw_payload = row["payload"]
        try:
            payload = decrypt_text(
                raw_payload,
                "agent.policy_cache.payload",
            )
            policy = json.loads(payload)
            if not isinstance(policy, dict):
                raise ValueError("Cached policy must be an object")
            if not is_encrypted(raw_payload):
                encrypted_payload = encrypt_text(
                    payload,
                    "agent.policy_cache.payload",
                )
                with get_connection() as conn:
                    conn.execute(
                        """
                        UPDATE policy_cache
                        SET payload = ?
                        WHERE id = 1
                        """,
                        (encrypted_payload,),
                    )
        except (CryptoError, ValueError, TypeError, UnicodeError) as exc:
            raise PolicyVerificationError(
                "Cannot decrypt or decode cached policy"
            ) from exc

        if not self.verify_signature(policy):
            print("[POLICY] Bỏ cache: chữ ký không hợp lệ.")
            return None

        cached_device_id = str(policy.get("device_id") or "")

        if (
            expected_device_id
            and cached_device_id != expected_device_id
        ):
            print(
                "[POLICY] Bỏ cache cũ: "
                f"cached_device={cached_device_id}, "
                f"current_device={expected_device_id}"
            )
            return None

        cached_version = int(row["policy_version"])
        payload_version = int(policy.get("policy_version", 1))

        if cached_version != payload_version:
            print("[POLICY] Bỏ cache: phiên bản không đồng nhất.")
            return None

        self._apply_to_modules(policy)

        return policy

    def apply_policy(self, policy: dict, verify: bool = True):
        if verify and not self.verify_signature(policy):
            raise PolicyVerificationError(
                "Invalid policy HMAC signature"
            )

        now_iso = datetime.now(timezone.utc).isoformat()

        # Chuyển policy thành JSON
        payload = json.dumps(
            policy,
            ensure_ascii=False,
            separators=(",", ":"),
        )

        # Mã hóa policy trước khi lưu
        encrypted_payload = encrypt_text(
            payload,
            "agent.policy_cache.payload",
        )

        with get_connection() as conn:
            conn.execute(
                """
                INSERT INTO policy_cache (
                    id,
                    policy_version,
                    payload,
                    signature,
                    updated_at
                )
                VALUES (1, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    policy_version = excluded.policy_version,
                    payload = excluded.payload,
                    signature = excluded.signature,
                    updated_at = excluded.updated_at
                """,
                (
                    int(policy.get("policy_version", 1)),
                    encrypted_payload,
                    policy.get("signature", ""),
                    now_iso,
                ),
            )

        self._apply_to_modules(policy)

    def _apply_to_modules(self, policy: dict):
        self.current_policy = policy
        self.current_version = int(policy.get("policy_version", 1))
        self.dns_proxy.update_blocked_domains(policy.get("blocked_domains", []))
        self.dns_proxy.update_allowed_domains(policy.get("allowed_domains", []))
        blocked_categories = policy.get("blocked_categories")
        if blocked_categories is not None:
            self.dns_proxy.update_blocked_categories(blocked_categories)
        else:
            self.dns_proxy.apply_age_6_11_default_policy()
        self.process_monitor.update_rules(policy.get("blocked_apps", []))
        self.usage_tracker.update_limits(
            daily_limit_minutes=int(policy.get("daily_limit_minutes", 120)),
            weekend_limit_minutes=int(
                policy.get("weekend_limit_minutes", policy.get("daily_limit_minutes", 120))
            ),
        )

    def is_within_allowed_schedule(
        self,
        now: datetime | None = None,
    ) -> bool:
        schedule = self.current_policy.get("schedule") or []

        if not isinstance(schedule, list) or len(schedule) != 7:
            return True
        dt = now or datetime.now().astimezone()
        day_slots = schedule[dt.weekday()]
        if not isinstance(day_slots, list) or len(day_slots) != 48:
            return True
        slot_index = (dt.hour * 2 + (1 if dt.minute >= 30 else 0))

        allowed = bool(day_slots[slot_index])
        return allowed

    def wipe_local_data(self) -> int:
        """Delete local activity data when parent triggers 'Xóa toàn bộ dữ liệu' (F3)."""
        with get_connection() as conn:
            deleted = conn.execute("DELETE FROM event_queue").rowcount
            conn.execute("DELETE FROM usage_state")
            conn.execute(
                "DELETE FROM usage_state_by_device WHERE device_id != ?",
                (self.usage_tracker.device_id,),
            )
        self.usage_tracker.reset_usage()
        return deleted

    def check_offline_policy_expiry(self, now: datetime | None = None) -> bool:
        """Check whether cached policy exceeded offline_expiry_days (Section 4.3)."""
        if self.last_sync_at is None:
            return False
        current = now or datetime.now(timezone.utc)
        age_days = (current - self.last_sync_at).total_seconds() / 86400.0
        if age_days < self.offline_expiry_days:
            return False
        if self.fail_mode == "fail_closed":
            self.usage_tracker.force_lock("Offline policy expired (fail-closed)")
        return True

    def handle_command(self, message: dict):
        cmd = message.get("command")
        payload = message.get("payload") or {}
        if cmd == "lock":
            self.usage_tracker.force_lock(payload.get("reason") or "Locked by parent")
        elif cmd == "unlock":
            self.usage_tracker.force_unlock(payload.get("reason") or "Unlocked by parent")
        elif cmd == "add_time":
            minutes = int(payload.get("minutes", 15))
            self.usage_tracker.add_extra_minutes(
                minutes, reason=payload.get("reason") or f"Added {minutes} minutes"
            )
        elif cmd == "wipe_local_data":
            self.wipe_local_data()
