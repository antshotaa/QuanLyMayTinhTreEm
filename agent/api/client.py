from datetime import datetime, timezone
import json
import ssl
import urllib.error
import urllib.request
import uuid
from agent.api.crypto import encrypt_text,decrypt_text,is_encrypted,CryptoError


from agent.config import settings
from agent.storage.local_store import get_connection


class APIClientError(Exception):
    """Raised when an HTTP request to OGK-Server fails."""


class AgentAPIClient:
    """HTTP client for OGK-Agent to communicate with OGK-Server."""

    def __init__(
        self,
        base_url: str | None = None,
        timeout: int | None = None,
        ca_file: str | None = None,
    ):
        self.base_url = (base_url or settings.server_url).rstrip("/")
        self.timeout = timeout or settings.request_timeout
        self.ssl_context = (
            ssl.create_default_context(cafile=ca_file) if ca_file else None
        )

    def get_credentials(self) -> dict | None:
        with get_connection() as conn:
            row = conn.execute(
                """
                SELECT device_id, access_token, refresh_token, updated_at
                FROM agent_credentials
                WHERE id = 1
                """
            ).fetchone()
        if row is None:
            return None
        raw_access = row["access_token"]
        raw_refresh = row["refresh_token"]
        access = decrypt_text(
            raw_access,
            "agent_credentials.access_token",
        )
        refresh = decrypt_text(
            raw_refresh,
            "agent_credentials.refresh_token",
        )
        needs_migration = (
            (raw_access is not None and not is_encrypted(raw_access))
            or
            (raw_refresh is not None and not is_encrypted(raw_refresh))
        )
        if needs_migration:
            if not access or not refresh:
                raise APIClientError(
                    "Credentials cũ không đầy đủ, cần ghép đôi lại"
                )

            self.save_credentials(
                device_id=row["device_id"],
                access_token=access,
                refresh_token=refresh,
            )

        return {
            "device_id": row["device_id"],
            "access_token": access,
            "refresh_token": refresh,
            "updated_at": row["updated_at"],
        }

    def save_credentials(
        self,
        device_id: str,
        access_token: str,
        refresh_token: str,
    ):
        now_iso = datetime.now(timezone.utc).isoformat()
        encrypted_access = encrypt_text(
            access_token,
            "agent_credentials.access_token",
        )
        encrypted_refresh = encrypt_text(
            refresh_token,
            "agent_credentials.refresh_token",
        )
        with get_connection() as conn:
            conn.execute(
                """
                INSERT INTO agent_credentials (
                    id,
                    device_id,
                    access_token,
                    refresh_token,
                    updated_at
                )
                VALUES (1, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    device_id = excluded.device_id,
                    access_token = excluded.access_token,
                    refresh_token = excluded.refresh_token,
                    updated_at = excluded.updated_at
                """,
                (
                    device_id,
                    encrypted_access,
                    encrypted_refresh,
                    now_iso,
                ),
            )

    def _request(
        self,
        method: str,
        path: str,
        body: dict | list | None = None,
        auth_required: bool = True,
        retry_on_401: bool = True,
    ) -> dict | list:
        headers = {"Content-Type": "application/json"}
        if auth_required:
            creds = self.get_credentials()
            if not creds or not creds.get("access_token"):
                raise APIClientError("Agent is not enrolled")
            headers["Authorization"] = f"Bearer {creds['access_token']}"

        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=data,
            headers=headers,
            method=method,
        )
        try:
            with urllib.request.urlopen(
                req, timeout=self.timeout, context=self.ssl_context
            ) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            if exc.code == 401 and auth_required and retry_on_401:
                if self.refresh_tokens():
                    return self._request(
                        method, path, body=body, auth_required=True, retry_on_401=False
                    )
            detail = exc.read().decode("utf-8", errors="replace")
            raise APIClientError(f"HTTP {exc.code} on {path}: {detail}") from exc
        except urllib.error.URLError as exc:
            raise APIClientError(f"Network error on {path}: {exc.reason}") from exc

    def enroll(self, pairing_code: str, device_fingerprint: str) -> dict:
        data = self._request(
            "POST",
            "/enroll",
            body={
                "pairing_code": pairing_code,
                "device_fingerprint": device_fingerprint,
            },
            auth_required=False,
        )
        self.save_credentials(
            device_id=data["device_id"],
            access_token=data["access_token"],
            refresh_token=data["refresh_token"],
        )
        return data

    def refresh_tokens(self) -> bool:
        creds = self.get_credentials()
        if not creds or not creds.get("refresh_token"):
            return False
        try:
            data = self._request(
                "POST",
                "/auth/refresh",
                body={"refresh_token": creds["refresh_token"]},
                auth_required=False,
                retry_on_401=False,
            )
            self.save_credentials(
                device_id=data["device_id"],
                access_token=data["access_token"],
                refresh_token=data["refresh_token"],
            )
            return True
        except APIClientError:
            return False

    def send_heartbeat(
        self, status: str, quota_used_sec: int, policy_version: int
    ) -> dict:
        return self._request(
            "POST",
            "/heartbeat",
            body={
                "status": status,
                "quota_used_sec": quota_used_sec,
                "policy_version": policy_version,
                "client_time": datetime.now(timezone.utc).isoformat(),
            },
        )

    def fetch_policy(self) -> dict:
        return self._request("GET", "/agent/policy")

    def send_events(self, events: list[dict]) -> dict:
        return self._request("POST", "/events/", body=events)

    def enqueue_event(self, event: dict, event_id: str | None = None):
        eid = event_id or str(uuid.uuid4())
        now_iso = datetime.now(timezone.utc).isoformat()
        payload = json.dumps(
            event,
            ensure_ascii=False,
            separators=(",", ":"),
        )

        encrypted_payload = encrypt_text(
            payload,
            "agent.event_queue.payload",
        )

        with get_connection() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO event_queue
                    (event_id, payload, created_at, attempts)
                VALUES (?, ?, ?, 0)
                """,
                (eid, encrypted_payload, now_iso),
            )

    def flush_event_queue(self, batch_size: int | None = None) -> int:
        limit = batch_size or settings.event_batch_size
        ids = []
        events = []
        try:
            with get_connection() as conn:
                rows = conn.execute(
                    """
                    SELECT id, event_id, payload
                    FROM event_queue
                    ORDER BY id ASC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()

                if not rows:
                    return 0

                for row in rows:
                    raw_payload = row["payload"]

                    if is_encrypted(raw_payload):
                        encrypted_payload = raw_payload
                    else:
                        legacy_text = (
                            raw_payload.decode("utf-8")
                            if isinstance(raw_payload, bytes)
                            else raw_payload
                        )

                        encrypted_payload = encrypt_text(
                            legacy_text,
                            "agent.event_queue.payload",
                        )
                        conn.execute(
                            """
                            UPDATE event_queue
                            SET payload = ?
                            WHERE id = ?
                            """,
                            (encrypted_payload, row["id"]),
                        )

                    payload_text = decrypt_text(
                        encrypted_payload,
                        "agent.event_queue.payload",
                    )

                    ev = json.loads(payload_text)

                    if not isinstance(ev, dict):
                        raise ValueError("Event payload must be an object")

                    ev.setdefault("event_id", row["event_id"])

                    events.append(ev)
                    ids.append(row["id"])

        except (CryptoError, ValueError, TypeError, UnicodeError) as exc:
            raise APIClientError(
                "Cannot decrypt or decode local event queue"
            ) from exc

        try:
            self.send_events(events)

        except APIClientError:
            placeholders = ",".join("?" for _ in ids)

            with get_connection() as conn:
                conn.execute(
                    f"""
                    UPDATE event_queue
                    SET attempts = attempts + 1
                    WHERE id IN ({placeholders})
                    """,
                    ids,
                )

            return 0
        placeholders = ",".join("?" for _ in ids)

        with get_connection() as conn:
            conn.execute(
                f"""
                DELETE FROM event_queue
                WHERE id IN ({placeholders})
                """,
                ids,
            )
        return len(events)
