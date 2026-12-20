from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
import json
import secrets
import threading
import urllib.request
from typing import Callable


class LocalIPCServer:
    """Localhost HTTP IPC on 127.0.0.1 with a per-session bearer token (Section 4.2)."""

    def __init__(
        self,
        get_status: Callable[[], dict],
        on_child_request: Callable[[str, str], None],
        pop_notifications: Callable[[], list[dict]] | None = None,
        host: str = "127.0.0.1",
        port: int = 18765,
        token: str | None = None,
    ):
        self.host = host
        self.port = port
        self.token = token or secrets.token_urlsafe(24)
        self._get_status = get_status
        self._on_child_request = on_child_request
        self._pop_notifications = pop_notifications or (lambda: [])
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                return

            def _authorized(self) -> bool:
                auth = self.headers.get("Authorization", "")
                if not auth.startswith("Bearer "):
                    return False
                return hmac.compare_digest(auth[7:].strip(), parent.token)

            def _send_json(self, code: int, payload: dict):
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):  # noqa: N802
                if not self._authorized():
                    self._send_json(401, {"detail": "Unauthorized"})
                    return
                if self.path == "/status":
                    self._send_json(200, parent._get_status())
                    return
                if self.path == "/notifications":
                    self._send_json(200, {"notifications": parent._pop_notifications()})
                    return
                self._send_json(404, {"detail": "Not found"})

            def do_POST(self):  # noqa: N802
                if not self._authorized():
                    self._send_json(401, {"detail": "Unauthorized"})
                    return
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length > 0 else b"{}"
                data = json.loads(raw.decode("utf-8"))
                if self.path == "/request-time":
                    reason = str(data.get("reason", "")).strip() or "Xin thêm giờ"
                    parent._on_child_request("unlock_request", reason)
                    self._send_json(202, {"status": "queued", "reason": reason})
                    return
                if self.path == "/report-false-block":
                    subject = str(data.get("subject", "")).strip() or "Báo chặn nhầm"
                    parent._on_child_request("unlock_request", f"false_block:{subject}")
                    self._send_json(202, {"status": "queued", "subject": subject})
                    return
                self._send_json(404, {"detail": "Not found"})

        self._server = ThreadingHTTPServer((self.host, self.port), Handler)
        self.port = self._server.server_port
        self._thread = threading.Thread(
            target=self._server.serve_forever, name="ogk-local-ipc", daemon=True
        )
        self._thread.start()

    def stop(self):
        if self._server:
            self._server.shutdown()
            self._server.server_close()
        if self._thread:
            self._thread.join(timeout=2)


class LocalIPCClient:
    """Client used by Tray UI to query status, poll notifications, and submit child requests."""

    def __init__(self, token: str, host: str = "127.0.0.1", port: int = 18765):
        self.base_url = f"http://{host}:{port}"
        self.token = token

    def _call(self, method: str, path: str, body: dict | None = None) -> dict:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=data,
            headers={
                "Authorization": f"Bearer {self.token}",
                "Content-Type": "application/json",
            },
            method=method,
        )
        with urllib.request.urlopen(req, timeout=3) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def get_status(self) -> dict:
        return self._call("GET", "/status")

    def pop_notifications(self) -> list[dict]:
        return self._call("GET", "/notifications").get("notifications", [])

    def request_extra_time(self, reason: str) -> dict:
        return self._call("POST", "/request-time", {"reason": reason})

    def report_false_block(self, subject: str) -> dict:
        return self._call("POST", "/report-false-block", {"subject": subject})
