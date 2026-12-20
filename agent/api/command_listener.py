import base64
import hashlib
import json
import os
import socket
import ssl
import struct
import threading
import time
from typing import Callable
from urllib.parse import urlsplit

from agent.config import settings


class CommandListener:
    """Background WebSocket client listening for emergency parent commands."""

    def __init__(
        self,
        token_provider: Callable[[], str | None],
        on_command: Callable[[dict], None],
        server_url: str | None = None,
    ):
        self._token_provider = token_provider
        self._on_command = on_command
        self._server_url = (server_url or settings.server_url).rstrip("/")
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run_loop, name="ogk-command-listener", daemon=True
        )
        self._thread.start()

    def stop(self):
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=3)

    def _run_loop(self):
        delay = settings.reconnect_initial_delay
        while not self._stop_event.is_set():
            token = self._token_provider()
            if not token:
                self._stop_event.wait(delay)
                continue
            try:
                self._connect_and_listen(token)
                delay = settings.reconnect_initial_delay
            except Exception:
                self._stop_event.wait(delay)
                delay = min(delay * 2, settings.reconnect_max_delay)

    def _connect_and_listen(self, token: str):
        parsed = urlsplit(self._server_url)
        use_tls = parsed.scheme == "https"
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or (443 if use_tls else 80)
        base_path = parsed.path.rstrip("/")
        ws_path = f"{base_path}/ws/agent?token={token}"

        raw_sock = socket.create_connection((host, port), timeout=10)
        sock = (
            ssl.create_default_context().wrap_socket(raw_sock, server_hostname=host)
            if use_tls
            else raw_sock
        )
        sock.settimeout(30)

        try:
            key = base64.b64encode(os.urandom(16)).decode("ascii")
            handshake = (
                f"GET {ws_path} HTTP/1.1\r\n"
                f"Host: {host}:{port}\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {key}\r\n"
                "Sec-WebSocket-Version: 13\r\n\r\n"
            )
            sock.sendall(handshake.encode("ascii"))

            response = b""
            while b"\r\n\r\n" not in response:
                chunk = sock.recv(1024)
                if not chunk:
                    raise ConnectionError("WebSocket handshake closed")
                response += chunk
            if b"101 " not in response.split(b"\r\n", 1)[0]:
                raise ConnectionError("WebSocket upgrade rejected")

            while not self._stop_event.is_set():
                try:
                    opcode, payload = self._recv_frame(sock)
                except socket.timeout:
                    self._send_frame(sock, 0x9, b"ping")
                    continue
                if opcode == 0x8:  # Close
                    break
                if opcode == 0x9:  # Ping
                    self._send_frame(sock, 0xA, payload)
                    continue
                if opcode == 0x1:  # Text
                    msg = json.loads(payload.decode("utf-8"))
                    self._on_command(msg)
                    if isinstance(msg, dict) and msg.get("id"):
                        ack = json.dumps({"type": "ack", "command_id": msg["id"]}).encode("utf-8")
                        self._send_frame(sock, 0x1, ack)
        finally:
            try:
                sock.close()
            except OSError:
                pass

    @staticmethod
    def _recv_exact(sock: socket.socket, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("WebSocket closed")
            buf.extend(chunk)
        return bytes(buf)

    def _recv_frame(self, sock: socket.socket) -> tuple[int, bytes]:
        b1, b2 = self._recv_exact(sock, 2)
        opcode = b1 & 0x0F
        masked = bool(b2 & 0x80)
        length = b2 & 0x7F
        if length == 126:
            (length,) = struct.unpack("!H", self._recv_exact(sock, 2))
        elif length == 127:
            (length,) = struct.unpack("!Q", self._recv_exact(sock, 8))
        mask_key = self._recv_exact(sock, 4) if masked else b""
        payload = self._recv_exact(sock, length)
        if masked:
            payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
        return opcode, payload

    @staticmethod
    def _send_frame(sock: socket.socket, opcode: int, payload: bytes):
        mask_key = os.urandom(4)
        header = bytearray([0x80 | opcode])
        length = len(payload)
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask_key)
        masked_payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
        sock.sendall(bytes(header) + masked_payload)
