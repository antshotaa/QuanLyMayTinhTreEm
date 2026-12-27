import socket
import struct
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Callable
from urllib.parse import urlsplit
import ipaddress
import secrets
from agent.network.domain_classifier import DomainClassifier


PERMANENT_ALLOWLIST = {
    "localhost",
    "111.gov.vn",
    "tongdai111.vn",
    "moet.gov.vn",
}

# Số truy vấn UDP được xử lý song song trên mỗi listener.
UDP_WORKERS = 32
# Ngắn để còn kịp thử resolver dự phòng trước khi Windows bỏ cuộc.
UPSTREAM_TIMEOUT_SEC = 2.0

DOH_CANARY_DOMAINS = {
    "use-application-dns.net",
    "mask.icloud.com",
    "mask-h2.icloud.com",
}

SAFESEARCH_CNAME_MAP = {
    "www.google.com": "forcesafesearch.google.com",
    "google.com": "forcesafesearch.google.com",
    "www.google.com.vn": "forcesafesearch.google.com",
    "google.com.vn": "forcesafesearch.google.com",
    "www.bing.com": "strict.bing.com",
}


MULTI_LABEL_PUBLIC_SUFFIXES = {
    "ac.uk", "co.uk", "gov.uk", "org.uk", "me.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.nz", "net.nz", "org.nz", "ac.nz", "govt.nz",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "com.vn", "net.vn", "org.vn", "edu.vn", "gov.vn", "ac.vn",
    "com.sg", "net.sg", "org.sg", "com.my", "com.ph",
    "co.in", "firm.in", "net.in", "org.in", "gen.in", "ind.in",
    "com.br", "com.mx", "com.tr", "com.cn", "net.cn", "org.cn",
}


def extract_second_level_domain(domain: str) -> str:
    """Return a registrable-like domain for reporting, including common 2-label suffixes."""
    parts = [p for p in domain.lower().strip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    suffix2 = ".".join(parts[-2:])
    if suffix2 in MULTI_LABEL_PUBLIC_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return suffix2


def parse_dns_qname(packet: bytes) -> tuple[str, int, int]:
    """Parse QNAME, QTYPE, and QCLASS from a standard DNS query packet."""
    if len(packet) < 12:
        raise ValueError("DNS packet too short")
    idx = 12
    labels: list[str] = []
    while idx < len(packet):
        length = packet[idx]
        idx += 1
        if length == 0:
            break
        if idx + length > len(packet):
            raise ValueError("Truncated DNS label")
        labels.append(packet[idx : idx + length].decode("ascii", errors="ignore"))
        idx += length
    if idx + 4 > len(packet):
        return ".".join(labels).lower(), 1, 1
    qtype, qclass = struct.unpack("!HH", packet[idx : idx + 4])
    return ".".join(labels).lower(), qtype, qclass


def build_nxdomain_response(query: bytes) -> bytes:
    """Build a minimal DNS NXDOMAIN (RCODE=3) response matching the query."""
    if len(query) < 12:
        return b""
    tx_id = query[:2]
    flags = struct.unpack("!H", query[2:4])[0]
    rd = flags & 0x0100
    resp_flags = 0x8000 | rd | 0x0080 | 0x0003  # QR=1, RA=1, RCODE=3 (NXDOMAIN)
    header = tx_id + struct.pack("!HHHHH", resp_flags, 1, 0, 0, 0)
    idx = 12
    while idx < len(query) and query[idx] != 0:
        idx += 1 + query[idx]
    question_end = min(len(query), idx + 5)
    return header + query[12:question_end]


def build_nodata_response(query: bytes) -> bytes:
    """Build a DNS NOERROR response with 0 answers (e.g. suppress AAAA for SafeSearch)."""
    if len(query) < 12:
        return b""
    tx_id = query[:2]
    flags = struct.unpack("!H", query[2:4])[0]
    rd = flags & 0x0100
    resp_flags = 0x8000 | rd | 0x0080  # QR=1, RA=1, RCODE=0 (NOERROR)
    header = tx_id + struct.pack("!HHHHH", resp_flags, 1, 0, 0, 0)
    idx = 12
    while idx < len(query) and query[idx] != 0:
        idx += 1 + query[idx]
    question_end = min(len(query), idx + 5)
    return header + query[12:question_end]




def build_a_query(domain: str, tx_id: int) -> bytes:
    labels = domain.rstrip(".").split(".")
    qname = b"".join(bytes([len(label)]) + label.encode("ascii") for label in labels) + b"\x00"
    return struct.pack("!HHHHHH", tx_id, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)


def parse_a_answer(response: bytes, tx_id: int) -> str | None:
    """Extract the first IPv4 A answer from a DNS response."""
    if len(response) < 12:
        return None
    response_id, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", response[:12])
    if response_id != tx_id or not (flags & 0x8000) or (flags & 0x000F) != 0:
        return None

    idx = 12
    try:
        for _ in range(qdcount):
            while idx < len(response):
                length = response[idx]
                idx += 1
                if length == 0:
                    break
                if length & 0xC0 == 0xC0:
                    idx += 1
                    break
                idx += length
            idx += 4  # QTYPE + QCLASS

        for _ in range(ancount):
            if idx >= len(response):
                return None
            if response[idx] & 0xC0 == 0xC0:
                idx += 2
            else:
                while idx < len(response):
                    length = response[idx]
                    idx += 1
                    if length == 0:
                        break
                    idx += length
            if idx + 10 > len(response):
                return None
            rr_type, rr_class, _ttl, rdlength = struct.unpack("!HHIH", response[idx:idx + 10])
            idx += 10
            rdata = response[idx:idx + rdlength]
            idx += rdlength
            if rr_type == 1 and rr_class == 1 and rdlength == 4:
                return socket.inet_ntoa(rdata)
    except (IndexError, struct.error, OSError):
        return None
    return None


def build_a_record_response(query: bytes, ipv4: str, ttl: int = 300) -> bytes:
    """Build a minimal DNS A-record response pointing to a SafeSearch IPv4 address."""
    if len(query) < 12:
        return b""
    tx_id = query[:2]
    flags = struct.unpack("!H", query[2:4])[0]
    rd = flags & 0x0100
    resp_flags = 0x8000 | rd | 0x0080  # QR=1, RA=1, RCODE=0
    header = tx_id + struct.pack("!HHHHH", resp_flags, 1, 1, 0, 0)
    idx = 12
    while idx < len(query) and query[idx] != 0:
        idx += 1 + query[idx]
    question_end = min(len(query), idx + 5)
    answer = struct.pack("!HHHIH", 0xC00C, 1, 1, ttl, 4) + socket.inet_aton(ipv4)
    return header + query[12:question_end] + answer


class LocalDNSProxy:
    """Local UDP DNS proxy at 127.0.0.1:53 with domain/subdomain blocking and SafeSearch."""

    def __init__(
        self,
        listen_host: str = "127.0.0.1",
        listen_port: int = 53,
        upstream_dns: tuple[str, int] = ("1.1.1.1", 53),
        on_event: Callable[[str, str], None] | None = None,
        classifier: DomainClassifier | None = None,
        blocked_categories: set[str] | None = None,
        block_doh: bool = True,
    ):
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.upstream_dns = upstream_dns
        self.upstream_dns_fallback = ("8.8.8.8", 53) if upstream_dns != ("8.8.8.8", 53) else ("1.1.1.1", 53)
        self._upstream_servers = [
            self.upstream_dns,
            self.upstream_dns_fallback,
        ]
        self.on_event = on_event
        self.classifier = classifier or DomainClassifier()
        self.block_doh = block_doh
        self._blocked_domains: set[str] = set()
        self._allowed_domains: set[str] = set()
        self._blocked_categories: set[str] = set(blocked_categories or set())
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._udp_sockets: list[socket.socket] = []
        self._tcp_sockets: list[socket.socket] = []
        self._threads: list[threading.Thread] = []

    @staticmethod
    def _normalize_blocked_domain(value: str) -> str:
        raw = str(value or "").strip().lower()
        if raw.startswith("*."):
            raw = raw[2:]
        if not raw:
            return ""
        candidate = raw if "://" in raw else f"https://{raw}"
        try:
            hostname = urlsplit(candidate).hostname
            if not hostname:
                return ""
            return hostname.rstrip(".").encode("idna").decode("ascii").lower()
        except (ValueError, UnicodeError):
            return ""

    def update_blocked_domains(self, domains: list[str]):
        with self._lock:
            self._blocked_domains = {
                normalized
                for item in domains
                if (normalized := self._normalize_blocked_domain(item))
            }

    def update_allowed_domains(self, domains: list[str]):
        """Ngoại lệ do phụ huynh cho phép, kể cả khi thuộc nhóm bị chặn."""
        with self._lock:
            self._allowed_domains = {
                normalized
                for item in domains
                if (normalized := self._normalize_blocked_domain(item))
            }

    def update_blocked_categories(self, categories: list[str] | set[str]):
        with self._lock:
            self._blocked_categories = {c.strip().lower() for c in categories if c and c.strip()}

    def category_block(self, domain: str) -> str | None:
        """Nhóm khiến domain bị chặn; None nếu do danh sách riêng hoặc không theo nhóm."""
        d = domain.lower().strip(".")
        with self._lock:
            if any(d == r or d.endswith(f".{r}") for r in self._blocked_domains):
                return None
            category = self.classifier.classify(d)
            return category if category in self._blocked_categories else None

    def apply_age_6_11_default_policy(self):
        self.update_blocked_categories(self.classifier.default_age_6_11_blocked)

    def is_permanently_allowed(self, domain: str) -> bool:
        d = domain.lower().strip(".")
        if d.endswith(".edu.vn") or d == "edu.vn":
            return True
        return any(d == allowed or d.endswith(f".{allowed}") for allowed in PERMANENT_ALLOWLIST)

    def is_blocked(self, domain: str) -> bool:
        d = domain.lower().strip(".")

        if not d or self.is_permanently_allowed(d):
            return False

        if d in DOH_CANARY_DOMAINS:
            print(f"[DNS] BLOCKED: DoH canary | {d}")
            return True

        if self.block_doh and self.classifier.is_doh_endpoint(d):
            print(f"[DNS] BLOCKED: DoH endpoint | {d}")
            return True

        with self._lock:
            blocked_domains = set(self._blocked_domains)
            blocked_categories = set(self._blocked_categories)
            allowed_domains = set(self._allowed_domains)

        def longest_match(rules: set[str]) -> int:
            return max(
                (len(r) for r in rules if d == r or d.endswith(f".{r}")),
                default=0,
            )

        blocked_len = longest_match(blocked_domains)
        # Quy tắc cụ thể hơn thắng; trùng nhau thì ưu tiên chặn.
        if longest_match(allowed_domains) > blocked_len:
            return False

        if blocked_len:
            print(f"[DNS] BLOCKED: explicit policy | {d}")
            return True

        if blocked_categories:
            category = self.classifier.classify(d)

            if category in blocked_categories:
                print(
                    f"[DNS] BLOCKED: category={category} | domain={d}"
                )
                return True

        return False

    def start(self):
        """Start UDP and TCP DNS listeners on IPv4 and IPv6 loopback."""
        if any(thread.is_alive() for thread in self._threads):
            return

        self._stop_event.clear()
        udp_sockets: list[socket.socket] = []
        tcp_sockets: list[socket.socket] = []
        try:
            udp4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp4.bind((self.listen_host, self.listen_port))
            udp4.settimeout(0.5)
            udp_sockets.append(udp4)
            active_port = udp4.getsockname()[1]

            tcp4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            tcp4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            tcp4.bind((self.listen_host, active_port))
            tcp4.listen(16)
            tcp4.settimeout(0.5)
            tcp_sockets.append(tcp4)

            # Windows may issue DNS requests over IPv6. Bind both transports
            # on IPv6 loopback so IPv6 resolution uses the exact same policy.
            udp6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            udp6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            udp6.bind(("::1", active_port))
            udp6.settimeout(0.5)
            udp_sockets.append(udp6)

            tcp6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            tcp6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            tcp6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            tcp6.bind(("::1", active_port))
            tcp6.listen(16)
            tcp6.settimeout(0.5)
            tcp_sockets.append(tcp6)
        except OSError:
            for sock in udp_sockets + tcp_sockets:
                try:
                    sock.close()
                except OSError:
                    pass
            raise

        self._udp_sockets = udp_sockets
        self._tcp_sockets = tcp_sockets
        self.listen_port = active_port
        self._threads = []
        for index, sock in enumerate(self._udp_sockets):
            thread = threading.Thread(
                target=self._serve_udp_loop,
                args=(sock,),
                name=f"ogk-dns-udp-{index}",
                daemon=True,
            )
            thread.start()
            self._threads.append(thread)
        for index, sock in enumerate(self._tcp_sockets):
            thread = threading.Thread(
                target=self._serve_tcp_loop,
                args=(sock,),
                name=f"ogk-dns-tcp-{index}",
                daemon=True,
            )
            thread.start()
            self._threads.append(thread)

    def stop(self):
        self._stop_event.set()
        for sock in self._udp_sockets + self._tcp_sockets:
            try:
                sock.close()
            except OSError:
                pass
        for thread in self._threads:
            thread.join(timeout=2)
        self._udp_sockets.clear()
        self._tcp_sockets.clear()
        self._threads.clear()

    @staticmethod
    def _recv_exact(connection: socket.socket, size: int) -> bytes:
        chunks = bytearray()
        while len(chunks) < size:
            chunk = connection.recv(size - len(chunks))
            if not chunk:
                raise ConnectionError("DNS TCP client disconnected")
            chunks.extend(chunk)
        return bytes(chunks)
    
    def _serve_udp_loop(self, sock: socket.socket):
        # Xử lý song song: một upstream chậm không được chặn các truy vấn khác.
        pool = ThreadPoolExecutor(
            max_workers=UDP_WORKERS,
            thread_name_prefix="ogk-dns-query",
        )
        try:
            while not self._stop_event.is_set():
                try:
                    data, addr = sock.recvfrom(65535)
                except socket.timeout:
                    continue
                except ConnectionResetError:
                    # Windows báo WSAECONNRESET (10054) ở recvfrom khi phản hồi
                    # trước đó gửi tới một cổng client đã đóng. Socket vẫn dùng
                    # được, tuyệt đối không thoát vòng lặp.
                    print("[DNS] Ignored WSAECONNRESET (10054) on UDP listener")
                    continue
                except OSError as exc:
                    if self._stop_event.is_set() or sock.fileno() < 0:
                        break
                    print(f"[DNS] UDP receive error, still listening: {exc}")
                    self._stop_event.wait(0.1)
                    continue

                pool.submit(self._answer_udp, sock, data, addr)
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

    def _answer_udp(self, sock: socket.socket, data: bytes, addr):
        try:
            reply = self.handle_query(data)
        except Exception as exc:
            print(f"[DNS] Query error: {exc}")
            reply = build_servfail_response(data)

        if not reply:
            return

        try:
            sock.sendto(reply, addr)
        except OSError as exc:
            if not self._stop_event.is_set():
                print(f"[DNS] UDP send error: {exc}")

    def _serve_tcp_loop(self, listener: socket.socket):
        while not self._stop_event.is_set():
            try:
                connection, _addr = listener.accept()
            except socket.timeout:
                continue
            except OSError as exc:
                if self._stop_event.is_set() or listener.fileno() < 0:
                    break
                print(f"[DNS] TCP accept error, still listening: {exc}")
                self._stop_event.wait(0.1)
                continue

            threading.Thread(
                target=self._handle_tcp_connection,
                args=(connection,),
                name="ogk-dns-tcp-client",
                daemon=True,
            ).start()


    def _handle_tcp_connection(self, connection: socket.socket):
        try:
            connection.settimeout(4.0)

            while not self._stop_event.is_set():
                try:
                    length_prefix = self._recv_exact(connection, 2)
                    message_length = struct.unpack(
                        "!H", length_prefix
                    )[0]

                    if message_length < 12:
                        break

                    query = self._recv_exact(
                        connection, message_length
                    )

                except (ConnectionError, OSError, struct.error):
                    break

                try:
                    reply = self.handle_query(query, client_is_tcp=True)

                    if not reply:
                        reply = build_servfail_response(query)

                except Exception as exc:
                    print(f"[DNS] TCP query error: {exc}")
                    reply = build_servfail_response(query)

                if not reply:
                    break

                try:
                    connection.sendall(
                        struct.pack("!H", len(reply)) + reply
                    )
                except OSError:
                    break

        finally:
            try:
                connection.close()
            except OSError:
                pass

    def handle_query(self, packet: bytes, client_is_tcp: bool = False) -> bytes:
        domain, qtype, _ = parse_dns_qname(packet)
        sld = extract_second_level_domain(domain)

        if self.is_blocked(domain):
            print(f"[DNS] BLOCKED: {domain} | qtype={qtype}")
            # Canary DoH do trình duyệt/hệ điều hành tự hỏi, không báo cho trẻ.
            if domain not in DOH_CANARY_DOMAINS:
                self._emit_event("blocked_domain", sld)
            return build_nxdomain_response(packet)

        self._emit_event("domain_query", sld)

        if domain in SAFESEARCH_CNAME_MAP:
            # Force IPv4 SafeSearch and prevent IPv6 AAAA bypass
            if qtype == 28:  # AAAA
                return build_nodata_response(packet)
            if qtype == 1:  # A
                try:
                    target = SAFESEARCH_CNAME_MAP[domain]
                    tx_id = int.from_bytes(packet[:2], "big")
                    upstream_query = build_a_query(target, tx_id)
                    upstream_response = self._forward_upstream(
                        upstream_query, client_is_tcp=True
                    )
                    ipv4 = parse_a_answer(upstream_response, tx_id)
                    if ipv4:
                        return build_a_record_response(packet, ipv4)
                except OSError:
                    pass

        return self._forward_upstream(packet, client_is_tcp=client_is_tcp)

    def _forward_upstream(self, packet: bytes, client_is_tcp: bool = False) -> bytes:
        """Forward DNS, validate response và retry resolver khi lỗi."""
        if len(packet) < 12:
            raise OSError("DNS query không hợp lệ.")

        tx_id = int.from_bytes(packet[:2], "big")
        errors = []

        for server in self._upstream_servers:
            try:
                with socket.socket(
                    socket.AF_INET,
                    socket.SOCK_DGRAM,
                ) as upstream:
                    upstream.settimeout(UPSTREAM_TIMEOUT_SEC)
                    upstream.connect(server)
                    upstream.send(packet)
                    response = upstream.recv(65535)

                if len(response) < 12:
                    raise OSError("DNS response quá ngắn.")

                response_id, flags = struct.unpack(
                    "!HH", response[:4]
                )

                if response_id != tx_id:
                    raise OSError("Sai DNS transaction ID.")

                if not (flags & 0x8000):
                    raise OSError("Gói nhận được không phải DNS response.")

                rcode = flags & 0x000F

                # NXDOMAIN là kết quả hợp lệ, không cần hỏi resolver khác.
                # SERVFAIL, REFUSED và các lỗi RCODE khác phải thử fallback.
                if rcode not in (0, 3):
                    raise OSError(
                        f"DNS server trả về RCODE={rcode}."
                    )

                # Client UDP: giữ nguyên cờ TC để client tự hỏi lại bằng TCP.
                # Chỉ lấy bản đầy đủ qua TCP khi client đang dùng TCP.
                if flags & 0x0200 and client_is_tcp:
                    with socket.create_connection(
                        server,
                        timeout=3.0,
                    ) as upstream_tcp:
                        upstream_tcp.sendall(
                            struct.pack("!H", len(packet)) + packet
                        )

                        length_prefix = self._recv_exact(
                            upstream_tcp, 2
                        )
                        length = struct.unpack(
                            "!H", length_prefix
                        )[0]

                        if length < 12:
                            raise OSError(
                                "DNS TCP response quá ngắn."
                            )

                        response = self._recv_exact(
                            upstream_tcp, length
                        )

                    if len(response) < 12:
                        raise OSError(
                            "DNS TCP response không hợp lệ."
                        )

                    response_id, flags = struct.unpack(
                        "!HH", response[:4]
                    )

                    if (
                        response_id != tx_id
                        or not (flags & 0x8000)
                    ):
                        raise OSError(
                            "DNS TCP response không khớp query."
                        )

                    rcode = flags & 0x000F

                    if rcode not in (0, 3):
                        raise OSError(
                            f"DNS TCP server trả về RCODE={rcode}."
                        )

                return response

            except OSError as exc:
                errors.append(f"{server[0]}: {exc}")
                print(
                    f"[DNS] Upstream {server[0]} thất bại: {exc}"
                )

        raise OSError(
            "Tất cả DNS upstream đều thất bại: "
            + " | ".join(errors)
        )
    def _emit_event(self, event_type: str, domain: str):
        if not self.on_event or not domain:
            return

        try:
            self.on_event(event_type, domain)
        except Exception as exc:
            print(f"[DNS] Event callback error: {exc}")
    def set_upstream_dns_servers(self, servers: list[str]):
        """
        Ưu tiên DNS của card mạng Windows.
        DNS công cộng chỉ được dùng làm dự phòng.
        Gọi trước start().
        """
        configured = []

        for value in servers:
            try:
                address = ipaddress.ip_address(str(value).strip())
            except ValueError:
                continue

            if (
                address.version != 4
                or address.is_loopback
                or address.is_unspecified
                or address.is_multicast
            ):
                continue

            server = (str(address), 53)

            if server not in configured:
                configured.append(server)

        # Giữ DNS công cộng làm fallback cuối cùng.
        for server in (
            self.upstream_dns,
            self.upstream_dns_fallback,
        ):
            if server not in configured:
                configured.append(server)

        self._upstream_servers = configured


    def check_upstream(self):
        """
        Kiểm tra DNS upstream trước khi Windows được chuyển sang NRPT.
        Ném OSError nếu không phân giải được một tên miền kiểm thử.
        """
        tx_id = secrets.randbelow(65536)
        query = build_a_query("example.com", tx_id)

        response = self._forward_upstream(query)

        if len(response) < 12:
            raise OSError("DNS upstream trả về response không hợp lệ.")

        response_id, flags, _qd, answer_count, _ns, _ar = (
            struct.unpack("!HHHHHH", response[:12])
        )

        if response_id != tx_id:
            raise OSError("DNS upstream trả về sai transaction ID.")

        if not (flags & 0x8000):
            raise OSError("DNS upstream không trả về DNS response.")

        if (flags & 0x000F) != 0 or answer_count == 0:
            raise OSError(
                f"DNS upstream không phân giải được example.com. "
                f"RCODE={flags & 0x000F}, answers={answer_count}"
            )


    
def build_servfail_response(query: bytes) -> bytes:
    """Build a DNS SERVFAIL response (RCODE=2)."""
    if len(query) < 12:
        return b""

    tx_id = query[:2]
    flags = struct.unpack("!H", query[2:4])[0]
    rd = flags & 0x0100

    resp_flags = 0x8000 | rd | 0x0080 | 0x0002

    header = tx_id + struct.pack("!HHHHH", resp_flags, 1, 0, 0, 0)

    idx = 12
    while idx < len(query) and query[idx] != 0:
        idx += 1 + query[idx]

    question_end = min(len(query), idx + 5)

    return header + query[12:question_end]