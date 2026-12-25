import socket
import struct
import threading
from typing import Callable

from agent.network.domain_classifier import DomainClassifier


PERMANENT_ALLOWLIST = {
    "localhost",
    "111.gov.vn",
    "tongdai111.vn",
    "moet.gov.vn",
}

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


def extract_second_level_domain(domain: str) -> str:
    """Return second-level domain (e.g. sub.example.com -> example.com) per NT2."""
    parts = [p for p in domain.lower().strip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    return ".".join(parts[-2:])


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
        self.on_event = on_event
        self.classifier = classifier or DomainClassifier()
        self.block_doh = block_doh
        self._blocked_domains: set[str] = set()
        self._blocked_categories: set[str] = set(blocked_categories or set())
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None

    def update_blocked_domains(self, domains: list[str]):
        with self._lock:
            self._blocked_domains = {
                d.lower().strip(".") for d in domains if d and d.strip()
            }

    def update_blocked_categories(self, categories: list[str] | set[str]):
        with self._lock:
            self._blocked_categories = {c.strip().lower() for c in categories if c and c.strip()}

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
            return True
        if self.block_doh and self.classifier.is_doh_endpoint(d):
            return True
        with self._lock:
            if any(
                d == blocked or d.endswith(f".{blocked}")
                for blocked in self._blocked_domains
            ):
                return True
            if self._blocked_categories:
                category = self.classifier.classify(d)
                if category in self._blocked_categories:
                    return True
        return False

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind((self.listen_host, self.listen_port))
        self._sock.settimeout(0.5)
        self._thread = threading.Thread(
            target=self._serve_loop, name="ogk-dns-proxy", daemon=True
        )
        self._thread.start()

    def stop(self):
        self._stop_event.set()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread:
            self._thread.join(timeout=2)

    def handle_query(self, packet: bytes) -> bytes:
        domain, qtype, _ = parse_dns_qname(packet)
        sld = extract_second_level_domain(domain)

        if self.is_blocked(domain):
            if self.on_event and sld:
                self.on_event("blocked_domain", sld)
            return build_nxdomain_response(packet)

        if self.on_event and sld:
            self.on_event("domain_query", sld)

        if domain in SAFESEARCH_CNAME_MAP:
            # Force IPv4 SafeSearch and prevent IPv6 AAAA bypass
            if qtype == 28:  # AAAA
                return build_nodata_response(packet)
            if qtype == 1:  # A
                try:
                    target = SAFESEARCH_CNAME_MAP[domain]
                    ipv4 = socket.gethostbyname(target)
                    return build_a_record_response(packet, ipv4)
                except OSError:
                    pass

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream:
            upstream.settimeout(3.0)
            upstream.sendto(packet, self.upstream_dns)
            resp, _ = upstream.recvfrom(4096)
            return resp

    def _serve_loop(self):
        assert self._sock is not None
        while not self._stop_event.is_set():
            try:
                data, addr = self._sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                reply = self.handle_query(data)
                if reply:
                    self._sock.sendto(reply, addr)
            except Exception:
                continue
