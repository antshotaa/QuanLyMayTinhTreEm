import json
from pathlib import Path
import struct

from agent.network.dns_proxy import (
    LocalDNSProxy,
    build_nxdomain_response,
    extract_second_level_domain,
    parse_dns_qname,
)
from agent.network.domain_classifier import DomainClassifier, VALID_CATEGORIES


TEST_DATASET_PATH = Path(__file__).resolve().parent / "test_domains_dataset.json"


def _build_dns_query(domain: str, tx_id: int = 0x1234) -> bytes:
    header = struct.pack("!HHHHHH", tx_id, 0x0100, 1, 0, 0, 0)
    qname = b"".join(
        bytes([len(label)]) + label.encode("ascii")
        for label in domain.strip(".").split(".")
    ) + b"\x00"
    return header + qname + struct.pack("!HH", 1, 1)


def test_domain_categories_dataset_has_at_least_200_entries():
    classifier = DomainClassifier()
    assert classifier.total_domains >= 200
    data = json.loads(classifier.dataset_path.read_text(encoding="utf-8"))
    assert set(data["categories"].keys()) == set(VALID_CATEGORIES)


def test_age_6_11_default_policy_zero_false_positives_on_education():
    dataset = json.loads(TEST_DATASET_PATH.read_text(encoding="utf-8"))
    proxy = LocalDNSProxy()
    proxy.apply_age_6_11_default_policy()

    edu_domains = dataset["education_20"]
    assert len(edu_domains) == 20
    false_positives = [d for d in edu_domains if proxy.is_blocked(d)]
    assert false_positives == []

    # Child-appropriate entertainment should also be allowed
    ent_domains = dataset["child_entertainment_10"]
    assert len(ent_domains) == 10
    assert [d for d in ent_domains if proxy.is_blocked(d)] == []


def test_age_6_11_default_policy_blocks_restricted_social_games_and_doh():
    dataset = json.loads(TEST_DATASET_PATH.read_text(encoding="utf-8"))
    proxy = LocalDNSProxy()
    proxy.apply_age_6_11_default_policy()

    must_block = (
        dataset["social_media_8"]
        + dataset["online_games_7"]
        + dataset["doh_endpoints_5"]
        + dataset["simulated_blocked_10"]
    )
    assert len(must_block) == 30
    blocked_count = sum(1 for d in must_block if proxy.is_blocked(d))
    block_rate = blocked_count / len(must_block)
    assert block_rate >= 0.95

    # Subdomain and DoH canary blocking
    assert proxy.is_blocked("sub.facebook.com") is True
    assert proxy.is_blocked("video.sim-restricted-01.example") is True
    assert proxy.is_blocked("use-application-dns.net") is True


def test_permanent_allowlist_cannot_be_overridden_by_blocklist():
    proxy = LocalDNSProxy()
    proxy.update_blocked_domains(["111.gov.vn", "hcmus.edu.vn", "moet.gov.vn"])
    assert proxy.is_blocked("111.gov.vn") is False
    assert proxy.is_blocked("hcmus.edu.vn") is False
    assert proxy.is_blocked("moet.gov.vn") is False


def test_dns_query_parsing_nxdomain_and_sld():
    pkt = _build_dns_query("sub.sim-restricted-01.example", tx_id=0xABCD)
    qname, qtype, qclass = parse_dns_qname(pkt)
    assert qname == "sub.sim-restricted-01.example"
    assert qtype == 1
    assert qclass == 1

    resp = build_nxdomain_response(pkt)
    tx_id, flags, qdcount, ancount = struct.unpack("!HHHH", resp[:8])
    assert tx_id == 0xABCD
    assert (flags & 0x000F) == 3  # NXDOMAIN
    assert qdcount == 1
    assert ancount == 0
    assert extract_second_level_domain("sub.example.com") == "example.com"
