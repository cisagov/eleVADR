from __future__ import annotations

import ipaddress
import random
from dataclasses import dataclass

from backend.integration.detector_runtime import ensure_detector_package


@dataclass(frozen=True, slots=True)
class Seg:
    name: str
    network: ipaddress.IPv4Network | ipaddress.IPv6Network


def _helpers():
    ensure_detector_package()
    from elevadr_modules.modules._segment_index import containing_segments, most_specific_segment, segment_index

    return containing_segments, most_specific_segment, segment_index


# The loops this replaces, copied from the detectors, are the reference.
def reference_most_specific(segments, address):
    matches = [s for s in segments if address.version == s.network.version and address in s.network]
    return max(matches, key=lambda s: s.network.prefixlen) if matches else None


def reference_first_wins(segments, address):
    best = None
    for s in segments:
        if address.version == s.network.version and address in s.network:
            if best is None or s.network.prefixlen > best.network.prefixlen:
                best = s
    return best


def reference_containing(segments, address):
    return [s for s in segments if address.version == s.network.version and address in s.network]


def _random_segments(rng: random.Random, count: int) -> list[Seg]:
    segments = []
    for i in range(count):
        if rng.random() < 0.75:
            plen = rng.choice([8, 12, 16, 20, 24, 24, 24, 28, 30, 32, 0])
            net = ipaddress.ip_network((rng.choice([10, 172, 192]) << 24 | rng.getrandbits(24), plen), strict=False)
        else:
            plen = rng.choice([16, 32, 48, 64, 64, 96, 128])
            base = (0xFD00 << 112) | rng.getrandbits(48) << 64
            net = ipaddress.ip_network((base, plen), strict=False)
        segments.append(Seg(f"s{i}", net))
    if segments:  # force identical duplicates and nested networks
        segments.append(Seg("dup", segments[0].network))
        segments.append(Seg("nested", ipaddress.ip_network(f"{segments[0].network.network_address}/{min(segments[0].network.max_prefixlen, segments[0].network.prefixlen + 2)}", strict=False)))
    return segments


def _random_addresses(rng: random.Random, segments: list[Seg], count: int):
    addresses = []
    for _ in range(count):
        if segments and rng.random() < 0.7:
            net = rng.choice(segments).network  # inside a configured network
            span = net.num_addresses
            addresses.append(ipaddress.ip_address(int(net.network_address) + rng.randrange(span)))
        elif rng.random() < 0.5:
            addresses.append(ipaddress.ip_address(rng.getrandbits(32)))
        else:
            addresses.append(ipaddress.ip_address(rng.getrandbits(128)))
    return addresses


def test_matches_the_loops_it_replaces_on_random_overlapping_subnets() -> None:
    containing_segments, most_specific_segment, _ = _helpers()
    rng = random.Random(20261206)
    checked = 0
    for round_number in range(60):
        segments = _random_segments(rng, rng.choice([0, 1, 3, 10, 60, 300]))
        rng.shuffle(segments)
        for address in _random_addresses(rng, segments, 80):
            expected = reference_most_specific(segments, address)
            assert most_specific_segment(segments, address) is expected, (round_number, address)
            assert most_specific_segment(segments, address) is reference_first_wins(segments, address)
            assert containing_segments(segments, address) == reference_containing(segments, address)
            checked += 1
    assert checked > 2000


def test_accepts_text_and_rejects_non_addresses() -> None:
    containing_segments, most_specific_segment, _ = _helpers()
    segments = [Seg("a", ipaddress.ip_network("10.0.0.0/8")), Seg("b", ipaddress.ip_network("10.1.0.0/16"))]
    assert most_specific_segment(segments, "10.1.2.3").name == "b"
    assert most_specific_segment(segments, "10.9.9.9").name == "a"
    assert most_specific_segment(segments, "192.168.0.1") is None
    assert most_specific_segment(segments, "not an address") is None
    assert most_specific_segment(segments, "") is None
    assert containing_segments(segments, "not an address") == []
    assert [s.name for s in containing_segments(segments, "10.1.2.3")] == ["a", "b"]  # configured order


def test_does_not_mix_ipv4_and_ipv6() -> None:
    _, most_specific_segment, _ = _helpers()
    segments = [Seg("v6", ipaddress.ip_network("::/0")), Seg("v4", ipaddress.ip_network("0.0.0.0/0"))]
    assert most_specific_segment(segments, "10.0.0.1").name == "v4"
    assert most_specific_segment(segments, "fd00::1").name == "v6"


def test_the_first_of_two_identical_subnets_wins() -> None:
    _, most_specific_segment, _ = _helpers()
    first, second = Seg("first", ipaddress.ip_network("10.0.0.0/24")), Seg("second", ipaddress.ip_network("10.0.0.0/24"))
    assert most_specific_segment([first, second], "10.0.0.5") is first
    assert most_specific_segment([second, first], "10.0.0.5") is second


def test_index_is_reused_for_the_same_list_and_rebuilt_for_another() -> None:
    _, _, segment_index = _helpers()
    one = [Seg("a", ipaddress.ip_network("10.0.0.0/24"))]
    two = [Seg("b", ipaddress.ip_network("10.0.0.0/24"))]
    assert segment_index(one) is segment_index(one)
    assert segment_index(one) is not segment_index(two)
    one.append(Seg("c", ipaddress.ip_network("10.0.1.0/24")))  # a list that grew is not served a stale index
    assert segment_index(one).most_specific(ipaddress.ip_address("10.0.1.9")).name == "c"


def test_is_fast_with_thousands_of_subnets() -> None:
    import time

    _, most_specific_segment, _ = _helpers()
    segments = [Seg(f"s{i}", ipaddress.ip_network(f"10.{(i >> 8) & 255}.{i & 255}.0/24")) for i in range(5000)]
    addresses = [f"10.{(i >> 8) & 255}.{i & 255}.7" for i in range(0, 60000, 3)]
    start = time.perf_counter()
    for text in addresses:
        most_specific_segment(segments, text)
    assert time.perf_counter() - start < 2.0  # the old scan took about a second per thousand lookups at this size


# ---- subnets kept as dicts (what the HTTP, file-extraction and protocol-exposure detectors use) ---------------

def _cidr_of(segment):
    return str(segment.get("cidr") or segment.get("subnet") or "").strip()


def _reference_dict_lookup(segments, address):
    """The loop this replaced: parse every subnet's text for every lookup, keep the longest matching prefix."""
    matches = []
    for segment in segments:
        cidr = _cidr_of(segment)
        if not cidr:
            continue
        try:
            network = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            continue
        if address.version == network.version and address in network:
            matches.append((network.prefixlen, segment))
    return max(matches, key=lambda item: item[0])[1] if matches else None


def test_dict_lookup_matches_the_loop_it_replaces_including_bad_entries() -> None:
    ensure_detector_package()
    from elevadr_modules.modules._segment_index import most_specific_dict_segment

    rng = random.Random(77)
    checked = 0
    for round_number in range(40):
        segments = []
        for seg in _random_segments(rng, rng.choice([0, 2, 12, 80, 250])):
            entry = {"name": seg.name}
            entry["cidr" if rng.random() < 0.6 else "subnet"] = str(seg.network)
            segments.append(entry)
        # entries a real Context can contain: blank, missing, malformed, and a host written without a prefix
        segments += [{"name": "blank", "cidr": ""}, {"name": "none"}, {"name": "bad", "cidr": "10.0.0.0/99"}, {"name": "text", "cidr": "not a cidr"}, {"name": "host", "cidr": "10.0.0.5"}]
        rng.shuffle(segments)
        for address in _random_addresses(rng, [Seg("x", ipaddress.ip_network("10.0.0.0/8"))], 60):
            got = most_specific_dict_segment(segments, address, _cidr_of)
            assert got is _reference_dict_lookup(segments, address), (round_number, address)
            checked += 1
    assert checked == 40 * 60


def test_dict_lookup_accepts_text_and_ignores_invalid_input() -> None:
    ensure_detector_package()
    from elevadr_modules.modules._segment_index import most_specific_dict_segment

    segments = [{"name": "wide", "cidr": "10.0.0.0/8"}, {"name": "narrow", "subnet": "10.1.0.0/16"}]
    assert most_specific_dict_segment(segments, "10.1.2.3", _cidr_of)["name"] == "narrow"
    assert most_specific_dict_segment(segments, "10.9.9.9", _cidr_of)["name"] == "wide"
    assert most_specific_dict_segment(segments, "192.168.0.1", _cidr_of) is None
    assert most_specific_dict_segment(segments, "nonsense", _cidr_of) is None
    assert most_specific_dict_segment([], "10.1.2.3", _cidr_of) is None


def test_dict_lookup_parses_each_subnet_once_per_list(monkeypatch) -> None:
    ensure_detector_package()
    from elevadr_modules.modules import _segment_index

    segments = [{"name": f"s{i}", "cidr": f"10.{i >> 8}.{i & 255}.0/24"} for i in range(300)]
    calls = {"n": 0}
    real = ipaddress.ip_network

    def counting(*args, **kwargs):
        calls["n"] += 1
        return real(*args, **kwargs)

    monkeypatch.setattr(_segment_index.ipaddress, "ip_network", counting)
    for i in range(1000):
        _segment_index.most_specific_dict_segment(segments, f"10.0.{i % 256}.9", _cidr_of)
    assert calls["n"] == 300  # the old loop made 300 x 1,000
