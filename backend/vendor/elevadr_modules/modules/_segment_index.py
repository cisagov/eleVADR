"""Fast subnet lookup shared by the detector modules.

Many detectors need "which configured subnet contains this address". Checking the address against every subnet,
once per connection endpoint, costs (connections x subnets): with a few thousand subnets in the Detection Context and
a capture of a few hundred thousand connections that ran for hours. This index answers the same question with at most
one dictionary lookup per distinct prefix length (never more than 33 for IPv4, 129 for IPv6).

Results are identical to the loops they replace:

* ``most_specific_segment`` returns the containing subnet with the longest prefix, and when two configured subnets are
  identical the one listed first.
* ``containing_segments`` returns every containing subnet in the order they were configured.

Any object with a ``.network`` attribute (an ``ipaddress`` network) can be indexed.
"""
from __future__ import annotations

import ipaddress
from typing import Any, Callable, Sequence

_BITS = {4: 32, 6: 128}
_CACHE: dict[int, tuple[Sequence[Any], int, "SegmentIndex"]] = {}
_CACHE_LIMIT = 16


class SegmentIndex:
    __slots__ = ("_tables", "_order", "_position")

    def __init__(self, segments: Sequence[Any]) -> None:
        # version -> prefix length -> network address (as an integer) -> segments with exactly that network, in order
        self._tables: dict[int, dict[int, dict[int, list[Any]]]] = {4: {}, 6: {}}
        self._position: dict[int, int] = {}
        for position, segment in enumerate(segments):
            network = segment.network
            by_length = self._tables[network.version].setdefault(network.prefixlen, {})
            by_length.setdefault(int(network.network_address), []).append(segment)
            self._position[id(segment)] = position
        self._order = {version: sorted(tables, reverse=True) for version, tables in self._tables.items()}

    def _hits(self, address: ipaddress.IPv4Address | ipaddress.IPv6Address):
        version = address.version
        bits = _BITS[version]
        number = int(address)
        tables = self._tables[version]
        for length in self._order[version]:
            shift = bits - length
            found = tables[length].get((number >> shift) << shift)
            if found:
                yield found

    def most_specific(self, address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> Any | None:
        for found in self._hits(address):
            return found[0]
        return None

    def containing(self, address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> list[Any]:
        matches = [segment for found in self._hits(address) for segment in found]
        matches.sort(key=lambda segment: self._position[id(segment)])
        return matches


def segment_index(segments: Sequence[Any]) -> SegmentIndex:
    """The index for this list of subnets, built once and reused for as long as the same list is in use."""
    key = id(segments)
    cached = _CACHE.get(key)
    if cached is not None and cached[0] is segments and cached[1] == len(segments):
        return cached[2]
    index = SegmentIndex(segments)
    if len(_CACHE) >= _CACHE_LIMIT:
        _CACHE.clear()
    _CACHE[key] = (segments, len(segments), index)  # holding the list keeps its id from being reused
    return index


def _address(value: Any) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if isinstance(value, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        return value
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def most_specific_segment(segments: Sequence[Any], address: Any) -> Any | None:
    """The configured subnet with the longest prefix that contains ``address`` (text or an address object)."""
    parsed = _address(address)
    return None if parsed is None else segment_index(segments).most_specific(parsed)


def containing_segments(segments: Sequence[Any], address: Any) -> list[Any]:
    """Every configured subnet containing ``address``, in the order they were configured."""
    parsed = _address(address)
    return [] if parsed is None else segment_index(segments).containing(parsed)


class _ParsedDictSegment:
    """A configured subnet kept as a dict, paired with its parsed network so the shared index can use it."""

    __slots__ = ("network", "segment")

    def __init__(self, network: Any, segment: Any) -> None:
        self.network = network
        self.segment = segment


_DICT_CACHE: dict[tuple[int, int], tuple[Sequence[Any], int, list[_ParsedDictSegment]]] = {}


def _parsed_dict_segments(segments: Sequence[Any], cidr_of: Callable[[Any], str | None]) -> list[_ParsedDictSegment]:
    key = (id(segments), id(cidr_of))
    cached = _DICT_CACHE.get(key)
    if cached is not None and cached[0] is segments and cached[1] == len(segments):
        return cached[2]
    parsed: list[_ParsedDictSegment] = []
    for segment in segments:
        cidr = cidr_of(segment)
        if not cidr:
            continue
        try:
            parsed.append(_ParsedDictSegment(ipaddress.ip_network(cidr, strict=False), segment))
        except ValueError:
            continue  # an invalid subnet never matches
    if len(_DICT_CACHE) >= _CACHE_LIMIT:
        _DICT_CACHE.clear()
    _DICT_CACHE[key] = (segments, len(segments), parsed)
    return parsed


def most_specific_dict_segment(segments: Sequence[Any], address: Any, cidr_of: Callable[[Any], str | None]) -> Any | None:
    """Like ``most_specific_segment`` for subnets kept as dicts. ``cidr_of`` reads a subnet's text from one dict; it must
    be a module-level function (the parsed list is remembered per list and per function). Each subnet is parsed once per
    list, where the loops this replaces re-parsed every subnet for every connection."""
    parsed = _address(address)
    if parsed is None:
        return None
    match = segment_index(_parsed_dict_segments(segments, cidr_of)).most_specific(parsed)
    return None if match is None else match.segment
