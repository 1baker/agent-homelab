"""Append an exact Serve grant while preserving unrelated HuJSON bytes."""

from __future__ import annotations

import json
import re
from ipaddress import IPv4Address, IPv6Address, ip_network

_MAPPED_IPV4 = ip_network("::ffff:0:0/96")

_STRING = r'"(?:[^"\\\x00-\x1f]|\\.)*"'
_COMMENTS = re.compile(rf"{_STRING}|//[^\r\n]*|/\*[\s\S]*?(?:\*/|\Z)")
_TRAILING_COMMAS = re.compile(rf"{_STRING}|,(?=\s*[\]}}])")
_SPACE = re.compile(r"\s*")
_COLON = re.compile(r"\s*:\s*")
_COMMA = re.compile(r"\s*,\s*")


class CandidateError(ValueError):
    """Refusal to produce a candidate from the binding or policy evidence."""


def _unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise CandidateError("policy_invalid")
    return result


def _reject_constant(_value):
    raise CandidateError("policy_invalid")



def parse_private_json(payload: bytes) -> dict:
    try:
        result = json.loads(payload, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
        if not isinstance(result, dict):
            raise ValueError
    except (ValueError, RecursionError):
        raise CandidateError("invalid_private_json") from None
    return result


def _hide_comment(match):
    token = match[0]
    if token.startswith("/*") and not token.endswith("*/"):
        raise CandidateError("policy_invalid")
    return re.sub(r"[^\r\n]", " ", token) if token.startswith("/") else token


def _read_policy(data: bytes):
    try:
        source = data.decode("utf-8")
        # Keep character offsets while giving the strict JSON decoder HuJSON's
        # comment and trailing comma semantics.
        uncommented = _COMMENTS.sub(_hide_comment, source)

        def hide_trailing_comma(match):
            if match[0] != ",":
                return match[0]
            preceding = match.start() - 1
            while preceding >= 0 and uncommented[preceding] in " \t\r\n":
                preceding -= 1
            return " " if preceding >= 0 and uncommented[preceding] not in "{[,:" else ","

        normalized = _TRAILING_COMMAS.sub(hide_trailing_comma, uncommented)
        decoder = json.JSONDecoder(object_pairs_hook=_unique_object, parse_constant=_reject_constant)
        policy = decoder.decode(normalized)
        if not isinstance(policy, dict):
            raise CandidateError("policy_invalid")
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise CandidateError("policy_invalid") from exc
    return source, uncommented, normalized, decoder, policy


def _closing_offset(normalized: str, decoder: json.JSONDecoder, field: str) -> int:
    """Locate the last delimiter of one decoded top-level field."""
    offset = normalized.index("{") + 1
    while True:
        offset = _SPACE.match(normalized, offset).end()
        key, offset = decoder.raw_decode(normalized, offset)
        offset = _COLON.match(normalized, offset).end()
        _, offset = decoder.raw_decode(normalized, offset)
        if key == field:
            return offset - 1
        offset = _COMMA.match(normalized, offset).end()


def _port_matches(selector: str, ports: set[int]) -> bool:
    if selector == "*":
        return True
    for value in selector.split(","):
        match = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", value)
        if not match:
            raise CandidateError("existing_access_unresolved")
        lower, upper = int(match[1]), int(match[2] or match[1])
        if not 1 <= lower <= upper <= 65535:
            raise CandidateError("existing_access_unresolved")
        if any(lower <= port <= upper for port in ports):
            return True
    return False


def _address_may_match(selector: str, address: IPv4Address | IPv6Address) -> bool:
    try:
        network = ip_network(selector.strip("[]"), strict=False)
        if isinstance(address, IPv4Address) and network.version == 6 and network.overlaps(_MAPPED_IPV4):
            return IPv6Address(f"::ffff:{address}") in network
        return address in network
    except ValueError:
        # A group, tag, alias, or other unknown selector can include the target.
        return True


def _strings(value) -> list[str]:
    if not isinstance(value, list) or not value or any(not isinstance(item, str) for item in value):
        raise CandidateError("existing_access_unresolved")
    return value


def _grant_may_overlap(row: dict, address: IPv4Address | IPv6Address, ports: set[int]) -> bool:
    if not any(_address_may_match(dst, address) for dst in _strings(row.get("dst"))):
        return False
    for capability in _strings(row.get("ip")):
        protocol, _, selector = capability.partition(":")
        if protocol == "tcp" and _port_matches(selector or "*", ports):
            return True
        if protocol not in {"tcp", "udp", "icmp"}:
            return True
    return False


def _acl_may_overlap(row: dict, address: IPv4Address | IPv6Address, ports: set[int]) -> bool:
    if row.get("action") != "accept":
        raise CandidateError("existing_access_unresolved")
    if row.get("proto") in ("udp", "icmp"):
        return False
    for selector in _strings(row.get("dst")):
        host, separator, destination_ports = selector.rpartition(":")
        if not separator:
            raise CandidateError("existing_access_unresolved")
        if _address_may_match(host, address) and _port_matches(destination_ports, ports):
            return True
    return False


def render_serve_grant(
    baseline: bytes, account: str, addresses: tuple[IPv4Address | IPv6Address, ...], ports: set[int],
) -> bytes:
    """Append one approved account's exact grant, holding on possible existing access."""
    desired = {
        "src": [account], "dst": [f"{address}/{address.max_prefixlen}" for address in addresses],
        "ip": [f"tcp:{port}" for port in sorted(ports)],
    }
    source, uncommented, normalized, decoder, policy = _read_policy(baseline)
    grants, acls = policy.get("grants", []), policy.get("acls", [])
    if any(not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows) for rows in (grants, acls)):
        raise CandidateError("existing_access_unresolved")
    if any(
        any(_acl_may_overlap(row, address, ports) for row in acls)
        or any(_grant_may_overlap(row, address, ports) for row in grants if row != desired)
        for address in addresses
    ):
        raise CandidateError("existing_access_unresolved")
    if desired in grants:
        return baseline

    grant = json.dumps(desired, separators=(",", ":"))
    if "grants" in policy:
        offset = _closing_offset(normalized, decoder, "grants")
        items = grants
        addition = f"\n    {grant}\n"
    else:
        offset = normalized.rindex("}")
        items = policy
        addition = f'\n  "grants": [{grant}]\n'
    comma = "," if items and not uncommented[:offset].rstrip().endswith(",") else ""
    return (source[:offset] + comma + addition + source[offset:]).encode("utf-8")
