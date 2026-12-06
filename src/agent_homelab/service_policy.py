"""Private JSON, HuJSON and exact two-Service policy candidates."""

from __future__ import annotations

import json
import re
from ipaddress import IPv6Address, ip_address, ip_network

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


def _strings(value) -> list[str]:
    if not isinstance(value, list) or not value or any(not isinstance(item, str) for item in value):
        raise CandidateError("existing_access_unresolved")
    return value


def _overlaps(selector: str, services: set[str], addresses: set) -> bool:
    if selector.startswith("svc:"):
        return selector in services or "*" in selector
    try:
        network = ip_network(selector.strip("[]"), strict=False)
    except ValueError:
        # Tags, aliases, groups and unresolved selectors could cover the Service.
        return True
    return any(
        address in network or (
            address.version == 4 and network.version == 6 and IPv6Address(f"::ffff:{address}") in network
        )
        for address in addresses
    )


def _allows_port(capability: str) -> bool:
    protocol, separator, port = capability.partition(":")
    if not separator:
        if protocol in {"udp", "icmp"}:
            return False
        return protocol == "tcp" or _port_matches(protocol, {443})
    if protocol in {"udp", "icmp"}:
        return False
    if protocol not in {"tcp", "*"}:
        raise CandidateError("existing_access_unresolved")
    return _port_matches(port, {443})


def _check_inert(policy: dict, services: set[str], tags: set[str], addresses: set) -> None:
    auto = policy.get("autoApprovers", {}).get("services", {})
    if not isinstance(auto, dict):
        raise CandidateError("service_auto_approval_unresolved")
    for selector, owners in auto.items():
        if not _strings(owners) or not re.fullmatch(r"(?:svc:|tag:)[a-z0-9-]+|autogroup:tagged", selector):
            raise CandidateError("service_auto_approval_unresolved")
        if selector in services | tags | {"autogroup:tagged"}:
            raise CandidateError("service_auto_approval_possible")

    grants, acls = policy.get("grants", []), policy.get("acls", [])
    if any(not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows)
           for rows in (grants, acls)):
        raise CandidateError("existing_access_unresolved")
    for row in grants:
        if any(_overlaps(dst, services, addresses) for dst in _strings(row.get("dst"))):
            if "ip" in row and any(_allows_port(port) for port in _strings(row["ip"])):
                raise CandidateError("existing_access_unresolved")
    for row in acls:
        if row.get("action") != "accept":
            raise CandidateError("existing_access_unresolved")
        if row.get("proto") in ("udp", "icmp"):
            continue
        for selector in _strings(row.get("dst")):
            host, separator, port = selector.rpartition(":")
            if not separator or (_overlaps(host, services, addresses) and _port_matches(port, {443})):
                raise CandidateError("existing_access_unresolved")
    for row in policy.get("nodeAttrs", []):
        if "funnel" in _strings(row.get("attr")) and any(
            _overlaps(dst, services, addresses) for dst in _strings(row.get("target"))
        ):
            raise CandidateError("service_funnel_possible")


def candidate_policy(baseline: str, records: dict, device_addresses: list[str]) -> str:
    """Append the sole approved grant without rewriting incumbent policy bytes."""
    source, uncommented, normalized, decoder, policy = _read_policy(baseline.encode("utf-8"))
    try:
        addresses = {ip_address(addr) for record in records.values() for addr in record["addresses"]}
        devices = [ip_address(addr) for addr in device_addresses]
        tags = {tag for record in records.values() for tag in record["tags"]}
        _check_inert(policy, set(records), tags, addresses)
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        if isinstance(exc, CandidateError):
            raise
        raise CandidateError("service_policy_unqualified") from None
    desired = {
        "src": sorted({f"{addr}/{addr.max_prefixlen}" for addr in devices}),
        "dst": sorted(records),
        "ip": ["tcp:443"],
    }
    grant = json.dumps(desired, separators=(",", ":"))
    if "grants" in policy:
        offset = _closing_offset(normalized, decoder, "grants")
        items = policy["grants"]
        addition = f"\n    {grant}\n"
    else:
        offset = normalized.rindex("}")
        items = policy
        addition = f'\n  "grants": [{grant}]\n'
    comma = "," if items and not uncommented[:offset].rstrip().endswith(",") else ""
    return source[:offset] + comma + addition + source[offset:]
