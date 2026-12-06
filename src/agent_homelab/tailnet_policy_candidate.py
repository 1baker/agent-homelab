"""Build a narrow offline policy candidate without rewriting the saved policy."""

from __future__ import annotations

import json
import re
from ipaddress import IPv4Address, ip_network

from .tailnet_binding_plan import (
    _TAILNET_IPV4,
    ApprovedService,
    BindingPlanError,
    OptionAApproval,
    effective_listener_sha256,
)

_STRING = r'"(?:[^"\\\x00-\x1f]|\\.)*"'
_COMMENTS = re.compile(rf"{_STRING}|//[^\r\n]*|/\*[\s\S]*?(?:\*/|\Z)")
_TRAILING_COMMAS = re.compile(rf"{_STRING}|,(?=\s*[\]}}])")
_SPACE = re.compile(r"\s*")
_COLON = re.compile(r"\s*:\s*")
_COMMA = re.compile(r"\s*,\s*")
_ACCOUNT = re.compile(r"[A-Za-z0-9_.+%-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")


class CandidateError(ValueError):
    """Refusal to produce a candidate from the binding or policy evidence."""


def _unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise CandidateError("policy_invalid")
    return result


def _reject_constant(_value):
    raise CandidateError("policy_invalid")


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


def _address_may_match(selector: str, address: IPv4Address) -> bool:
    try:
        return address in ip_network(selector, strict=False)
    except ValueError:
        # A group, tag, alias, or other unknown selector can include the target.
        return True


def _strings(value) -> list[str]:
    if not isinstance(value, list) or not value or any(not isinstance(item, str) for item in value):
        raise CandidateError("existing_access_unresolved")
    return value


def _grant_may_overlap(row: dict, address: IPv4Address, ports: set[int]) -> bool:
    if not any(_address_may_match(dst, address) for dst in _strings(row.get("dst"))):
        return False
    for capability in _strings(row.get("ip")):
        protocol, _, selector = capability.partition(":")
        if protocol == "tcp" and _port_matches(selector or "*", ports):
            return True
        if protocol not in {"tcp", "udp", "icmp"}:
            return True
    return False


def _acl_may_overlap(row: dict, address: IPv4Address, ports: set[int]) -> bool:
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


def _desired_grant(bindings: dict):
    try:
        account = bindings["account"]
        rows = bindings["bindings"]
        if type(bindings["schema_version"]) is not int or bindings["schema_version"] != 2:
            raise ValueError
        if not _ACCOUNT.fullmatch(account) or not isinstance(rows, list) or not rows:
            raise ValueError
        address = IPv4Address(rows[0]["address"])
        if address not in _TAILNET_IPV4:
            raise ValueError
        ports = set()
        services = set()
        for row in rows:
            port, service = row["port"], row["service"]
            if (
                row["address"] != str(address) or row["protocol"] != "tcp"
                or type(port) is not int or not 1 <= port <= 65535 or port in ports
                or not isinstance(service, str) or service in services
            ):
                raise ValueError
            ports.add(port)
            services.add(service)
    except (KeyError, TypeError, ValueError, IndexError) as exc:
        raise CandidateError("bindings_invalid") from exc
    return address, ports, {
        "src": [account], "dst": [f"{address}/32"], "ip": [f"tcp:{port}" for port in sorted(ports)],
    }


def decode_binding_record(payload: bytes) -> dict:
    try:
        record = json.loads(payload, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
        if not isinstance(record, dict):
            raise ValueError
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise CandidateError("bindings_invalid") from exc
    return record


def render_policy_candidate(baseline: bytes, bindings: dict, approval: OptionAApproval) -> bytes:
    """Insert one exact grant and fail closed on existing potentially wider access."""
    address, ports, desired = _desired_grant(bindings)
    if bindings.get("approval_sha256") != approval.sha256:
        raise CandidateError("option_a_binding_approval_mismatch")
    try:
        selected = []
        for row in bindings["bindings"]:
            listener = row["listener"]
            destination = {"address": row["address"], "port": row["port"], "protocol": row["protocol"],
                           "publication": "tailnet"}
            digest = effective_listener_sha256(listener)
            if (
                not isinstance(row.get("paths"), list) or listener["service"] != row["service"]
                or listener["destination"] != destination or row["listener_sha256"] != digest
            ):
                raise BindingPlanError("effective_listener_binding_mismatch")
            selected.append(ApprovedService(row["service"], tuple(row["paths"]), digest))
        approval.require(bindings["account"], selected)
    except (KeyError, TypeError, ValueError) as exc:
        raise CandidateError("option_a_binding_scope_unqualified") from exc
    source, uncommented, normalized, decoder, policy = _read_policy(baseline)
    grants, acls = policy.get("grants", []), policy.get("acls", [])
    if any(not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows) for rows in (grants, acls)):
        raise CandidateError("existing_access_unresolved")
    if any(_acl_may_overlap(row, address, ports) for row in acls) or any(
        _grant_may_overlap(row, address, ports) for row in grants if row != desired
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
