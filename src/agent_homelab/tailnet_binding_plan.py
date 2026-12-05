"""Select private TCP destinations from owner-qualified inventory observations."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from ipaddress import AddressValueError, IPv4Address, IPv4Network

_TAILNET_IPV4 = IPv4Network("100.64.0.0/10")
_ACCOUNT = re.compile(r"[A-Za-z0-9_.+%-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")


class BindingPlanError(ValueError):
    """Refusal to derive bindings from the supplied inventory evidence."""


@dataclass(frozen=True)
class ApprovedService:
    service: str
    paths: tuple[str, ...]


@dataclass(frozen=True)
class OptionAApproval:
    """The independently selected account and three service/path scopes."""

    account: str
    services: tuple[ApprovedService, ...]
    sha256: str

    @classmethod
    def from_record(cls, record: dict, digest: str) -> OptionAApproval:
        try:
            if set(record) != {"scope", "account", "services"} or record["scope"] != "option-a":
                raise ValueError
            account, rows = record["account"], record["services"]
            if not _ACCOUNT.fullmatch(account) or not isinstance(rows, list) or len(rows) != 3:
                raise ValueError
            if any(not isinstance(row, dict) or not isinstance(row.get("paths"), list) for row in rows):
                raise ValueError
            services = tuple(ApprovedService(row["service"], _paths(tuple(row["paths"]))) for row in rows)
            if len({item.service for item in services}) != 3 or any(
                not re.fullmatch(r"[a-z0-9][a-z0-9-]*", item.service) for item in services
            ):
                raise ValueError
        except (KeyError, TypeError, ValueError) as exc:
            raise BindingPlanError("option_a_approval_invalid") from exc
        return cls(account, services, digest)

    def require(self, account: str, requested: Iterable[ApprovedService]) -> None:
        if account != self.account:
            raise BindingPlanError("option_a_account_not_approved")
        for item in requested:
            if ApprovedService(item.service, _paths(item.paths)) not in self.services:
                raise BindingPlanError("option_a_service_not_approved")


@dataclass(frozen=True)
class OccupiedPortOwner:
    port: int
    service: str
    origin_port: int


@dataclass(frozen=True)
class ObservedIngress:
    """One scoped origin, including the complete set of routes it serves."""

    service: str
    node: str
    origin_host: str
    origin_port: int
    paths: tuple[str, ...]
    tailnet_port: int | None = None


@dataclass(frozen=True)
class TailnetBinding:
    service: str
    node: str
    address: str
    port: int
    origin_port: int
    paths: tuple[str, ...]
    protocol: str = "tcp"


def _port(value: int) -> bool:
    return type(value) is int and 1 <= value <= 65535


def _paths(values: tuple[str, ...]) -> tuple[str, ...]:
    if not values or any(
        not isinstance(path, str) or not path.startswith("/") or "//" in path
        or any(char in path for char in "%?#\\")
        or any(not char.isascii() or char.isspace() or ord(char) < 32 or ord(char) == 127 for char in path)
        or any(part in {".", ".."} for part in path.split("/"))
        for path in values
    ) or len(set(values)) != len(values):
        raise BindingPlanError("ingress_paths_invalid")
    return tuple(sorted(values))


def plan_tailnet_bindings(
    approved: Iterable[ApprovedService],
    observations: Iterable[ObservedIngress],
    *,
    node: str,
    address: str,
    port_range: tuple[int, int],
    occupied_ports: Iterable[int],
    reserved_ports: Iterable[int] = (),
    occupied_port_owners: Iterable[OccupiedPortOwner] = (),
    reservation_owners: Iterable[OccupiedPortOwner] = (),
) -> tuple[TailnetBinding, ...]:
    """Plan from complete observations for the selected node and its TCP ports.

    The inventory owner qualifies the node/address join and the route contents.
    Port selection does not create an ingress or prove a network policy.
    """
    try:
        destination = IPv4Address(address)
    except AddressValueError:
        raise BindingPlanError("tailnet_address_invalid") from None
    if not isinstance(address, str) or destination not in _TAILNET_IPV4:
        raise BindingPlanError("tailnet_address_invalid")
    lower, upper = port_range
    ports, reserved = tuple(occupied_ports), tuple(reserved_ports)
    if (
        not _port(lower) or not _port(upper) or lower > upper
        or any(not _port(port) for port in (*ports, *reserved))
    ):
        raise BindingPlanError("tailnet_ports_invalid")
    occupied = set(ports)
    owners = tuple(occupied_port_owners)
    owner_by_port = {owner.port: owner for owner in owners}
    if len(owner_by_port) != len(owners) or any(
        not _port(owner.port) or not _port(owner.origin_port) or owner.port not in occupied for owner in owners
    ):
        raise BindingPlanError("incumbent_owner_evidence_invalid")

    reservations = tuple(reservation_owners)
    reserved_owner_by_port = {owner.port: owner for owner in reservations}
    if len(reserved_owner_by_port) != len(reservations) or any(
        owner.port not in reserved or not _port(owner.origin_port) for owner in reservations
    ):
        raise BindingPlanError("reservation_owner_evidence_invalid")

    approvals = sorted(approved, key=lambda item: item.service)
    if not approvals or len({item.service for item in approvals}) != len(approvals):
        raise BindingPlanError("approved_services_invalid")
    evidence = tuple(observations)
    origins = Counter((item.node, item.origin_host, item.origin_port) for item in evidence)
    incumbents = Counter(item.tailnet_port for item in evidence if item.node == node and item.tailnet_port is not None)

    selections = []
    for approval in approvals:
        matches = [item for item in evidence if item.service == approval.service]
        if len(matches) != 1:
            raise BindingPlanError("ingress_missing_or_ambiguous")
        ingress = matches[0]
        paths = _paths(approval.paths)
        if (
            ingress.node != node or ingress.origin_host != "127.0.0.1" or not _port(ingress.origin_port)
            or _paths(ingress.paths) != paths
        ):
            raise BindingPlanError("ingress_scope_mismatch")
        if origins[(node, ingress.origin_host, ingress.origin_port)] != 1:
            raise BindingPlanError("ingress_origin_conflict")
        incumbent = ingress.tailnet_port
        if incumbent is not None:
            if not _port(incumbent) or incumbent not in occupied or not lower <= incumbent <= upper:
                raise BindingPlanError("incumbent_port_unqualified")
            if incumbents[incumbent] != 1:
                raise BindingPlanError("incumbent_port_conflict")
            expected_owner = OccupiedPortOwner(incumbent, approval.service, ingress.origin_port)
            if incumbent in reserved and reserved_owner_by_port.get(incumbent) != expected_owner:
                raise BindingPlanError("incumbent_port_reserved")
            if owner_by_port.get(incumbent) != expected_owner:
                raise BindingPlanError("incumbent_owner_unqualified")
        selections.append((approval.service, ingress, paths))

    unavailable = occupied | set(reserved) | set(incumbents)
    free_ports = (port for port in range(lower, upper + 1) if port not in unavailable)
    bindings = []
    for service, ingress, paths in selections:
        port = ingress.tailnet_port if ingress.tailnet_port is not None else next(free_ports, None)
        if port is None:
            raise BindingPlanError("tailnet_port_unavailable")
        bindings.append(TailnetBinding(service, node, str(destination), port, ingress.origin_port, paths))
    return tuple(bindings)
