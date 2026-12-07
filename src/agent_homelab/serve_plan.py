"""Offline planning and guarded transactions for node-level Tailscale Serve."""

from __future__ import annotations

import os
import re
import stat
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass
from ipaddress import ip_address, ip_network
from itertools import combinations
from pathlib import Path
from secrets import compare_digest, token_hex
from typing import Protocol
from uuid import uuid4

from . import tunnel_edge
from .model import Inventory, edge_mode, serve_endpoint_ip
from .render import RenderError, _check_safety
from .serve_grant import CandidateError, parse_private_json, render_serve_grant
from .tailscale_policy import (
    MAX_BODY,
    PolicyError,
    _directory,
    _if_match,
    _json,
    _sha,
)

_HOST = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+")
_ACCOUNT = re.compile(r"[a-zA-Z0-9_.+%-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+")
_TAILNET_DNS_SUFFIX = ".ts.net"
_ROUTE_PATH = re.compile(r"/[a-zA-Z0-9._~/-]*")
_ETAG = re.compile(r"[a-f0-9]{64}")  # The node LocalAPI uses a raw SHA-256, unlike policy ETags.
_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")
_TAILNET_NETWORKS = (ip_network("100.64.0.0/10"), ip_network("fd7a:115c:a1e0::/48"))


def _addresses(values: list[str]) -> tuple:
    addresses = tuple(sorted(map(ip_address, values), key=lambda a: a.version))
    if not addresses or len({a.version for a in addresses}) != len(addresses) or any(
        not any(address in network for network in _TAILNET_NETWORKS) for address in addresses
    ):
        raise PolicyError("SERVE_NODE_ADDRESSES_UNQUALIFIED")
    return addresses


def _service_routes(
    inventory: Inventory, node: str, hostname: str, service_name: str, rendered: dict, units: dict,
    proxy_ports: set[int], loopback_claims: Counter[int],
) -> dict:
    service = inventory.services.get(service_name, {})
    public = service.get("public", {})
    if not public.get("enabled") or public.get("edge_node") != node or hostname not in (
        public.get("hostname"), *public.get("aliases", ())
    ):
        raise PolicyError("SERVE_ROUTE_UNQUALIFIED")
    if public.get("oauth_mcp") or any(
        not _ROUTE_PATH.fullmatch(route["path_prefix"])
        or any(part in {".", ".."} for part in route["path_prefix"].split("/"))
        for route in service.get("path_routes", ())
    ):
        raise PolicyError("SERVE_OPAQUE_ROUTE")
    prefixes = [route["path_prefix"] for route in service.get("path_routes", ())]
    if any(a.startswith(b) or b.startswith(a) for a, b in combinations(prefixes, 2)):
        raise PolicyError("SERVE_AMBIGUOUS_ROUTE_PRECEDENCE")
    entrypoint = public["entrypoint"]
    edge = inventory.nodes[node]["edge"]
    listener = edge["entrypoints"][entrypoint]
    port = listener["port"]
    compose = tunnel_edge.compose_service(inventory.nodes[node], "unused")
    if f"127.0.0.1:{port}:{port}" not in compose["ports"] or listener.get("tailnet_https_port"):
        raise PolicyError("SERVE_LOOPBACK_ORIGIN_UNQUALIFIED")

    # Use the same emitted router keys and backend rules as the tunnel renderer.
    expected = {}
    for host in (public["hostname"], *public.get("aliases", ())):
        if not _HOST.fullmatch(host):
            raise PolicyError("SERVE_OPAQUE_ROUTE")
        tag = "" if host == public["hostname"] else f"-{tunnel_edge.slug(host)}"
        root = f"Host(`{host}`)"
        for key, rule, upstream in (
            (service_name, root, service["upstream"]),
            *((f"{service_name}-{route['name']}", f"{root} && PathPrefix(`{route['path_prefix']}`)", route["upstream"])
              for route in service.get("path_routes", ())),
        ):
            name = f"{key}-public{tag}"
            if name in expected:
                raise PolicyError("SERVE_SHARED_OR_AMBIGUOUS_ORIGIN")
            expected[name] = (rule, f"{key}-edge", upstream)
    routers = rendered["routers"]
    if any(not router.get("entryPoints") for router in routers.values()) or set(expected) != {
        key for key, router in routers.items() if entrypoint in router["entryPoints"]
    }:
        raise PolicyError("SERVE_SHARED_OR_AMBIGUOUS_ORIGIN")
    routes = {}
    root_priorities = {
        rule: routers[name].get("priority") or len(rule.encode())
        for name, (rule, _, _) in expected.items() if " && " not in rule
    }
    for name, (rule, backend_name, upstream) in expected.items():
        router = routers[name]
        host_rule, separator, _ = rule.partition(" && ")
        if separator and (router.get("priority") or len(rule.encode())) <= root_priorities[host_rule]:
            raise PolicyError("SERVE_AMBIGUOUS_ROUTE_PRECEDENCE")
        backend = rendered["services"].get(backend_name)
        if (
            router.get("rule") != rule or router.get("service") != backend_name
            or backend != tunnel_edge._load_balancer(tunnel_edge._upstream_url(upstream, edge))
            or upstream["node"] != node or upstream["host"] != "127.0.0.1" or not upstream.get("bridge")
            or any(char in rule for char in "\r\n")
        ):
            raise PolicyError("SERVE_BACKEND_UNQUALIFIED")
        middleware = {name: rendered.get("middlewares", {}).get(name) for name in router.get("middlewares", ())}
        if any(value is None for value in middleware.values()):
            raise PolicyError("SERVE_OPAQUE_ROUTE")
        terminal = _named_terminal(service_name, upstream, edge, units, proxy_ports, loopback_claims)
        routes[name] = {
            "router": router, "backend": backend, "upstream": upstream, "middlewares": middleware,
            "terminal": terminal,
        }
    return {"service": service_name, "entrypoint": entrypoint, "origin_port": port, "routes": routes}


def _named_terminal(
    service: str, upstream: dict, edge: dict, units: dict, proxy_ports: set[int], loopback_claims: Counter[int],
) -> dict:
    bridge = upstream["bridge"]
    if (
        bridge.get("terminal_service") != service or bridge.get("requires_unit")
        or upstream["port"] in proxy_ports or loopback_claims[upstream["port"]] != 1
    ):
        raise PolicyError("SERVE_TERMINAL_UNQUALIFIED")
    name = bridge.get("unit_name", f"agent-homelab-bridge-{bridge['port']}")
    socket = units.get(f"{name}.socket", "").splitlines()
    proxy = units.get(f"{name}.service", "").splitlines()
    target = tunnel_edge.bridge_target(upstream)
    if (
        f"ListenStream={edge['docker_gateway']}:{bridge['port']}" not in socket
        or f"Service={name}.service" not in socket
        or f"ExecStart=/usr/lib/systemd/systemd-socket-proxyd {target}" not in proxy
        or any(line.startswith("Requires=") for line in proxy)
    ):
        raise PolicyError("SERVE_TERMINAL_UNQUALIFIED")
    return {"service": service, "target": target, "socket": f"{name}.socket", "proxy": f"{name}.service"}


def inspect_serve(inventory: Inventory) -> dict:
    """Compile three private publications and their exact rendered route evidence."""
    inputs = inventory.data.get("tailscale_serve_plan")
    if inputs is None or len(set(inputs["services"])) != 3:
        raise PolicyError("SERVE_THREE_SERVICES_REQUIRED")
    node, hostname = inputs["node"], inputs["hostname"].lower()
    config = inventory.nodes.get(node)
    if config is None or edge_mode(config) != "tunnel" or not _HOST.fullmatch(hostname):
        raise PolicyError("SERVE_NODE_UNQUALIFIED")
    if not hostname.endswith(_TAILNET_DNS_SUFFIX):
        raise PolicyError("SERVE_NODE_UNQUALIFIED")
    addresses = _addresses(inputs["addresses"])
    edge = config["edge"]
    if any(entry.get("tailnet_https_port") for entry in edge["entrypoints"].values()):
        raise PolicyError("SERVE_LEGACY_PUBLICATION_PRESENT")
    static = tunnel_edge.static_config(config)
    dynamic = tunnel_edge.dynamic_config(inventory.data, node)
    try:
        _check_safety(node, static, dynamic)
    except RenderError:
        raise PolicyError("SERVE_RENDER_UNSAFE") from None
    rendered = dynamic["http"]
    units = tunnel_edge.bridge_units(inventory.data, node)
    # Include every emitted listener, not just the three chosen Serve origins.
    proxy_ports = {int(entry["address"].rpartition(":")[2]) for entry in static["entryPoints"].values()}
    proxy_ports.update(
        int(line.rpartition(":")[2]) for name, unit in units.items() if name.endswith(".socket")
        for line in unit.splitlines() if line.startswith("ListenStream=")
    )
    loopback_claims: Counter[int] = Counter()
    for service in inventory.services.values():
        upstreams = [service["upstream"], *(route["upstream"] for route in service.get("path_routes", ()))]
        oauth = service.get("public", {}).get("oauth_mcp")
        if oauth:
            upstreams.append(oauth["upstream"])
        for upstream in upstreams:
            if upstream["node"] == node and serve_endpoint_ip(upstream["host"]).is_loopback:
                loopback_claims[upstream["port"]] += 1
    routes = [
        _service_routes(inventory, node, hostname, name, rendered, units, proxy_ports, loopback_claims)
        for name in sorted(inputs["services"])
    ]
    if len({route["origin_port"] for route in routes}) != 3:
        raise PolicyError("SERVE_SHARED_OR_AMBIGUOUS_ORIGIN")
    lower, upper = inputs["port_range"]
    occupied = set(inputs["occupied_ports"]) | {entry["port"] for entry in edge["entrypoints"].values()}
    free = (port for port in range(lower, upper + 1) if port not in occupied)
    tcp, web = {}, {}
    for route in routes:
        port = next(free, None)
        if port is None:
            raise PolicyError("SERVE_PORTS_EXHAUSTED")
        route["serve_port"] = port
        tcp[str(port)] = {"HTTPS": True}
        web[f"{hostname}:{port}"] = {"Handlers": {"/": {"Proxy": f"http://127.0.0.1:{route['origin_port']}"}}}
    # Bind exact rendered routing, container publication and bridge unit bytes.
    rendered_sha = _sha(_json({
        "static": static, "dynamic": rendered,
        "compose": tunnel_edge.compose_document(config, "traefik:v3.7.8"),
        "units": units,
    }))
    return {
        "version": 1, "node": node, "hostname": hostname, "addresses": [str(a) for a in addresses],
        "routes": routes, "rendered_sha256": rendered_sha,
        "serve": {"TCP": tcp, "Web": web},  # An absent AllowFunnel map means all ports are private.
    }


@dataclass(frozen=True)
class ServeState:
    configuration: dict
    etag: str
    hostname: str
    addresses: tuple[str, ...]
    generation: str  # A non-repeating lineage independent of the configuration checksum.


@dataclass(frozen=True)
class ServeWriteProof:
    operation_id: str
    etag: str
    generation: str


class ServeTransport(Protocol):
    def read(self) -> ServeState: ...

    def replace(
        self, configuration: dict, *, if_match: str, if_generation: str, operation_id: str,
    ) -> ServeWriteProof:
        """Conditionally replace both state versions and return operation-bound evidence."""
        ...


def _on_reviewed_node(state: ServeState, evidence: dict) -> None:
    if state.hostname != evidence["hostname"] or tuple(map(str, _addresses(list(state.addresses)))) != tuple(
        evidence["addresses"]
    ):
        raise PolicyError("SERVE_NODE_DRIFT")


def _no_foreign_serve(state: ServeState) -> None:
    if not _valid_version(state.etag, state.generation):
        raise PolicyError("SERVE_VERSION_REQUIRED")
    if not isinstance(state.configuration, dict):
        raise PolicyError("SERVE_BASELINE_UNQUALIFIED")
    if state.configuration.get("AllowFunnel"):
        raise PolicyError("SERVE_FUNNEL_PRESENT")
    if state.configuration:
        raise PolicyError("SERVE_EXISTING_CONFIGURATION_HELD")


def prepare_serve(
    inventory: Inventory, approval: dict, saved: ServeState, policy: bytes, policy_etag: str, *, state_dir: Path,
) -> tuple[dict, bytes]:
    """Return a reviewable private plan and a separate policy candidate."""
    evidence = inspect_serve(inventory)
    _if_match(policy_etag)
    _on_reviewed_node(saved, evidence)
    _no_foreign_serve(saved)
    account = approval.get("account")
    if (
        set(approval) != {"scope", "account", "listener_sha256"} or approval.get("scope") != "option-a"
        or not isinstance(account, str) or not _ACCOUNT.fullmatch(account)
        or approval["listener_sha256"] != _sha(_json(evidence))
    ):
        raise PolicyError("SERVE_APPROVAL_SCOPE_MISMATCH")
    ports = {row["serve_port"] for row in evidence["routes"]}
    candidate = render_serve_grant(policy, account, _addresses(evidence["addresses"]), ports)
    plan = {
        "evidence": evidence, "baseline_serve": saved.configuration, "baseline_serve_etag": saved.etag,
        "baseline_serve_generation": saved.generation, "transaction_directory": _directory_identity(state_dir),
        "baseline_policy_sha256": _sha(policy), "baseline_policy_etag": policy_etag, "policy_sha256": _sha(candidate),
    }
    return plan, candidate


def _valid_version(etag: str, generation: str) -> bool:
    return (
        isinstance(etag, str) and _ETAG.fullmatch(etag) is not None
        and isinstance(generation, str) and _TOKEN.fullmatch(generation) is not None
        and generation != etag
    )


def _directory_identity(value: Path) -> dict:
    path = _directory(value)
    info = path.stat()
    return {"path": str(path), "device": info.st_dev, "inode": info.st_ino}


class _AttemptStore:
    """Keep journal operations on the descriptor for the approved directory."""

    def __init__(self, descriptor: int, identity: dict, digest: str):
        self.fd = descriptor
        self.identity = identity
        self.digest = digest

    def verify(self) -> None:
        try:
            if _directory_identity(Path(self.identity["path"])) != self.identity:
                raise PolicyError("SERVE_ATTEMPT_DIRECTORY_DRIFT")
        except (OSError, PolicyError):
            raise PolicyError("SERVE_ATTEMPT_DIRECTORY_DRIFT") from None

    def _name(self, action: str, kind: str) -> str:
        return f"{self.digest}.{action}.{kind}.json"

    def started(self, action: str) -> bool:
        try:
            os.stat(self._name(action, "attempt"), dir_fd=self.fd, follow_symlinks=False)
        except FileNotFoundError:
            return False
        return True

    def write(self, action: str, kind: str, data: dict) -> None:
        self.verify()
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        descriptor = os.open(self._name(action, kind), flags, 0o600, dir_fd=self.fd)
        with os.fdopen(descriptor, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(_json(data))
            stream.flush()
            os.fsync(stream.fileno())
        os.fsync(self.fd)
        self.verify()

    def confirmed(self, action: str, supplied: dict | None) -> dict:
        try:
            self.verify()
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            descriptor = os.open(self._name(action, "receipt"), flags, dir_fd=self.fd)
            with os.fdopen(descriptor, "rb") as stream:
                info = os.fstat(stream.fileno())
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                        or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
                    raise PolicyError("SERVE_ATTEMPT_HELD")
                payload = stream.read(MAX_BODY + 1)
            if len(payload) > MAX_BODY:
                raise PolicyError("SERVE_ATTEMPT_HELD")
            record = parse_private_json(payload)
            stored_key_hash = record.pop("receipt_key_sha256")
            if (
                not isinstance(supplied, dict) or not isinstance(supplied.get("receipt_key"), str)
                or not compare_digest(stored_key_hash, _sha(supplied["receipt_key"].encode()))
                or {**record, "receipt_key": supplied["receipt_key"]} != supplied
                or record.get("plan_sha256") != self.digest or not self.started(action)
                or not _valid_version(record.get("applied_etag"), record.get("applied_generation"))
            ):
                raise PolicyError("SERVE_ATTEMPT_HELD")
            self.verify()
            return supplied
        except (CandidateError, KeyError, OSError, PolicyError, TypeError):
            raise PolicyError("SERVE_ATTEMPT_HELD") from None


@contextmanager
def _attempt_store(plan: dict, digest: str):
    identity = plan["transaction_directory"]
    path = Path(identity["path"])
    try:
        fd = os.open(_directory(path), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        raise PolicyError("SERVE_ATTEMPT_DIRECTORY_DRIFT") from None
    try:
        info = os.fstat(fd)
        if (
            info.st_dev != identity["device"] or info.st_ino != identity["inode"]
            or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700
        ):
            raise PolicyError("SERVE_ATTEMPT_DIRECTORY_DRIFT")
        store = _AttemptStore(fd, identity, digest)
        store.verify()
        yield store
    finally:
        os.close(fd)


def _replace_once(
    transport: ServeTransport, prior: ServeState, desired: dict, store: _AttemptStore, action: str,
) -> dict:
    operation_id = uuid4().hex
    claim = {"plan_sha256": store.digest, "operation_id": operation_id,
             "prior_etag": prior.etag, "prior_generation": prior.generation}
    try:
        store.write(action, "attempt", claim)
    except OSError:
        raise PolicyError("SERVE_ATTEMPT_HELD") from None
    try:
        proof = transport.replace(desired, if_match=prior.etag, if_generation=prior.generation,
                                  operation_id=operation_id)
        if (
            not isinstance(proof, ServeWriteProof) or proof.operation_id != operation_id
            or not _valid_version(proof.etag, proof.generation) or proof.generation == prior.generation
        ):
            raise PolicyError("SERVE_WRITE_PROOF_UNAVAILABLE")
        current = transport.read()
        if (
            current.hostname != prior.hostname or current.addresses != prior.addresses
            or current.configuration != desired or current.etag != proof.etag or current.generation != proof.generation
        ):
            raise PolicyError("SERVE_READBACK_MISMATCH")
        receipt = {**claim, "applied_etag": proof.etag, "applied_generation": proof.generation}
        # A file visible after failed fsync cannot authorize rollback. The caller gets
        # the secret only once the receipt is durable and path identity still matches.
        key = token_hex(32)
        store.write(action, "receipt", {**receipt, "receipt_key_sha256": _sha(key.encode())})
        return {**receipt, "receipt_key": key}
    except (OSError, PolicyError):
        raise PolicyError("SERVE_WRITE_UNCERTAIN") from None


def _matches_receipt(current: ServeState, configuration: dict, receipt: dict) -> bool:
    return (
        current.configuration == configuration and current.etag == receipt["applied_etag"]
        and current.generation == receipt["applied_generation"]
    )


def apply_serve(
    plan: dict, transport: ServeTransport, *, approved_sha256: str, installed_policy: bytes,
    installed_rendered_sha256: str, prior_receipt: dict | None = None,
) -> dict:
    """Apply an exact reviewed plan through an authorized, node-bound transport."""
    evidence = plan["evidence"]
    if (
        approved_sha256 != _sha(_json(plan)) or _sha(installed_policy) != plan["policy_sha256"]
        or installed_rendered_sha256 != evidence["rendered_sha256"]
    ):
        raise PolicyError("SERVE_PLAN_STALE")
    with _attempt_store(plan, approved_sha256) as store:
        current = transport.read()
        store.verify()
        _on_reviewed_node(current, evidence)
        if store.started("apply"):
            receipt = store.confirmed("apply", prior_receipt)
            if _matches_receipt(current, evidence["serve"], receipt):
                return receipt
            raise PolicyError("SERVE_ATTEMPT_HELD")
        _no_foreign_serve(current)
        if (
            current.configuration != plan["baseline_serve"] or current.etag != plan["baseline_serve_etag"]
            or current.generation != plan["baseline_serve_generation"]
        ):
            raise PolicyError("SERVE_PLAN_STALE")
        return _replace_once(transport, current, evidence["serve"], store, "apply")


def rollback_serve(plan: dict, receipt: dict, transport: ServeTransport, *, approved_sha256: str) -> None:
    """Restore only the saved state of a confirmed, unchanged application."""
    if approved_sha256 != _sha(_json(plan)):
        raise PolicyError("SERVE_RECEIPT_MISMATCH")
    with _attempt_store(plan, approved_sha256) as store:
        store.confirmed("apply", receipt)
        if store.started("rollback"):
            raise PolicyError("SERVE_ATTEMPT_HELD")
        current = transport.read()
        store.verify()
        _on_reviewed_node(current, plan["evidence"])
        if plan["baseline_serve"] or not _matches_receipt(current, plan["evidence"]["serve"], receipt):
            raise PolicyError("SERVE_ROLLBACK_STALE")
        _replace_once(transport, current, plan["baseline_serve"], store, "rollback")
