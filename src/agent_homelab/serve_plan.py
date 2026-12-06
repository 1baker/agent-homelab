"""Offline planning and guarded transactions for node-level Tailscale Serve."""

from __future__ import annotations

import re
from dataclasses import dataclass
from ipaddress import ip_address, ip_network
from typing import Protocol

from . import tunnel_edge
from .model import Inventory, edge_mode
from .serve_grant import render_serve_grant
from .tailscale_policy import PolicyError, _if_match, _json, _sha

_HOST = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+")
_ACCOUNT = re.compile(r"[a-zA-Z0-9_.+%-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+")
_TAILNET_DNS_SUFFIX = ".ts.net"
_ROUTE_PATH = re.compile(r"/[a-zA-Z0-9._~/-]*")
_ETAG = re.compile(r"[a-f0-9]{64}")  # The node LocalAPI uses a raw SHA-256, unlike policy ETags.
_TAILNET_NETWORKS = (ip_network("100.64.0.0/10"), ip_network("fd7a:115c:a1e0::/48"))


def _addresses(values: list[str]) -> tuple:
    addresses = tuple(sorted(map(ip_address, values), key=lambda a: a.version))
    if not addresses or len({a.version for a in addresses}) != len(addresses) or any(
        not any(address in network for network in _TAILNET_NETWORKS) for address in addresses
    ):
        raise PolicyError("SERVE_NODE_ADDRESSES_UNQUALIFIED")
    return addresses


def _service_routes(inventory: Inventory, node: str, hostname: str, service_name: str, rendered: dict) -> dict:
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
    for name, (rule, backend_name, upstream) in expected.items():
        router = routers[name]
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
        routes[name] = {"router": router, "backend": backend, "upstream": upstream, "middlewares": middleware}
    return {"service": service_name, "entrypoint": entrypoint, "origin_port": port, "routes": routes}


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
    rendered = tunnel_edge.dynamic_config(inventory.data, node)["http"]
    routes = [_service_routes(inventory, node, hostname, name, rendered) for name in sorted(inputs["services"])]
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
        "static": tunnel_edge.static_config(config), "dynamic": rendered,
        "compose": tunnel_edge.compose_document(config, "traefik:v3.7.8"),
        "units": tunnel_edge.bridge_units(inventory.data, node),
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


class ServeTransport(Protocol):
    def read(self) -> ServeState: ...

    def replace(self, configuration: dict, *, if_match: str) -> None: ...


def _on_reviewed_node(state: ServeState, evidence: dict) -> None:
    if state.hostname != evidence["hostname"] or tuple(map(str, _addresses(list(state.addresses)))) != tuple(
        evidence["addresses"]
    ):
        raise PolicyError("SERVE_NODE_DRIFT")


def _no_foreign_serve(state: ServeState) -> None:
    if not isinstance(state.etag, str) or not _ETAG.fullmatch(state.etag):
        raise PolicyError("SERVE_VERSION_REQUIRED")
    if not isinstance(state.configuration, dict):
        raise PolicyError("SERVE_BASELINE_UNQUALIFIED")
    if state.configuration.get("AllowFunnel"):
        raise PolicyError("SERVE_FUNNEL_PRESENT")
    if state.configuration:
        raise PolicyError("SERVE_EXISTING_CONFIGURATION_HELD")


def prepare_serve(
    inventory: Inventory, approval: dict, saved: ServeState, policy: bytes, policy_etag: str,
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
        "baseline_policy_sha256": _sha(policy), "baseline_policy_etag": policy_etag, "policy_sha256": _sha(candidate),
    }
    return plan, candidate


def _replace_once(transport: ServeTransport, prior: ServeState, desired: dict) -> ServeState:
    try:
        transport.replace(desired, if_match=prior.etag)
        current = transport.read()
    except (OSError, PolicyError):
        raise PolicyError("SERVE_WRITE_UNCERTAIN") from None
    if (
        current.hostname != prior.hostname or current.addresses != prior.addresses
        or current.configuration != desired or not _ETAG.fullmatch(current.etag) or current.etag == prior.etag
    ):
        raise PolicyError("SERVE_WRITE_UNCERTAIN")
    return current


def apply_serve(
    plan: dict, transport: ServeTransport, *, approved_sha256: str, installed_policy: bytes,
    installed_rendered_sha256: str,
) -> dict:
    """Apply an exact reviewed plan through an authorized, node-bound transport."""
    evidence = plan["evidence"]
    if (
        approved_sha256 != _sha(_json(plan)) or _sha(installed_policy) != plan["policy_sha256"]
        or installed_rendered_sha256 != evidence["rendered_sha256"]
    ):
        raise PolicyError("SERVE_PLAN_STALE")
    current = transport.read()
    _on_reviewed_node(current, evidence)
    _no_foreign_serve(current)
    if current.configuration != plan["baseline_serve"] or current.etag != plan["baseline_serve_etag"]:
        raise PolicyError("SERVE_PLAN_STALE")
    after = _replace_once(transport, current, evidence["serve"])
    return {"plan_sha256": approved_sha256, "applied_etag": after.etag}


def rollback_serve(plan: dict, receipt: dict, transport: ServeTransport, *, approved_sha256: str) -> None:
    """Restore only the saved state of a confirmed, unchanged application."""
    if approved_sha256 != _sha(_json(plan)) or receipt.get("plan_sha256") != approved_sha256:
        raise PolicyError("SERVE_RECEIPT_MISMATCH")
    current = transport.read()
    _on_reviewed_node(current, plan["evidence"])
    if current.configuration != plan["evidence"]["serve"] or current.etag != receipt.get("applied_etag"):
        raise PolicyError("SERVE_ROLLBACK_STALE")
    if plan["baseline_serve"] or not _ETAG.fullmatch(current.etag):
        raise PolicyError("SERVE_ROLLBACK_STALE")
    _replace_once(transport, current, plan["baseline_serve"])
