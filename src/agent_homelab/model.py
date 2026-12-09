from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from importlib.resources import files
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator, FormatChecker

from .private_headers import allowed_private_header
from .tunnel_edge import authelia_access_rules

EPHEMERAL_PORT_MIN = 32768
EPHEMERAL_PORT_MAX = 60999
IDENTIFIER_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
INLINE_SECRET_KEYS = {
    "api_key",
    "client_secret",
    "cookie",
    "jwt_secret",
    "password",
    "private_key",
    "refresh_token",
    "secret",
    "session_secret",
    "token",
}


class InventoryError(ValueError):
    """Raised when an inventory cannot safely drive rendering or deployment."""


@dataclass(frozen=True)
class Inventory:
    path: Path
    data: dict[str, Any]

    @property
    def nodes(self) -> dict[str, dict[str, Any]]:
        return self.data["nodes"]

    @property
    def services(self) -> dict[str, dict[str, Any]]:
        return self.data["services"]


def schema() -> dict[str, Any]:
    return json.loads(files("agent_homelab").joinpath("homelab.schema.json").read_text())


def load_inventory(path: str | Path) -> Inventory:
    source = Path(path).expanduser().resolve()
    try:
        payload = yaml.safe_load(source.read_text())
    except FileNotFoundError as exc:
        raise InventoryError(f"Inventory does not exist: {source}") from exc
    except yaml.YAMLError as exc:
        raise InventoryError(f"Inventory is not valid YAML: {exc}") from exc
    if not isinstance(payload, dict):
        raise InventoryError("Inventory root must be a mapping")
    validate_inventory(payload)
    return Inventory(path=source, data=payload)


def validate_inventory(data: dict[str, Any]) -> None:
    validator = Draft202012Validator(schema(), format_checker=FormatChecker())
    schema_errors = sorted(validator.iter_errors(data), key=lambda error: _path(error.absolute_path))
    problems = [
        f"{_path(error.absolute_path)}: private_headers requires header names and secret-file references"
        if "private_headers" in error.absolute_path or (
            isinstance(error.instance, dict) and "private_headers" in error.instance
        )
        else f"{_path(error.absolute_path)}: {error.message}"
        for error in schema_errors
    ]
    problems.extend(_semantic_errors(data) if not schema_errors else [])
    if problems:
        raise InventoryError("Inventory validation failed:\n- " + "\n- ".join(problems))


def _path(parts: Iterable[Any]) -> str:
    text = ".".join(str(part) for part in parts)
    return text or "<root>"


def _semantic_errors(data: dict[str, Any]) -> list[str]:
    problems: list[str] = []
    nodes = data["nodes"]
    services = data["services"]

    for node_name, node in nodes.items():
        if not IDENTIFIER_RE.fullmatch(node_name):
            problems.append(f"nodes.{node_name}: node identifiers must use lowercase letters, digits, and hyphens")
        deploy = node.get("deploy", {})
        if deploy.get("mode") == "ssh" and not node.get("connect", {}).get("ssh_alias"):
            problems.append(f"nodes.{node_name}.connect.ssh_alias: required for SSH deployment")

    for service_name, service in services.items():
        if not IDENTIFIER_RE.fullmatch(service_name):
            problems.append(
                f"services.{service_name}: service identifiers must use lowercase letters, digits, and hyphens"
            )
        _check_upstream(service["upstream"], f"services.{service_name}.upstream", nodes, problems)

        local = service.get("local", {})
        if local.get("enabled") and not local.get("hostname"):
            problems.append(f"services.{service_name}.local.hostname: required when local ingress is enabled")

        public = service.get("public", {})
        if public.get("enabled"):
            if not public.get("hostname"):
                problems.append(f"services.{service_name}.public.hostname: required when public ingress is enabled")
            edge_name = public.get("edge_node")
            if not edge_name:
                problems.append(f"services.{service_name}.public.edge_node: required when public ingress is enabled")
            elif edge_name not in nodes:
                problems.append(f"services.{service_name}.public.edge_node: unknown node {edge_name!r}")
            elif "edge_gateway" not in nodes[edge_name]["roles"]:
                problems.append(f"services.{service_name}.public.edge_node: {edge_name!r} is not an edge_gateway")

        route_names: set[str] = set()
        defined_middlewares = set(service.get("forward_auth", {}))
        if any(name.startswith(("private-headers-", "authz-authority-")) for name in defined_middlewares):
            problems.append(f"services.{service_name}.forward_auth: middleware name is reserved")
        for index, route in enumerate(service.get("path_routes", [])):
            route_path = f"services.{service_name}.path_routes.{index}"
            if route["name"] in route_names:
                problems.append(f"{route_path}.name: duplicate path route name {route['name']!r}")
            route_names.add(route["name"])
            _check_upstream(route["upstream"], f"{route_path}.upstream", nodes, problems)
            for middleware in route.get("middlewares", []):
                if middleware not in defined_middlewares:
                    problems.append(f"{route_path}.middlewares: undefined service forward-auth {middleware!r}")

    browser_upstream = data.get("browser_socket_upstream")
    if browser_upstream and browser_upstream["node"] not in nodes:
        problems.append(f"browser_socket_upstream.node: unknown node {browser_upstream['node']!r}")

    problems.extend(_tunnel_edge_errors(data))
    problems.extend(_inline_secret_errors(data))
    return problems


def edge_mode(node: dict[str, Any]) -> str:
    return node.get("edge", {}).get("mode", "direct")


def serve_endpoint_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Parse an inventory IP literal and normalize IPv4-mapped IPv6."""
    bracketed = host.startswith("[") and host.endswith("]")
    address = ipaddress.ip_address(host[1:-1] if bracketed else host)
    if isinstance(address, ipaddress.IPv6Address):
        if address.scope_id is not None:
            raise ValueError("scoped IPv6 is unsupported")
        return address.ipv4_mapped or address
    if bracketed:
        raise ValueError("brackets require an IPv6 literal")
    return address


def _tunnel_edge_errors(data: dict[str, Any]) -> list[str]:
    """Rules for Cloudflare-Tunnel edges, where Traefik must trust a forwarding hop."""
    problems: list[str] = []
    nodes = data["nodes"]
    serve_plan = data.get("tailscale_serve_plan")
    for node_name, node in nodes.items():
        if edge_mode(node) != "tunnel":
            continue
        path = f"nodes.{node_name}.edge"
        edge = node["edge"]
        if "edge_gateway" not in node["roles"]:
            problems.append(f"{path}: tunnel mode requires the edge_gateway role")
        for key in ("trusted_ips", "docker_gateway", "entrypoints"):
            if not edge.get(key):
                problems.append(f"{path}.{key}: required in tunnel mode")
        for cidr in edge.get("trusted_ips", []):
            try:
                network = ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                problems.append(f"{path}.trusted_ips: {cidr!r} is not an address or CIDR")
                continue
            if network.prefixlen < 8:
                problems.append(f"{path}.trusted_ips: {cidr!r} is too broad to trust forwarded headers from")
        entrypoints = edge.get("entrypoints", {})
        ports = [value["port"] for value in entrypoints.values()]
        if len(ports) != len(set(ports)):
            problems.append(f"{path}.entrypoints: ports must be unique")
        if entrypoints and not any(value.get("health_probe", True) for value in entrypoints.values()):
            problems.append(f"{path}.entrypoints: at least one entrypoint must retain the tunnel health probe")
        for key in ("authelia", "dashboard"):
            entrypoint = edge.get(key, {}).get("entrypoint")
            if entrypoint and entrypoint not in entrypoints:
                problems.append(f"{path}.{key}.entrypoint: unknown entrypoint {entrypoint!r}")

    routed: dict[tuple[str, str, str], str] = {}
    entrypoint_owners: dict[tuple[str, str], set[str]] = {}
    tailnet_entrypoints: dict[tuple[str, str], str] = {}
    tailnet_policies: list[tuple[str, str, str, str]] = []

    def claim_host(node_name: str, entrypoint: str, hostname: str, owner: str) -> None:
        entrypoint_owners.setdefault((node_name, entrypoint), set()).add(owner)
        key = (node_name, entrypoint, hostname.lower())
        if key in routed and routed[key] != owner:
            problems.append(f"{owner}: host {hostname!r} on entrypoint {entrypoint!r} is already used by {routed[key]}")
        routed.setdefault(key, owner)

    for node_name, node in nodes.items():
        if edge_mode(node) == "tunnel":
            for key in ("authelia", "dashboard"):
                block = node["edge"].get(key)
                if block:
                    for host in [block["hostname"], *block.get("aliases", [])]:
                        claim_host(node_name, block["entrypoint"], host, f"nodes.{node_name}.edge.{key}")

    bridge_ports: dict[tuple[str, int], tuple[Any, ...]] = {}
    unit_ports: dict[tuple[str, str], int] = {}
    for service_name, service in data["services"].items():
        public = service.get("public", {})
        edge_node = nodes.get(public.get("edge_node", ""), {})
        tunnel = public.get("enabled") and edge_mode(edge_node) == "tunnel"
        upstreams = [(f"services.{service_name}.upstream", service["upstream"])]
        upstreams += [
            (f"services.{service_name}.path_routes.{i}.upstream", r["upstream"])
            for i, r in enumerate(service.get("path_routes", []))
        ]
        if public.get("oauth_mcp"):
            mcp_path = f"services.{service_name}.public.oauth_mcp.upstream"
            upstreams.append((mcp_path, public["oauth_mcp"]["upstream"]))
            # Same node/port/authority rules as every other upstream.
            _check_upstream(public["oauth_mcp"]["upstream"], mcp_path, nodes, problems)
            reserved = ["/mcp", "/.well-known/oauth-protected-resource"]
            for i, route in enumerate(service.get("path_routes", [])):
                prefix = route["path_prefix"]
                if any(r.startswith(prefix) or prefix.startswith(r) for r in reserved):
                    problems.append(
                        f"services.{service_name}.path_routes.{i}.path_prefix: {prefix!r} overlaps the OAuth MCP "
                        "endpoints (/mcp, /.well-known/oauth-protected-resource)"
                    )
            if not tunnel:
                problems.append(f"services.{service_name}.public.oauth_mcp: supported only on a tunnel edge")
        if public.get("aliases") and not tunnel:
            problems.append(f"services.{service_name}.public.aliases: supported only on a tunnel edge")
        tailnet = public.get("exposure") == "tailnet"
        service_path = f"services.{service_name}.public"
        if tailnet and not tunnel:
            problems.append(f"{service_path}.exposure: tailnet requires an enabled tunnel-edge router")
        if ("auth_host_pin" in public or "private_headers" in public) and not tailnet:
            problems.append(f"{service_path}: auth_host_pin and private_headers require tailnet exposure")
        if tunnel and tailnet:
            entrypoint_name = public.get("entrypoint", "")
            entrypoints = edge_node["edge"].get("entrypoints", {})
            serve_port = entrypoints.get(entrypoint_name, {}).get("tailnet_https_port")
            tailnet_entrypoints[(public["edge_node"], entrypoint_name)] = f"services.{service_name}"
            if not serve_port or sum(ep.get("tailnet_https_port") == serve_port for ep in entrypoints.values()) != 1:
                problems.append(f"{service_path}.entrypoint: tailnet requires a unique Serve HTTPS port")
            hostname = public.get("hostname", "")
            if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?", hostname):
                problems.append(f"{service_path}.hostname: tailnet requires a bare DNS hostname")
            auth = public.get("auth", {})
            if auth.get("provider") == "authelia":
                tailnet_policies.append((public["edge_node"], hostname, auth["policy"], service_path))
            pin = public.get("auth_host_pin")
            if pin is not None and pin not in (hostname, f"{hostname}:{serve_port}"):
                problems.append(f"{service_path}.auth_host_pin: must match the hostname and optional Serve port")
            if (pin is not None or "private_headers" in public) and (
                auth.get("provider") != "authelia" or auth["policy"] == "bypass"
            ):
                problems.append(f"{service_path}: auth_host_pin and private_headers require Authelia forward-auth")
            if public.get("aliases") or public.get("oauth_mcp"):
                problems.append(f"{service_path}: a dedicated tailnet route cannot have aliases or OAuth MCP")
            header_options = [
                edge_node["edge"].get("secure_headers", {}),
                public.get("headers", {}),
                *(route.get("headers", {}) for route in service.get("path_routes", [])),
            ]
            protected_headers = {"origin", "host", "x-forwarded-host"}
            if any(
                header.lower() in protected_headers
                for options in header_options
                for header in (options.get("customRequestHeaders") or {})
            ):
                problems.append(f"{service_path}: header overrides may not replace Origin or the Host pin")
            if any(key.startswith("accessControlAllow") for options in header_options for key in options):
                problems.append(f"{service_path}: Origin handling belongs to the tailnet backend")
            for definition in service.get("forward_auth", {}).values():
                if any(header.lower() in protected_headers for header in definition.get("auth_response_headers", [])):
                    problems.append(f"{service_path}: forward-auth may not replace Origin or the Host pin")
            private_headers = public.get("private_headers", {})
            header_names = {name.lower() for name in private_headers}
            if (
                any(not allowed_private_header(name) for name in private_headers)
                or len(header_names) != len(private_headers)
            ):
                problems.append(
                    f"{service_path}.private_headers: header names must be unique and may not override routing"
                )
        if tunnel:
            for host in [public.get("hostname", ""), *public.get("aliases", [])]:
                claim_host(public["edge_node"], public.get("entrypoint", ""), host, f"services.{service_name}")
            entrypoint = public.get("entrypoint")
            if entrypoint not in edge_node.get("edge", {}).get("entrypoints", {}):
                problems.append(
                    f"services.{service_name}.public.entrypoint: must name a tunnel entrypoint, got {entrypoint!r}"
                )
            for path, upstream in upstreams:
                if upstream["node"] != public["edge_node"]:
                    problems.append(
                        f"{path}.node: tunnel edges serve their own node; relay a remote service to it first"
                    )
        for path, upstream in upstreams:
            if serve_plan is not None:
                try:
                    address = serve_endpoint_ip(upstream["host"])
                except ValueError:
                    problems.append(f"{path}.host: Serve requires a literal IP address")
                else:
                    if address.is_unspecified:
                        problems.append(f"{path}.host: Serve refuses unspecified IP addresses")
            bridge = upstream.get("bridge")
            loopback = upstream["host"] in ("127.0.0.1", "localhost", "::1")
            if tunnel and loopback and not bridge:
                problems.append(f"{path}.bridge: a loopback upstream needs a bridge socket on a tunnel edge")
            if bridge and not tunnel:
                problems.append(f"{path}.bridge: bridges are rendered only for tunnel edges")
            if bridge and (upstream["scheme"] != "http" or upstream["host"] not in ("127.0.0.1", "::1")):
                problems.append(
                    f"{path}.bridge: bridges proxy plain HTTP to 127.0.0.1 or ::1 only; "
                    f"got {upstream['scheme']}://{upstream['host']}"
                )
            if bridge:
                unit = bridge.get("unit_name", f"agent-homelab-bridge-{bridge['port']}")
                previous = unit_ports.setdefault((upstream["node"], unit), bridge["port"])
                if previous != bridge["port"]:
                    problems.append(f"{path}.bridge.unit_name: {unit!r} is already used for bridge port {previous}")
                key = (upstream["node"], bridge["port"])
                owner = (upstream["host"], upstream["port"])
                owner = (*owner, bridge.get("unit_name"))
                if key in bridge_ports and bridge_ports[key][:2] != owner[:2]:
                    problems.append(f"{path}.bridge.port: {bridge['port']} already bridges a different upstream")
                elif key in bridge_ports and bridge_ports[key][2] != owner[2]:
                    problems.append(
                        f"{path}.bridge.unit_name: every upstream on bridge {bridge['port']} needs the same unit name"
                    )
                bridge_ports.setdefault(key, owner)
    private_nodes = {
        service["public"]["edge_node"]
        for service in data["services"].values()
        if service.get("public", {}).get("private_headers") and service["public"].get("edge_node")
    }
    for name, service in data["services"].items():
        public = service.get("public", {})
        if not public.get("enabled") or public.get("edge_node") not in private_nodes:
            continue
        definitions = service.get("forward_auth", {})
        edge = nodes.get(public["edge_node"], {}).get("edge", {})
        if "authelia-forward-auth" in definitions and edge.get("dashboard"):
            problems.append(f"services.{name}.forward_auth: private_header_api_exposed")
    for node_name, hostname, policy, path in tailnet_policies:
        rules = authelia_access_rules(data, node_name)
        if {"domain": hostname, "policy": policy} not in rules:
            problems.append(f"{path}.auth: tailnet policy conflicts with an existing policy on this hostname")
    for key, owner in tailnet_entrypoints.items():
        if entrypoint_owners.get(key, set()) - {owner}:
            problems.append(f"{owner}.public.entrypoint: tailnet entrypoint must be dedicated")
    return problems


def _check_upstream(upstream: dict[str, Any], path: str, nodes: dict[str, dict[str, Any]], problems: list[str]) -> None:
    node_name = upstream["node"]
    if node_name not in nodes:
        problems.append(f"{path}.node: unknown node {node_name!r}")
    elif "service_host" not in nodes[node_name]["roles"]:
        problems.append(f"{path}.node: {node_name!r} is not a service_host")
    port = upstream["port"]
    if EPHEMERAL_PORT_MIN <= port <= EPHEMERAL_PORT_MAX and not upstream.get("allow_ephemeral_port", False):
        problems.append(
            f"{path}.port: {port} is in the usual ephemeral range; pin it explicitly and set allow_ephemeral_port"
        )
    if not upstream.get("port_source", "").strip():
        problems.append(f"{path}.port_source: must identify the durable runtime port authority")


def _inline_secret_errors(value: Any, path: tuple[str, ...] = ()) -> list[str]:
    problems: list[str] = []
    if isinstance(value, dict):
        for key, child in value.items():
            normalized = str(key).lower().replace("-", "_")
            if normalized in INLINE_SECRET_KEYS and not normalized.endswith("_ref"):
                problems.append(
                    f"{_path((*path, str(key)))}: inline secret fields are forbidden; use a secret reference"
                )
            problems.extend(_inline_secret_errors(child, (*path, str(key))))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            problems.extend(_inline_secret_errors(child, (*path, str(index))))
    return problems


def topology_for(service: dict[str, Any]) -> str | None:
    public = service.get("public", {})
    if not public.get("enabled"):
        return None
    return "direct" if public["edge_node"] == service["upstream"]["node"] else "relay"
