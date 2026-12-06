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

EPHEMERAL_PORT_MIN = 32768
EPHEMERAL_PORT_MAX = 60999
IDENTIFIER_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
TAILNET_APPS = ("screenshot-to-code", "ollama")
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
    schema_errors = sorted(validator.iter_errors(data), key=lambda error: list(error.absolute_path))
    problems = [f"{_path(error.absolute_path)}: {error.message}" for error in schema_errors]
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
        for index, route in enumerate(service.get("path_routes", [])):
            route_path = f"services.{service_name}.path_routes.{index}"
            if route["name"] in route_names:
                problems.append(f"{route_path}.name: duplicate path route name {route['name']!r}")
            route_names.add(route["name"])
            _check_upstream(route["upstream"], f"{route_path}.upstream", nodes, problems)
            for middleware in route.get("middlewares", []):
                if middleware not in defined_middlewares:
                    problems.append(f"{route_path}.middlewares: undefined service forward-auth {middleware!r}")

    problems.extend(_tunnel_edge_errors(data))
    if "tailnet_services" in data:
        problems.extend(_tailnet_service_errors(data))
    problems.extend(_inline_secret_errors(data))
    return problems


def edge_mode(node: dict[str, Any]) -> str:
    return node.get("edge", {}).get("mode", "direct")


def tailnet_targets(service: dict) -> dict:
    return {"root": service["upstream"], **{
        route["name"]: route["upstream"] for route in service.get("path_routes", [])
    }}


def _tailnet_service_errors(data: dict) -> list[str]:
    spec = data["tailnet_services"]
    node_name = spec["node"]
    node = data["nodes"].get(node_name, {})
    edge = node.get("edge", {})
    if edge_mode(node) != "tunnel" or not edge.get("authelia") or not edge.get("entrypoints"):
        return ["tailnet_services.node: requires an existing authenticated tunnel edge"]
    problems = []
    entrypoints = edge["entrypoints"]
    published = {entry["port"] for entry in entrypoints.values()}
    occupied_names = set(entrypoints)
    hostnames = {
        host.lower()
        for publication in [
            edge["authelia"], edge.get("dashboard", {}),
            *(service.get("public", {}) for service in data["services"].values()),
        ]
        for host in (publication.get("hostname", ""), *publication.get("aliases", []))
    }
    for service in data["services"].values():
        upstreams = [service["upstream"], *(route["upstream"] for route in service.get("path_routes", []))]
        if mcp := service.get("public", {}).get("oauth_mcp"):
            upstreams.append(mcp["upstream"])
        for upstream in upstreams:
            if upstream["node"] == node_name and (bridge := upstream.get("bridge")):
                published.update({upstream["port"], bridge["port"]})
    for name in TAILNET_APPS:
        path = f"tailnet_services.{name}"
        item = spec[name]
        host = item["hostname"]
        entrypoint = f"tailnet-{name}"
        if (host in hostnames or any(len(part) > 63 or not part[0].isalnum() or not part[-1].isalnum()
                                    for part in host.split("."))):
            problems.append(f"{path}.hostname: must name a dedicated Tailscale Service")
        hostnames.add(host)
        if item["port"] in published or entrypoint in occupied_names:
            problems.append(f"{path}.port: must use a dedicated new entrypoint and port")
        published.add(item["port"])
        service = data["services"].get(name)
        auth = (service or {}).get("public", {}).get("auth", {})
        if auth.get("provider") != "authelia" or auth.get("policy") not in ("one_factor", "two_factor"):
            problems.append(f"{path}: requires the service's existing protected authentication policy")
        if not service:
            continue
        if any(route["name"] == "root" for route in service.get("path_routes", [])):
            problems.append(f"{path}: root is reserved for the service upstream")
        targets = tailnet_targets(service)
        priorities = set()
        for route in item["routes"]:
            target = targets.get(route["target"], {})
            bridge = target.get("bridge", {})
            if target.get("node") != node_name or not bridge or bridge.get("requires_unit"):
                problems.append(f"{path}.routes: requires a managed bridge directly to the named service")
            if (route["priority"] in priorities or any(part in (".", "..") for part in route["path"].split("/"))
                    or (route["match"] == "subtree" and route["path"].endswith("/"))
                    or (name == "ollama" and (route["match"] != "exact" or route["path"] == "/"
                                             or route["websocket"]))
                    or (route["websocket"] and (route["method"] != "GET" or route["match"] != "exact"))):
                problems.append(f"{path}.routes: requires a bounded route and unique priority")
            priorities.add(route["priority"])
    return problems


def _tunnel_edge_errors(data: dict[str, Any]) -> list[str]:
    """Rules for Cloudflare-Tunnel edges, where Traefik must trust a forwarding hop."""
    problems: list[str] = []
    nodes = data["nodes"]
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
        for key in ("authelia", "dashboard"):
            entrypoint = edge.get(key, {}).get("entrypoint")
            if entrypoint and entrypoint not in entrypoints:
                problems.append(f"{path}.{key}.entrypoint: unknown entrypoint {entrypoint!r}")

    routed: dict[tuple[str, str, str], str] = {}

    def claim_host(node_name: str, entrypoint: str, hostname: str, owner: str) -> None:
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
            bridge = upstream.get("bridge")
            tailnet = data.get("tailnet_services", {})
            tailnet_bridge = service_name in TAILNET_APPS and tailnet.get("node") == upstream["node"]
            loopback = upstream["host"] in ("127.0.0.1", "localhost", "::1")
            if tunnel and loopback and not bridge:
                problems.append(f"{path}.bridge: a loopback upstream needs a bridge socket on a tunnel edge")
            if bridge and not tunnel and not tailnet_bridge:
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
