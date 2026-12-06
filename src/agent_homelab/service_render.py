"""Render the two-Service instance without invoking the incumbent renderer."""

import hashlib
import json
from copy import deepcopy
from importlib.resources import files
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator

from . import tunnel_edge
from .model import validate_inventory
from .render import TRAEFIK_IMAGE
from .tailscale_policy import PolicyError

APPS = ("screenshot-to-code", "ollama")
SERVICE_PROJECT = "agent-homelab-private-services"
MANAGEMENT = "service-management"


def require(condition, code):
    if not condition:
        raise PolicyError(code)


def targets(service):
    return {"root": service["upstream"], **{row["name"]: row["upstream"] for row in service.get("path_routes", [])}}


def _validate(data, selected):
    public_data = deepcopy(data)
    node_name = selected["node"]
    for app in APPS:
        service = public_data.get("services", {}).get(app)
        if service and not service.get("public", {}).get("enabled"):
            for target in targets(service).values():
                if target["node"] == node_name:
                    target.pop("bridge", None)
    validate_inventory(public_data)
    node = data["nodes"][node_name]
    edge = node["edge"]
    require(edge.get("mode") == "tunnel" and edge.get("authelia") and edge.get("docker_network"),
            "SERVICE_EDGE_UNQUALIFIED")
    ports = {entry["port"] for entry in edge["entrypoints"].values()}
    hosts = {edge["authelia"]["hostname"], edge.get("dashboard", {}).get("hostname")}
    hosts.update(edge["authelia"].get("aliases", []))
    hosts.update(edge.get("dashboard", {}).get("aliases", []))
    incumbent_ports = set()
    for name, service in data["services"].items():
        publication = service.get("public", {})
        if publication.get("enabled"):
            hosts.update([publication["hostname"], *publication.get("aliases", [])])
        incumbent_targets = list(targets(service).values())
        if publication.get("oauth_mcp"):
            incumbent_targets.append(publication["oauth_mcp"]["upstream"])
        for target in incumbent_targets:
            if target["node"] == node_name:
                ports.add(target["port"])
                if name not in APPS or publication.get("enabled"):
                    incumbent_ports.add(target["port"])
                    if target.get("bridge"):
                        incumbent_ports.add(target["bridge"]["port"])
    ports.update(incumbent_ports)
    private_ports = {selected[app]["port"] for app in APPS}
    require(len(private_ports) == len(APPS) and not (private_ports & ports), "SERVICE_PORT_COLLISION")
    bridge_owners = {}
    for app in APPS:
        service = data["services"][app]
        policy = service["public"]["auth"]
        require(policy["provider"] == "authelia" and policy["policy"] in {"one_factor", "two_factor"},
                "SERVICE_AUTH_UNQUALIFIED")
        service_hostname = selected[app]["hostname"]
        require(service_hostname not in hosts and all(
            0 < len(label) <= 63 and label[0].isalnum() and label[-1].isalnum()
            for label in service_hostname.split(".")
        ), "SERVICE_HOSTNAME_COLLISION")
        hosts.add(service_hostname)
        names = [row["name"] for row in service.get("path_routes", [])]
        require("root" not in names and len(set(names)) == len(names), "SERVICE_TARGET_UNQUALIFIED")
        priorities = set()
        for route in selected[app]["routes"]:
            upstream = targets(service)[route["target"]]
            bridge = upstream.get("bridge", {})
            require(
                upstream["node"] == node_name and upstream["scheme"] == "http"
                and upstream["host"] in {"127.0.0.1", "::1"}
                and set(bridge) <= {"port", "unit_name"}
                and type(bridge.get("port")) is int and 1024 <= bridge["port"] < 32768
                and bridge["port"] not in ports | private_ports
                and bridge.get("unit_name", "").startswith(f"{SERVICE_PROJECT}-{app}-")
                and all(character.isascii() and (character.isalnum() or character == "-")
                        for character in bridge["unit_name"]),
                "SERVICE_TARGET_UNQUALIFIED",
            )
            owner = (app, bridge["unit_name"], tunnel_edge.bridge_target(upstream))
            require(bridge_owners.setdefault(bridge["port"], owner) == owner, "SERVICE_TARGET_COLLISION")
            require(route["priority"] not in priorities
                    and not any(part in {".", ".."} for part in route["path"].split("/"))
                    and (route["match"] != "subtree" or not route["path"].endswith("/"))
                    and (app != "ollama" or (route["match"] == "exact" and route["path"] != "/"
                                             and not route["websocket"]))
                    and (not route["websocket"] or (route["method"] == "GET" and route["match"] == "exact"
                                                       and route["path"] == "/generate-code")),
                    "SERVICE_ROUTE_UNQUALIFIED")
            priorities.add(route["priority"])
    require(len({owner[1] for owner in bridge_owners.values()}) == len(bridge_owners), "SERVICE_TARGET_COLLISION")
    return edge


def _rule(host, route):
    path = route["path"]
    matcher = f"Path(`{path}`)"
    if route["match"] == "subtree":
        matcher = f"({matcher} || PathPrefix(`{path}/`))"
    origin = f"Header(`Origin`, `https://{host}`)"
    upgrade = "HeaderRegexp(`Upgrade`, `(?i)^websocket$`)"
    if not route["websocket"]:
        origin = f"(!HeaderRegexp(`Origin`, `.+`) || {origin})"
        upgrade = "!HeaderRegexp(`Upgrade`, `.+`)"
    return f"Host(`{host}`) && {matcher} && Method(`{route['method']}`) && {origin} && {upgrade}"


def _private_http(edge):
    # Reuse ordinary header and authentication defaults, but never its routers.
    template = deepcopy(edge)
    template.pop("dashboard", None)
    template.pop("authelia", None)
    baseline = tunnel_edge.dynamic_config({"nodes": {"edge": {"edge": template}}, "services": {}}, "edge")["http"]
    middlewares = baseline["middlewares"]
    middlewares["authelia-forward-auth"]["forwardAuth"]["address"] = edge["authelia"].get(
        "address", tunnel_edge.AUTHELIA_FORWARD_AUTH,
    )
    return {"routers": {}, "services": {}, "middlewares": middlewares}


def _add_routes(data, selected, edge):
    http = _private_http(edge)
    routes = {}
    units = {}
    for app in APPS:
        item = selected[app]
        host = item["hostname"]
        entry = f"service-{app}"
        service = data["services"][app]
        path_routes = {route["name"]: route for route in service.get("path_routes", [])}
        rows = {}
        pin = tunnel_edge.host_pin_name(host)
        http["middlewares"][pin] = {"headers": {"customRequestHeaders": {
            "X-Forwarded-Host": host, "X-Forwarded-Proto": "https",
            **dict.fromkeys(tunnel_edge.CLEARED_FORWARDED, ""),
        }}}
        for row in item["routes"]:
            key = f"{entry}-{row['priority']}"
            upstream = targets(service)[row["target"]]
            path_route = path_routes.get(row["target"], {})
            headers = (service["public"] if row["target"] == "root" else path_route).get("headers")
            headers_name = "edge-secure-headers"
            if headers:
                headers_name = f"{key}-headers"
                http["middlewares"][headers_name] = {"headers": headers}
            chain = ["edge-rate-limit", "edge-strip-identity", pin, "authelia-forward-auth", headers_name]
            for index, auth in enumerate(path_route.get("middlewares", [])):
                middleware = f"{key}-auth-{index}"
                definition = service["forward_auth"][auth]
                http["middlewares"][middleware] = {"forwardAuth": {
                    "address": definition["address"],
                    "trustForwardHeader": definition.get("trust_forward_header", True),
                    "maxResponseBodySize": 1048576,
                    "authResponseHeaders": definition.get("auth_response_headers", []),
                }}
                chain.append(middleware)
            http["routers"][key] = {"entryPoints": [entry], "rule": _rule(host, row), "priority": row["priority"],
                                    "middlewares": chain, "service": key}
            http["services"][key] = tunnel_edge._load_balancer(tunnel_edge._upstream_url(upstream, edge))
            node = selected["node"]
            bridge_files = tunnel_edge.bridge_units(
                {"nodes": {node: data["nodes"][node]}, "services": {app: {"upstream": upstream}}}, node,
            )
            units.update(bridge_files)
            rows[key] = {
                "row": row, "rewrite": "identity", "router": http["routers"][key], "backend": http["services"][key],
                "terminal": {"service": app, "upstream": upstream, "bridge_files": bridge_files},
            }
        routes[app] = {"hostname": host, "entrypoint": entry, "origin": f"http://127.0.0.1:{item['port']}",
                       "routes": rows}
    http["routers"]["service-api"] = {"entryPoints": [MANAGEMENT], "rule": "PathPrefix(`/api/`)",
                                      "service": "api@internal"}
    return http, routes, units


def artifact_digest(artifact: dict[str, str]) -> str:
    digest = hashlib.sha256()
    for name in sorted(artifact, key=lambda name: Path(name).parts):
        digest.update(name.encode() + b"\0" + artifact[name].encode() + b"\0")
    return digest.hexdigest()


def render_service(bundle: dict, directory: Path) -> tuple[dict, dict[str, str]]:
    if set(bundle) != {"inventory", "tailnet_services"}:
        raise PolicyError("SERVICE_INPUT_UNQUALIFIED")
    selected = bundle["tailnet_services"]
    schema = json.loads(files("agent_homelab").joinpath("service.schema.json").read_text())
    require(Draft202012Validator(schema).is_valid(selected), "SERVICE_SCHEMA_INVALID")
    data = bundle["inventory"]
    edge = _validate(data, selected)
    http, routes, units = _add_routes(data, selected, edge)
    entrypoints = {f"service-{app}": {"address": f":{selected[app]['port']}", "http": {"sanitizePath": True}}
                   for app in APPS}
    entrypoints[MANAGEMENT] = {"address": "127.0.0.1:8080"}
    publications = {f"service-{app}": f"127.0.0.1:{selected[app]['port']}:{selected[app]['port']}" for app in APPS}
    static = {"entryPoints": entrypoints, "api": {"dashboard": False, "insecure": False},
              "providers": {"file": {"directory": "/etc/traefik/dynamic", "watch": False}}}
    compose = {"name": SERVICE_PROJECT, "services": {"traefik": {
        "image": TRAEFIK_IMAGE, "ports": list(publications.values()),
        "volumes": ["./traefik/traefik.yaml:/etc/traefik/traefik.yaml:ro",
                    "./traefik/dynamic:/etc/traefik/dynamic:ro"],
        "networks": [edge["docker_network"]],
    }}, "networks": {edge["docker_network"]: {"external": True}}}
    docs = {"traefik/traefik.yaml": static, "traefik/dynamic/services.yaml": {"http": http}, "compose.yaml": compose}
    artifact = {name: yaml.safe_dump(value, sort_keys=True) for name, value in docs.items()}
    artifact.update({f"systemd/{name}": value for name, value in units.items()})
    directory.mkdir(mode=0o700)
    for name, value in artifact.items():
        path = directory / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.write_bytes(value.encode())
        path.chmod(0o600)
    http = deepcopy(http)
    for router in http["routers"].values():
        router["status"] = "enabled"
    return {"desired_digest": artifact_digest(artifact), "routes": routes, "runtime": {
        "entrypoints": entrypoints, "publications": publications, "http": http,
        "tcp": {"routers": {}}, "udp": {"routers": {}},
    }}, artifact
