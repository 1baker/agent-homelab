from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
from dataclasses import asdict
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from . import tunnel_edge
from .model import Inventory, InventoryError, edge_mode, topology_for
from .rendered_routing import RenderedRouting, canonical_host, canonical_ip, endpoint_authority
from .tailnet_binding_plan import (
    ApprovedService,
    BindingPlanError,
    ObservedIngress,
    OptionAApproval,
    TailnetBinding,
    effective_listener_sha256,
    plan_tailnet_bindings,
)
from .tailscale_policy import PolicyError, _directory, _path

TRAEFIK_IMAGE = "traefik:v3.7.8"


class RenderError(ValueError):
    """Raised when rendered configuration would violate an edge safety invariant."""


AUTHELIA_IMAGE = "authelia/authelia:4.39.20"


def render_inventory(
    inventory: Inventory, output_dir: str | Path, *, approval: OptionAApproval | None = None,
    include_tailnet_bindings: bool = True,
) -> dict[str, Any]:
    """Render deployable nodes and, for full renders, private planning evidence."""
    binding_record = validate_tailnet_bindings(inventory, approval) if include_tailnet_bindings else None
    if binding_record is None:
        target = Path(output_dir).expanduser().resolve()
    else:
        try:
            target = _path(output_dir)
            if target.exists():
                _directory(target)
        except PolicyError as exc:
            raise InventoryError(str(exc)) from exc
    if target.exists():
        shutil.rmtree(target)
    target.mkdir(parents=True, mode=0o700 if binding_record is not None else 0o777)

    rendered_nodes: dict[str, dict[str, Any]] = {}
    for node_name, node in inventory.nodes.items():
        node_dir = target / "nodes" / node_name
        if edge_mode(node) == "tunnel":
            _render_tunnel_node(inventory.data, node_name, node_dir)
            rendered_nodes[node_name] = {
                "roles": node["roles"],
                "services": sorted(_services_for_node(inventory.data, node_name)),
                "digest": tree_digest(node_dir),
            }
            continue
        dynamic = _dynamic_for_node(inventory.data, node_name)
        static = _static_traefik(node)
        _check_safety(node_name, static, dynamic)
        _write_yaml(node_dir / "traefik" / "dynamic" / "services.yaml", dynamic)
        _write_yaml(node_dir / "traefik" / "traefik.yaml", static)
        _write_yaml(node_dir / "compose.yaml", _compose_for_node(inventory.data, node_name))

        auth_rules = _authelia_rules(inventory.data, node_name)
        if auth_rules:
            _write_yaml(node_dir / "authelia" / "configuration.yml", _authelia_config(inventory.data, auth_rules))
            _write_text(node_dir / "state.env.example", _edge_env_example())

        rendered_nodes[node_name] = {
            "roles": node["roles"],
            "services": sorted(_services_for_node(inventory.data, node_name)),
            "digest": tree_digest(node_dir),
        }

    manifest = {
        "schema_version": 1,
        "source": inventory.path.name,
        "nodes": rendered_nodes,
    }
    if binding_record is not None:
        artifact = target / "tailnet-bindings.json"
        with os.fdopen(os.open(artifact, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
            stream.write(binding_record)
        manifest["tailnet_bindings_sha256"] = hashlib.sha256(binding_record).hexdigest()
    _write_text(target / "manifest.json", json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    return manifest


def validate_tailnet_bindings(inventory: Inventory, approval: OptionAApproval | None) -> bytes | None:
    """Render private, independently approved bindings outside the deployed node files."""
    plan = inventory.data.get("tailnet_binding_plan")
    if plan is None:
        return None
    if approval is None:
        raise InventoryError("option_a_approval_required")
    try:
        approval.require_selection(plan["account"], (
            ApprovedService(row["service"], tuple(row["paths"])) for row in plan["approved"]
        ))
        record = describe_tailnet_listeners(inventory)
        approval.require(plan["account"], (
            ApprovedService(row["service"], tuple(row["paths"]), row["listener_sha256"]) for row in record["listeners"]
        ))
    except BindingPlanError as exc:
        raise InventoryError(str(exc)) from exc
    record["bindings"] = record.pop("listeners")
    record["approval_sha256"] = approval.sha256
    return (json.dumps(record, indent=2, sort_keys=True) + "\n").encode()


def describe_tailnet_listeners(inventory: Inventory) -> dict:
    """Compile inspectable listener evidence, without admitting a binding or candidate."""
    plan = inventory.data.get("tailnet_binding_plan")
    if plan is None:
        raise InventoryError("tailnet_binding_plan_required")
    node_name = plan["node"]
    node = inventory.nodes.get(node_name)
    if node is None:
        raise InventoryError("tailnet_node_unknown")
    selected = tuple(ApprovedService(row["service"], tuple(row["paths"])) for row in plan["approved"])
    if any(item.service not in inventory.services for item in selected):
        raise InventoryError("approved_service_unknown")
    observations = tuple(ObservedIngress(**{**row, "paths": tuple(row["paths"])}) for row in plan["observed"])
    declared_ports = {
        entry["tailnet_https_port"] for entry in node.get("edge", {}).get("entrypoints", {}).values()
        if "tailnet_https_port" in entry
    }
    tunnel = edge_mode(node) == "tunnel"
    static = tunnel_edge.static_config(node) if tunnel else _static_traefik(node)
    compose = (
        tunnel_edge.compose_document(node, TRAEFIK_IMAGE) if tunnel else _compose_for_node(inventory.data, node_name)
    )
    routing = RenderedRouting()
    renderer = tunnel_edge.dynamic_config if tunnel else _dynamic_for_node
    dynamic = renderer(inventory.data, node_name, routing)
    _check_safety(node_name, static, dynamic)
    bridge_owners: dict[str, str | None] = {}
    bridges = tunnel_edge.bridge_units(inventory.data, node_name, owners=bridge_owners) if tunnel else {}
    entrypoints = {int(row["address"].removeprefix(":")): name for name, row in static["entryPoints"].items()}
    try:
        bindings = plan_tailnet_bindings(
            selected, observations, node=node_name, address=plan["address"], port_range=tuple(plan["port_range"]),
            occupied_ports=set(plan["occupied_ports"]) | {row["port"] for row in plan.get("occupied_port_owners", ())},
            reserved_ports=declared_ports | entrypoints.keys(),
        )
        listeners = []
        for binding in bindings:
            entrypoint = entrypoints.get(binding.origin_port)
            if entrypoint is None:
                raise BindingPlanError("effective_listener_origin_unqualified")
            listener = _effective_listener(
                inventory, binding, entrypoint, dynamic["http"], routing, compose["services"]["traefik"],
                bridges, bridge_owners,
            )
            listener["entrypoint_config"] = static["entryPoints"][entrypoint]
            listeners.append({
                **asdict(binding), "listener": listener, "listener_sha256": effective_listener_sha256(listener),
            })
    except BindingPlanError as exc:
        raise InventoryError(str(exc)) from exc
    return {
        "schema_version": 2,
        "account": plan["account"],
        "input_sha256": hashlib.sha256(json.dumps({
            "plan": plan, "declared_ports": sorted(declared_ports), "entrypoints": static["entryPoints"],
        }, sort_keys=True).encode()).hexdigest(),
        "listeners": listeners,
    }


_HOST_RULE = re.compile(r"Host\(`([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+)`\)(?: && (.+))?")
_PATH_MATCH = re.compile(r"Path(?:Prefix)?\(`(/[^`]*)`\)")


def _effective_listener(
    inventory: Inventory, binding: TailnetBinding, entrypoint: str,
    http: dict, routing: RenderedRouting, proxy: dict, bridges: dict[str, str], bridge_owners: dict[str, str | None],
) -> dict:
    service = inventory.services[binding.service]
    public = service.get("public", {})
    if not public.get("enabled") or public.get("edge_node") != binding.node:
        raise BindingPlanError("effective_listener_origin_unqualified")
    node = inventory.nodes[binding.node]
    if edge_mode(node) == "tunnel":
        if "tailnet_https_port" in node["edge"]["entrypoints"][entrypoint]:
            raise BindingPlanError("incumbent_reuse_disallowed")
    elif topology_for(service) != "direct":
        raise BindingPlanError("effective_listener_routes_opaque")

    publications = proxy.get("ports", ())
    # Both deployment renderers emit Compose short syntax with explicit container ports.
    if proxy.get("network_mode") or any(
        not isinstance(port, str) or re.fullmatch(r"(?:127\.0\.0\.1:)?[0-9]+:[0-9]+", port) is None
        for port in publications
    ):
        raise BindingPlanError("effective_listener_publication_opaque")
    origin_port = str(binding.origin_port)
    on_origin = [port for port in publications if origin_port in port.rsplit(":", 2)[-2:]]
    if on_origin != [f"127.0.0.1:{origin_port}:{origin_port}"]:
        raise BindingPlanError("effective_listener_origin_not_loopback_only")

    routers = {name: row for name, row in http["routers"].items() if entrypoint in row.get("entryPoints", ())}
    if any(not row.get("entryPoints") for row in http["routers"].values()):
        raise BindingPlanError("effective_listener_routes_opaque")
    if f"{binding.service}-public" not in routers or any(
        routing.router_owners.get(name) != binding.service
        or routing.backend_owners.get(row["service"]) != binding.service
        for name, row in routers.items()
    ):
        raise BindingPlanError("effective_listener_router_owner_unqualified")

    routes = {}
    hosts, paths = set(), set()
    for name, router in routers.items():
        rule = router["rule"]
        host_rule = _HOST_RULE.fullmatch(rule)
        if host_rule is None:
            raise BindingPlanError("effective_listener_routes_opaque")
        host, matching = host_rule.groups()
        hosts.add(host)
        if matching is None:
            paths.add("/")  # A literal host with no path matcher covers all paths on that host.
        else:
            clauses = (
                matching[1:-1].split(" || ") if matching.startswith("(") and matching.endswith(")") else [matching]
            )
            matches = [_PATH_MATCH.fullmatch(clause) for clause in clauses]
            if any(match is None for match in matches):
                raise BindingPlanError("effective_listener_routes_opaque")
            paths.update(match[1] for match in matches if match is not None)
        backend_name = router["service"]
        backend = http["services"].get(backend_name)
        upstream = routing.backend_sources.get(backend_name)
        middleware = {name: http.get("middlewares", {}).get(name) for name in router.get("middlewares", ())}
        if (
            rule in routes or not backend or not upstream or upstream["node"] != binding.node
            or any(value is None for value in middleware.values())
        ):
            raise BindingPlanError("effective_listener_routes_opaque")
        routes[rule] = {
            "name": name, "owner": binding.service, "router": router, "backend": backend,
            "backend_owner": routing.backend_owners[backend_name], "middlewares": middleware,
            "backend_chain": _backend_chain(upstream, backend, node, binding.service, bridges, bridge_owners),
        }
    if paths != set(binding.paths):
        raise BindingPlanError("effective_listener_paths_mismatch")
    return {
        "node": binding.node, "entrypoint": entrypoint, "service": binding.service,
        "origin": {"host": "127.0.0.1", "port": binding.origin_port, "publication": "loopback-only"},
        "destination": {"address": binding.address, "port": binding.port, "protocol": binding.protocol,
                        "publication": "tailnet"},
        "hosts": sorted(hosts), "routes": routes,
    }


def _backend_chain(
    upstream: dict, backend: dict, node: dict, owner: str, bridges: dict[str, str],
    bridge_owners: dict[str, str | None],
) -> list[dict]:
    hops: list[dict] = []
    bridge = upstream.get("bridge")
    if bridge:
        # A separately managed relay can change behind the bridge without changing its listen socket.
        if bridge.get("terminal_backend") is not True or bridge.get("requires_unit"):
            raise BindingPlanError("effective_listener_terminal_backend_unqualified")
        pair = tunnel_edge.bridge_unit_pair(upstream, node["edge"])
        if any(bridges.get(name) != body or bridge_owners.get(name) != owner for name, body in pair.items()):
            raise BindingPlanError("effective_listener_bridge_owner_unqualified")
        hops.append({
            "kind": "socket-bridge", "node": upstream["node"], "owner": owner,
            "listen_host": canonical_host(node["edge"]["docker_gateway"]), "listen_port": bridge["port"],
            "unit_sha256": {name: hashlib.sha256(body.encode()).hexdigest() for name, body in pair.items()},
        })
    terminal_host, terminal_port = upstream["host"], upstream["port"]
    if not bridge:
        endpoint = urlsplit(backend["loadBalancer"]["servers"][0]["url"])
        if endpoint.hostname is None or endpoint.port is None:
            raise BindingPlanError("effective_listener_terminal_backend_unqualified")
        terminal_host, terminal_port = endpoint.hostname, endpoint.port
    if _matches_rendered_socket(terminal_host, terminal_port, bridges):
        raise BindingPlanError("effective_listener_terminal_is_rendered_socket")
    hops.append({
        "kind": "terminal", "owner": owner,
        "host": canonical_host(terminal_host), "port": terminal_port,
        **{key: upstream[key] for key in ("node", "scheme", "port_source")},
    })
    return hops


def _matches_rendered_socket(host: str, port: int, bridges: dict[str, str]) -> bool:
    """Hold if a purported terminal endpoint can reach a generated bridge socket."""
    for name, unit in bridges.items():
        if not name.endswith(".socket"):
            continue
        for directive in unit.splitlines():
            if not directive.startswith("ListenStream="):
                continue
            listen_host, _, listen_port = directive.removeprefix("ListenStream=").rpartition(":")
            if listen_port != str(port):
                continue
            try:
                listen_ip = canonical_ip(listen_host)
                terminal_ip = canonical_ip(host)
            except ValueError:
                # Without a literal address, a same-port name could alias the socket.
                return True
            if listen_ip.is_unspecified or terminal_ip.is_unspecified or terminal_ip == listen_ip:
                return True
    return False


def _check_safety(node_name: str, static: dict[str, Any], dynamic: dict[str, Any]) -> None:
    problems = tunnel_edge.edge_safety_problems(static, dynamic)
    if problems:
        raise RenderError(f"Unsafe edge configuration for node {node_name}:\n- " + "\n- ".join(problems))


def _render_tunnel_node(data: dict[str, Any], node_name: str, node_dir: Path) -> None:
    node = data["nodes"][node_name]
    static = tunnel_edge.static_config(node)
    dynamic = tunnel_edge.dynamic_config(data, node_name)
    _check_safety(node_name, static, dynamic)
    _write_yaml(node_dir / "traefik" / "traefik.yaml", static)
    _write_yaml(node_dir / "traefik" / "dynamic" / "services.yaml", dynamic)
    _write_yaml(node_dir / "compose.yaml", tunnel_edge.compose_document(node, TRAEFIK_IMAGE))
    serve = tunnel_edge.tailscale_serve(node)
    if serve:
        _write_text(node_dir / "tailscale" / "serve.sh", serve)
    _write_yaml(node_dir / "cloudflared" / "ingress.yml", tunnel_edge.cloudflared_ingress(data, node_name))
    for unit_name, text in sorted(tunnel_edge.bridge_units(data, node_name).items()):
        _write_text(node_dir / "systemd" / unit_name, text)
    _write_text(node_dir / "probes.json", json.dumps(tunnel_edge.route_probes(data, node_name), indent=2) + "\n")
    rules = tunnel_edge.authelia_access_rules(data, node_name)
    if rules:
        # Authelia itself (OIDC clients, MFA, secrets) stays operator-managed; this is the reviewed policy fragment.
        _write_yaml(
            node_dir / "authelia" / "access_control.yml", {"access_control": {"default_policy": "deny", "rules": rules}}
        )


def _services_for_node(data: dict[str, Any], node_name: str) -> set[str]:
    result: set[str] = set()
    for name, service in data["services"].items():
        if service["upstream"]["node"] == node_name:
            result.add(name)
        if service.get("public", {}).get("enabled") and service["public"]["edge_node"] == node_name:
            result.add(name)
    return result


def _dynamic_for_node(
    data: dict[str, Any], node_name: str, routing: RenderedRouting | None = None,
) -> dict[str, Any]:
    routing = RenderedRouting() if routing is None else routing
    routing.router("agent-homelab-health", {
        "rule": "Path(`/.well-known/agent-homelab/health`)",
        "entryPoints": ["web"],
        "service": "ping@internal",
        "priority": 1000,
    })
    middlewares: dict[str, Any] = {}

    for name, service in sorted(data["services"].items()):
        upstream_node = service["upstream"]["node"]
        local = service.get("local", {})
        public = service.get("public", {})

        if upstream_node == node_name:
            for middleware_name, definition in sorted(service.get("forward_auth", {}).items()):
                middlewares[middleware_name] = {
                    "forwardAuth": {
                        "address": definition["address"],
                        "trustForwardHeader": definition.get("trust_forward_header", True),
                        "maxResponseBodySize": 1048576,
                        "authResponseHeaders": definition.get("auth_response_headers", []),
                    }
                }
            routing.backend(f"{name}-upstream", _load_balancer(service["upstream"]), name)
            if local.get("enabled"):
                routing.router(f"{name}-local", {
                    "rule": f"Host(`{local['hostname']}`)",
                    "entryPoints": ["web"],
                    "service": f"{name}-upstream",
                }, name)
            if public.get("enabled"):
                routing.router(f"{name}-origin", {
                    "rule": f"Host(`{public['hostname']}`)",
                    "entryPoints": ["web"],
                    "service": f"{name}-upstream",
                }, name)
            _add_path_routes(routing, name, service, node_name)

        if public.get("enabled") and public["edge_node"] == node_name:
            edge_service_name = f"{name}-edge"
            if topology_for(service) == "direct":
                upstream = service["upstream"]
                routing.backend(edge_service_name, _load_balancer(upstream), name, upstream=upstream)
            else:
                origin = data["nodes"][upstream_node]
                ingress = origin.get("ingress", {})
                scheme = ingress.get("scheme", "http")
                port = ingress.get("port", 80)
                address = origin["connect"]["address"]
                routing.backend(edge_service_name, {
                    "loadBalancer": {"passHostHeader": True, "servers": [{"url": f"{scheme}://{address}:{port}"}]}
                }, name)
            router: dict[str, Any] = {
                "rule": f"Host(`{public['hostname']}`)",
                "entryPoints": [public.get("entrypoint", "websecure")],
                "service": edge_service_name,
                "tls": {"certResolver": data["site"].get("certificate_resolver", "letsencrypt")},
            }
            if public.get("auth", {}).get("provider") == "authelia":
                middleware_name = "authelia-forward-auth"
                router["middlewares"] = [middleware_name]
                middlewares[middleware_name] = {
                    "forwardAuth": {
                        "address": data["site"]
                        .get("authelia", {})
                        .get("url", "http://authelia:9091/api/authz/forward-auth"),
                        "trustForwardHeader": True,
                        "maxResponseBodySize": 1048576,
                        "authResponseHeaders": ["Remote-User", "Remote-Groups", "Remote-Name", "Remote-Email"],
                    }
                }
            routing.router(f"{name}-public", router, name)

    if _authelia_rules(data, node_name):
        domain = data["site"]["domain"]
        routing.router("authelia", {
            "rule": f"Host(`auth.{domain}`)",
            "entryPoints": ["websecure"],
            "service": "authelia",
            "tls": {"certResolver": data["site"].get("certificate_resolver", "letsencrypt")},
        })
        routing.backend("authelia", {"loadBalancer": {"servers": [{"url": "http://authelia:9091"}]}})

    http: dict[str, Any] = {"routers": routing.routers, "services": routing.backends}
    if middlewares:
        http["middlewares"] = middlewares
    return {"http": http}


def _add_path_routes(
    routing: RenderedRouting, name: str, service: dict[str, Any], node_name: str,
) -> None:
    hosts: list[tuple[str, str]] = []
    if service.get("local", {}).get("enabled"):
        hosts.append(("local", service["local"]["hostname"]))
    if service.get("public", {}).get("enabled"):
        hosts.append(("origin", service["public"]["hostname"]))
    for index, route in enumerate(service.get("path_routes", [])):
        if route["upstream"]["node"] != node_name:
            continue
        service_key = f"{name}-{route['name']}-upstream"
        routing.backend(service_key, _load_balancer(route["upstream"]), name)
        for host_kind, hostname in hosts:
            router: dict[str, Any] = {
                "rule": f"Host(`{hostname}`) && PathPrefix(`{route['path_prefix']}`)",
                "entryPoints": ["web"],
                "service": service_key,
                "priority": 100 + index,
            }
            if route.get("middlewares"):
                router["middlewares"] = route["middlewares"]
            routing.router(f"{name}-{route['name']}-{host_kind}", router, name)


def _load_balancer(upstream: dict[str, Any]) -> dict[str, Any]:
    return {
        "loadBalancer": {
            "passHostHeader": True,
            "servers": [{"url": upstream["scheme"] + "://" + endpoint_authority(upstream["host"], upstream["port"])}],
        }
    }


def _static_traefik(node: dict[str, Any]) -> dict[str, Any]:
    entrypoints: dict[str, Any] = {"web": {"address": ":80"}}
    if "edge_gateway" in node["roles"]:
        entrypoints["websecure"] = {"address": ":443"}
    config: dict[str, Any] = {
        "global": {"checkNewVersion": False, "sendAnonymousUsage": False},
        "api": {"dashboard": False},
        "entryPoints": entrypoints,
        "providers": {"file": {"directory": "/etc/traefik/dynamic", "watch": True}},
        "ping": {},
        "log": {"level": "INFO"},
    }
    if "edge_gateway" in node["roles"]:
        config["certificatesResolvers"] = {
            "letsencrypt": {
                "acme": {
                    "storage": "/letsencrypt/acme.json",
                    "httpChallenge": {"entryPoint": "web"},
                }
            }
        }
    return config


def _compose_for_node(data: dict[str, Any], node_name: str) -> dict[str, Any]:
    node = data["nodes"][node_name]
    state_root = node.get("deploy", {}).get("state_root", "/var/lib/agent-homelab")
    ports = ["80:80"]
    if "edge_gateway" in node["roles"]:
        ports.append("443:443")
    traefik: dict[str, Any] = {
        "image": TRAEFIK_IMAGE,
        "restart": "unless-stopped",
        "ports": ports,
        "volumes": [
            "./traefik/traefik.yaml:/etc/traefik/traefik.yaml:ro",
            "./traefik/dynamic:/etc/traefik/dynamic:ro",
        ],
        "extra_hosts": ["host.docker.internal:host-gateway"],
        "healthcheck": {"test": ["CMD", "traefik", "healthcheck", "--ping"], "interval": "30s", "timeout": "5s"},
    }
    if "edge_gateway" in node["roles"]:
        traefik["volumes"].append(f"{state_root}/letsencrypt:/letsencrypt")
        traefik["env_file"] = [{"path": f"{state_root}/env", "required": False}]
    services: dict[str, Any] = {"traefik": traefik}

    if _authelia_rules(data, node_name):
        services["authelia"] = {
            "image": AUTHELIA_IMAGE,
            "restart": "unless-stopped",
            "volumes": [
                "./authelia/configuration.yml:/config/configuration.yml:ro",
                f"{state_root}/authelia/users_database.yml:/config/users_database.yml:ro",
                f"{state_root}/authelia:/var/lib/authelia",
            ],
            "environment": [
                "AUTHELIA_IDENTITY_VALIDATION_RESET_PASSWORD_JWT_SECRET_FILE=/run/secrets/authelia_jwt_secret",
                "AUTHELIA_SESSION_SECRET_FILE=/run/secrets/authelia_session_secret",
                "AUTHELIA_STORAGE_ENCRYPTION_KEY_FILE=/run/secrets/authelia_storage_key",
            ],
            "secrets": ["authelia_jwt_secret", "authelia_session_secret", "authelia_storage_key"],
        }

    compose: dict[str, Any] = {"services": services}
    if _authelia_rules(data, node_name):
        compose["secrets"] = {
            "authelia_jwt_secret": {"file": f"{state_root}/secrets/authelia-jwt-secret"},
            "authelia_session_secret": {"file": f"{state_root}/secrets/authelia-session-secret"},
            "authelia_storage_key": {"file": f"{state_root}/secrets/authelia-storage-key"},
        }
    return compose


def _authelia_rules(data: dict[str, Any], node_name: str) -> list[dict[str, str]]:
    rules = []
    for service in data["services"].values():
        public = service.get("public", {})
        auth = public.get("auth", {})
        if public.get("enabled") and public.get("edge_node") == node_name and auth.get("provider") == "authelia":
            rules.append({"domain": public["hostname"], "policy": auth["policy"]})
    return sorted(rules, key=lambda rule: rule["domain"])


def _authelia_config(data: dict[str, Any], rules: list[dict[str, str]]) -> dict[str, Any]:
    domain = data["site"]["domain"]
    return {
        "server": {"address": "tcp://0.0.0.0:9091/"},
        "log": {"level": "info"},
        "totp": {"issuer": domain},
        "identity_validation": {"reset_password": {}},
        "authentication_backend": {"file": {"path": "/config/users_database.yml"}},
        "access_control": {"default_policy": "deny", "rules": rules},
        "session": {
            "cookies": [
                {
                    "domain": domain,
                    "authelia_url": f"https://auth.{domain}",
                    "default_redirection_url": f"https://{domain}",
                }
            ],
        },
        "storage": {
            "local": {"path": "/var/lib/authelia/db.sqlite3"},
        },
        "notifier": {"filesystem": {"filename": "/var/lib/authelia/notification.txt"}},
    }


def _edge_env_example() -> str:
    return "TRAEFIK_CERTIFICATESRESOLVERS_LETSENCRYPT_ACME_EMAIL=operator@example.invalid\n"


def tree_digest(path: str | Path) -> str:
    root = Path(path)
    digest = hashlib.sha256()
    for file_path in sorted(item for item in root.rglob("*") if item.is_file()):
        digest.update(file_path.relative_to(root).as_posix().encode())
        digest.update(b"\0")
        digest.update(file_path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def _write_yaml(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(value, sort_keys=False, default_flow_style=False))


def _write_text(path: Path, value: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value)
