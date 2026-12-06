"""Offline two-Service planning and guarded effect contracts.

There is deliberately no provider, Windows, or Traefik effect adapter here.
"""
from __future__ import annotations

import re
from contextlib import AbstractContextManager
from copy import deepcopy
from dataclasses import dataclass
from ipaddress import ip_address, ip_network
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Protocol

import yaml

from . import tunnel_edge
from .deploy import build_plan
from .model import TAILNET_APPS, Inventory, tailnet_targets, validate_inventory
from .promotion import SERVICE_MARKER, SERVICE_MARKER_BYTES
from .render import TRAEFIK_IMAGE, RenderError, render_inventory, tree_digest
from .service_journal import _attempt_store, _directory_identity, _valid_version, journal_write
from .service_policy import CandidateError, candidate_policy
from .tailscale_policy import PolicyError, _if_match, _json, _sha

_SHA = re.compile(r"[0-9a-f]{64}")
_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")
_TAG = re.compile(r"tag:[a-z][a-z0-9-]*")
_ACCOUNT = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+")
_TAILNET_NETWORKS = (ip_network("100.64.0.0/10"), ip_network("fd7a:115c:a1e0::/48"))
_EXCLUSION = frozenset({"admin_roles", "console", "api_oauth", "automation", "delegation", "auto_approval"})
_ROUTE_REFUSALS = (
    "wrong_service_hostname", "wrong_proxy_authority", "unknown_method", "unknown_path", "wrong_rewrite",
    "sibling_hostname", "retained_hostname",
)


def _digest(value: object) -> str:
    return _sha(_json(value))


def _require(ok: bool, reason: str) -> None:
    if not ok:
        raise PolicyError(reason)


def _addresses(values: list[str]) -> set:
    _require(isinstance(values, list) and bool(values), "SERVICE_ADDRESS_UNQUALIFIED")
    result = {ip_address(value) for value in values}
    _require(
        len(result) == len(values) and all(any(value in network for network in _TAILNET_NETWORKS) for value in result),
        "SERVICE_ADDRESS_UNQUALIFIED",
    )
    return result


def _service_id(hostname: str) -> str:
    return "svc:" + hostname.split(".", 1)[0]


def _selected(data: dict) -> dict:
    spec = data["tailnet_services"]
    return {name: spec[name] for name in TAILNET_APPS}


def _runtime_candidate(data: dict, baseline: dict, node_dir: Path) -> tuple[dict, dict]:
    """Extend a complete normalized incumbent API observation with the ordinary render."""
    node_name = data["tailnet_services"]["node"]
    selected = _selected(data)
    ports = tunnel_edge.private_ports(data, node_name)
    static = yaml.safe_load((node_dir / "traefik" / "traefik.yaml").read_bytes())
    rendered = yaml.safe_load((node_dir / "traefik" / "dynamic" / "services.yaml").read_bytes())
    dynamic = rendered["http"]
    compose = yaml.safe_load((node_dir / "compose.yaml").read_bytes())
    _require(
        compose == tunnel_edge.compose_document(data["nodes"][node_name], TRAEFIK_IMAGE, ports)
        and static == tunnel_edge.static_config(data["nodes"][node_name], ports),
        "SERVICE_RENDERED_PUBLICATION_DRIFT",
    )

    _require(set(baseline) == {"entrypoints", "http", "tcp", "udp"}, "SERVICE_API_UNQUALIFIED")
    _require(set(baseline["http"]) == {"routers", "services", "middlewares"}, "SERVICE_API_UNQUALIFIED")
    _require(not (ports.keys() & baseline["entrypoints"].keys()), "SERVICE_INCUMBENT_ENTRYPOINT")
    incumbent = tunnel_edge.dynamic_config(
        {key: value for key, value in data.items() if key != "tailnet_services"}, node_name
    )["http"]
    legacy_health = incumbent["routers"]["agent-homelab-health"]
    health = baseline["http"]["routers"].get("agent-homelab-health", {})
    _require(
        all(health.get(key) == value for key, value in legacy_health.items()) and health.get("status") == "enabled",
        "SERVICE_INCUMBENT_HEALTH_UNQUALIFIED",
    )
    for protocol in ("http", "tcp", "udp"):
        for router in baseline[protocol]["routers"].values():
            _require(
                isinstance(router.get("entryPoints"), list) and bool(router["entryPoints"])
                and set(router["entryPoints"]) <= set(baseline["entrypoints"]),
                "SERVICE_IMPLICIT_OR_UNKNOWN_ROUTER",
            )
    incumbent_api = deepcopy(incumbent)
    for router in incumbent_api["routers"].values():
        router["status"] = "enabled"
    incumbent_static = tunnel_edge.static_config(data["nodes"][node_name])["entryPoints"]
    _require(
        baseline["http"] == incumbent_api and baseline["entrypoints"] == incumbent_static
        and baseline["tcp"] == baseline["udp"] == {"routers": {}}
        and set(rendered) == {"http"},
        "SERVICE_INCUMBENT_GRAPH_DRIFT",
    )

    expected = deepcopy(baseline)
    for name, port in ports.items():
        _require(static["entryPoints"][name]["asDefault"] is False, "SERVICE_IMPLICIT_ENTRYPOINT")
        expected["entrypoints"][name] = {"address": f":{port}", "published": f"127.0.0.1:{port}:{port}"}
    route_evidence = {}
    for app, service in selected.items():
        target_map = tailnet_targets(data["services"][app])
        entrypoint = f"tailnet-{app}"
        routes = {}
        for row in service["routes"]:
            key = f"{entrypoint}-{row['priority']}"
            router = dynamic["routers"][key]
            upstream = target_map[row["target"]]
            bridge = upstream["bridge"]
            bridge_name = bridge.get("unit_name", f"agent-homelab-bridge-{bridge['port']}")
            files = {
                filename: (node_dir / "systemd" / filename).read_text()
                for filename in (f"{bridge_name}.socket", f"{bridge_name}.service")
            }
            _require(
                f"ExecStart=/usr/lib/systemd/systemd-socket-proxyd {tunnel_edge.bridge_target(upstream)}"
                in files[f"{bridge_name}.service"].splitlines(),
                "SERVICE_TERMINAL_UNQUALIFIED",
            )
            _require(router["entryPoints"] == [entrypoint] and key not in expected["http"]["routers"],
                     "SERVICE_FOREIGN_ROUTER")
            expected["http"]["routers"][key] = {**router, "status": "enabled"}
            _require(router["service"] not in expected["http"]["services"], "SERVICE_FOREIGN_BACKEND")
            expected["http"]["services"][router["service"]] = dynamic["services"][router["service"]]
            for name in router["middlewares"]:
                value = dynamic["middlewares"][name]
                _require(name not in expected["http"]["middlewares"] or expected["http"]["middlewares"][name] == value,
                         "SERVICE_MIDDLEWARE_DRIFT")
                expected["http"]["middlewares"][name] = value
            routes[key] = {
                "row": row, "rewrite": "identity", "router": router,
                "backend": dynamic["services"][router["service"]],
                "terminal": {"service": app, "upstream": upstream, "bridge_files": files},
            }
        route_evidence[app] = {"hostname": service["hostname"], "entrypoint": entrypoint,
                               "origin": f"http://127.0.0.1:{service['port']}", "routes": routes}
    for key, router in dynamic["routers"].items():
        if set(router["entryPoints"]) & ports.keys():
            _require(any(key in entry["routes"] for entry in route_evidence.values()), "SERVICE_FOREIGN_ROUTER")
    rendered_http = deepcopy(dynamic)
    for router in rendered_http["routers"].values():
        router["status"] = "enabled"
    _require(rendered_http == expected["http"], "SERVICE_INCUMBENT_GRAPH_DRIFT")
    return expected, route_evidence


def _identity(baseline: dict, selected: dict) -> tuple[str, str, dict]:
    tailnet = baseline["tailnet"]
    node = baseline["windows"]["node"]
    host = node["id"]
    version = tuple(int(part) for part in node["version"].split("."))
    _require(
        _ID.fullmatch(tailnet) is not None and _ID.fullmatch(host) is not None
        and len(version) == 3 and version >= (1, 86, 0) and node["https_dns"] is True
        and isinstance(node["tags"], list) and bool(node["tags"]) and all(_TAG.fullmatch(tag) for tag in node["tags"]),
        "SERVICE_WINDOWS_HOST_UNQUALIFIED",
    )
    _require(isinstance(baseline["windows"]["node_handlers"], dict)
             and bool(baseline["windows"]["node_handlers"])
             and not any(baseline["windows"]["node_handlers"].get("AllowFunnel", {}).values()),
             "SERVICE_INCUMBENT_SERVE_UNQUALIFIED")
    all_records = baseline["control"]["services"]
    records = {}
    all_addresses = set()
    suffix = selected[TAILNET_APPS[0]]["hostname"].split(".", 1)[1]
    for item in selected.values():
        hostname = item["hostname"]
        sid = _service_id(hostname)
        record = all_records[sid]
        _require(
            sid not in records and hostname.split(".", 1)[1] == suffix
            and record["hostname"] == hostname and record["endpoints"] == ["tcp:443"]
            and record["hosts"] == {} and sid not in baseline["windows"]["services"]
            and not any(r["hostname"] == hostname for key, r in all_records.items() if key != sid)
            and record["funnel"] is False and isinstance(record["tags"], list)
            and all(_TAG.fullmatch(tag) for tag in record["tags"]),
            "SERVICE_DEFINITION_NOT_INERT",
        )
        addresses = _addresses(record["addresses"])
        other = {ip_address(addr) for key, item in all_records.items() if key != sid for addr in item["addresses"]}
        _require(not addresses.intersection(all_addresses | other), "SERVICE_TAILVIP_COLLISION")
        all_addresses.update(addresses)
        records[sid] = record
    return tailnet, host, records


def _device_addresses(baseline: dict, approval: dict) -> list[str]:
    authorized = approval["devices"]
    account = approval["account"]
    _require(
        isinstance(authorized, list) and bool(authorized) and len(authorized) == len(set(authorized))
        and _ACCOUNT.fullmatch(account) is not None,
        "SERVICE_APPROVED_DEVICES_REQUIRED",
    )
    selected = set()
    for device_id in authorized:
        device = baseline["devices"][device_id]
        _require(_ID.fullmatch(device_id) is not None and device["account"] == account
                 and device["eligible"] is True, "SERVICE_DEVICE_IDENTITY_DRIFT")
        adds = _addresses(device["addresses"])
        others = {addr for key, row in baseline["devices"].items() if key != device_id
                  for addr in _addresses(row["addresses"])}
        _require(not adds.intersection(selected | others), "SERVICE_DEVICE_ADDRESS_DRIFT")
        selected.update(adds)
    service_addresses = {
        addr for record in baseline["control"]["services"].values() for addr in _addresses(record["addresses"])
    }
    _require(not selected.intersection(service_addresses), "SERVICE_DEVICE_ADDRESS_DRIFT")
    return sorted(map(str, selected))


def inspect_services(inventory: Inventory, baseline: dict, rendered_dir: Path) -> dict:
    """Render offline from the normal ingress entry point and bind the observed preimage."""
    validate_inventory(inventory.data)
    try:
        data = inventory.data
        selected = _selected(data)
        tailnet, host, records = _identity(baseline, selected)
        installed = baseline["traefik"]["installed_sha256"]
        _require(_SHA.fullmatch(installed) is not None, "SERVICE_INSTALLED_TREE_UNVERIFIED")
        _require(not rendered_dir.exists(), "SERVICE_RENDER_DIRECTORY_EXISTS")
        render_inventory(inventory, rendered_dir)
        node_name = data["tailnet_services"]["node"]
        node_dir = rendered_dir / "nodes" / node_name
        expected, routes = _runtime_candidate(data, baseline["traefik"]["runtime"], node_dir)
        _verify_incumbent_tree(inventory, node_name, node_dir, installed, routes)
        deploy = build_plan(inventory, rendered_dir, node_name, observed_digest=installed)
        _require(deploy.changed, "SERVICE_NO_RENDER_CHANGE")
        deployment = deploy.to_dict()
        deployment.pop("source")
        return {"tailnet": tailnet, "host": host, "records": records, "routes": routes,
                "deployment": deployment, "runtime": expected, "baseline_sha256": _digest(baseline)}
    except (KeyError, TypeError, ValueError, AttributeError, OSError, RenderError, yaml.YAMLError) as exc:
        if isinstance(exc, PolicyError):
            raise
        raise PolicyError("SERVICE_INPUT_UNQUALIFIED") from exc


def _verify_incumbent_tree(inventory, node_name, candidate, installed, routes):
    old_data = deepcopy(inventory.data)
    del old_data["tailnet_services"]
    for name in TAILNET_APPS:
        service = old_data["services"][name]
        public = service.get("public", {})
        if not public.get("enabled") or public.get("edge_node") != node_name:
            for target in tailnet_targets(service).values():
                if target["node"] == node_name:
                    target.pop("bridge", None)
    with TemporaryDirectory(dir=candidate.parent.parent.parent) as temp:
        old_render = Path(temp) / "incumbent"
        render_inventory(Inventory(inventory.path, old_data), old_render)
        incumbent = old_render / "nodes" / node_name
        _require(tree_digest(incumbent) == installed, "SERVICE_INCUMBENT_TREE_DRIFT")
        original = {p.relative_to(incumbent): p.read_bytes() for p in incumbent.rglob("*") if p.is_file()}

    _require(not any(p.is_symlink() for p in candidate.rglob("*")), "SERVICE_INCUMBENT_TREE_DRIFT")
    proposed = {p.relative_to(candidate): p.read_bytes() for p in candidate.rglob("*") if p.is_file()}
    _require(proposed.pop(Path(SERVICE_MARKER), None) == SERVICE_MARKER_BYTES, "SERVICE_ARTIFACT_UNQUALIFIED")
    auth_path = Path("authelia/access_control.yml")
    auth = yaml.safe_load(proposed[auth_path])
    _require(auth == {"access_control": {"default_policy": "deny",
                                        "rules": tunnel_edge.authelia_access_rules(inventory.data, node_name)}},
             "SERVICE_INCUMBENT_TREE_DRIFT")
    changed_configs = {
        Path("traefik/traefik.yaml"), Path("traefik/dynamic/services.yaml"), Path("compose.yaml"), auth_path,
    }
    expected_units = tunnel_edge.bridge_units(inventory.data, node_name)
    for service in routes.values():
        for row in service["routes"].values():
            for filename, content in row["terminal"]["bridge_files"].items():
                _require(content == expected_units[filename], "SERVICE_TERMINAL_UNQUALIFIED")
                path = Path("systemd") / filename
                if path not in original:
                    proposed.pop(path, None)
    _require(
        {path: content for path, content in proposed.items() if path not in changed_configs}
        == {path: content for path, content in original.items() if path not in changed_configs},
        "SERVICE_INCUMBENT_TREE_DRIFT",
    )


def _stages(baseline: dict, evidence: dict, candidate: str) -> list[dict]:
    """Version-free targets, compared with complete, versioned adapter readback."""
    states = []

    def add(action: str, state: dict) -> dict:
        states.append({"action": action, "state": state})
        return deepcopy(state)

    current = deepcopy(baseline)
    current["traefik"] = {
        "installed_sha256": evidence["deployment"]["desired_digest"], "runtime": evidence["runtime"],
    }
    current = add("recreate", current)
    for name in sorted(evidence["routes"]):
        route = evidence["routes"][name]
        sid = _service_id(route["hostname"])
        current["windows"]["services"][sid] = {"tcp:443": route["origin"]}
    current = add("stage", current)
    for sid in sorted(evidence["records"]):
        current["control"]["services"][sid]["hosts"] = {evidence["host"]: "pending"}
        current = add(f"advertise-{sid[4:]}", current)
        current["control"]["services"][sid]["hosts"][evidence["host"]] = "serving"
        current = add(f"approve-{sid[4:]}", current)
    current["policy"] = candidate
    add("grants", current)
    return states


def prepare_services(
    inventory: Inventory, baseline: dict, approval: dict, *, rendered_dir: Path, state_dir: Path,
) -> dict:
    try:
        evidence = inspect_services(inventory, baseline, rendered_dir)
        _require(
            set(approval) == {"account", "devices", "actor", "authority_sha256", "evidence_sha256", "baseline_sha256"}
            and approval["evidence_sha256"] == _digest(evidence)
            and approval["baseline_sha256"] == _digest(baseline)
            and _SHA.fullmatch(approval["authority_sha256"]) is not None
            and _ID.fullmatch(approval["actor"]) is not None,
            "SERVICE_APPROVAL_MISMATCH",
        )
        addresses = _device_addresses(baseline, approval)
        candidate = candidate_policy(baseline["policy"], evidence["records"], addresses)
        preimage = deepcopy(baseline)
        readback = preimage.pop("readback")
        _require(
            set(readback) == {"generation", "policy_etag", "instance"}
            and _valid_version(_digest(preimage), readback["generation"])
            and isinstance(readback["instance"], str) and bool(readback["instance"]),
            "SERVICE_BASELINE_VERSION_UNQUALIFIED",
        )
        _if_match(readback["policy_etag"])
        return {
            "schema": "agent-homelab.two-service.v1", "evidence": evidence, "baseline": preimage,
            "readback": readback, "devices": sorted(approval["devices"]),
            "binding": {
                "actor": approval["actor"], "authority_sha256": approval["authority_sha256"],
                "tailnet": evidence["tailnet"], "host": evidence["host"], "services": sorted(evidence["records"]),
            },
            "transaction_directory": _directory_identity(state_dir),
            "stages": _stages(preimage, evidence, candidate),
        }
    except (CandidateError, KeyError, TypeError, AttributeError) as exc:
        raise PolicyError("SERVICE_PREPARE_REFUSED") from exc


@dataclass(frozen=True)
class AuthorityProof:
    binding_sha256: str
    evidence_sha256: str
    serial: str
    excluded_paths: frozenset[str]
    through_confirmed_withdrawal: bool


@dataclass(frozen=True)
class Observation:
    state: dict
    generation: str
    policy_etag: str
    instance: str


@dataclass(frozen=True)
class WriteProof:
    operation_id: str
    previous_generation: str
    generation: str
    policy_etag: str


class ServiceAcceptanceError(PolicyError):
    """A confirmed owned effect missed its post-write acceptance check."""

    def __init__(self, receipt: dict):
        super().__init__("SERVICE_WRITE_CONFIRMED_ACCEPTANCE_FAILED")
        self.receipt = receipt


class ExclusiveSession(Protocol):
    """Provider-enforced authority spanning approvals and any active grants.

    replace must compare the complete observation *at the write boundary* under
    this authority, including host membership, policy version, and the fence.
    Snapshot equality and a policy-only If-Match are insufficient. A session
    context ending must not drop the authority after a write or uncertainty.
    A tree replacement also holds the shared destination promotion lock and
    preserves the protected artifact marker until the verified withdrawal.
    """

    def proof(self) -> AuthorityProof: ...
    def read(self) -> Observation: ...
    def windows_routes(self, observation: Observation) -> dict: ...
    def access_readback(self, observation: Observation) -> dict: ...
    def replace(self, action: str, before: Observation, desired: dict, *,
                operation_id: str, fence: AuthorityProof) -> WriteProof: ...
    def finish_withdrawal(self, observation: Observation, fence: AuthorityProof) -> None: ...


class ReleaseAuthority(Protocol):
    def exclusive(self, binding: dict) -> AbstractContextManager[ExclusiveSession]: ...


def _proof(session: ExclusiveSession, binding: dict) -> AuthorityProof:
    proof = session.proof()
    _require(
        isinstance(proof, AuthorityProof) and proof.binding_sha256 == _digest(binding)
        and proof.evidence_sha256 == binding["authority_sha256"]
        and isinstance(proof.serial, str) and _ID.fullmatch(proof.serial) is not None
        and proof.excluded_paths == _EXCLUSION and proof.through_confirmed_withdrawal is True,
        "SERVICE_EXCLUSIVE_AUTHORITY_REQUIRED",
    )
    return proof


def _receipt_chain(store, receipts: list[dict], names: list[str], fence: AuthorityProof) -> None:
    _require(len(receipts) == len(names), "SERVICE_RECEIPT_CHAIN_INVALID")
    for receipt, name in zip(receipts, names, strict=True):
        store.confirmed(name, receipt)
        _require(receipt["fence"] == fence.serial, "SERVICE_AUTHORITY_CHANGED")


def _observe(session: ExclusiveSession, expected: dict, version: dict) -> Observation:
    current = session.read()
    _require(
        isinstance(current, Observation) and current.state == expected
        and current.generation == version["generation"] and current.policy_etag == version["policy_etag"]
        and current.instance == version["instance"] and _valid_version(_digest(current.state), current.generation),
        "SERVICE_READBACK_DRIFT",
    )
    _if_match(current.policy_etag)
    return current


def _release_prerequisites(session, plan, observation, action):
    if action in {"stage", "grants"}:
        expected = {
            name: {
                "hostname": route["hostname"], "origin": route["origin"], "instance": observation.instance,
                "routes": {
                    key: {
                        "route_sha256": _digest(row), "observed_proxy_authority": route["hostname"],
                        "authenticated_flow": "allowed", "refusals": dict.fromkeys(_ROUTE_REFUSALS, "denied"),
                    }
                    for key, row in route["routes"].items()
                },
            }
            for name, route in plan["evidence"]["routes"].items()
        }
        _require(session.windows_routes(observation) == expected, "SERVICE_WINDOWS_ROUTE_UNQUALIFIED")


def _verify_access(session, plan, observation, *, active):
    expected = {
        "allowed_devices_by_service": {
            service: plan["devices"] if active else [] for service in plan["binding"]["services"]
        },
        "denied_other_devices": True,
        "denied_extra_ports": True,
        "denied_lan_bastion": True,
        "funnel_off": True,
        "propagated": True,
    }
    _require(session.access_readback(observation) == expected and session.read() == observation,
             "SERVICE_ACCESS_READBACK_UNQUALIFIED")


def _transition(session, plan, store, fence, name, action, current, desired):
    def write(operation_id):
        _require(_proof(session, plan["binding"]) == fence, "SERVICE_AUTHORITY_CHANGED")
        store.verify()
        proof = session.replace(action, current, deepcopy(desired), operation_id=operation_id, fence=fence)
        _require(
            isinstance(proof, WriteProof) and proof.operation_id == operation_id
            and proof.previous_generation == current.generation and proof.generation != current.generation
            and _valid_version(_digest(desired), proof.generation),
            "SERVICE_WRITE_LINEAGE_UNQUALIFIED",
        )
        applied = session.read()
        _if_match(proof.policy_etag)
        _require(
            isinstance(applied, Observation) and applied.state == desired and applied.generation == proof.generation
            and applied.policy_etag == proof.policy_etag and isinstance(applied.instance, str)
            and bool(applied.instance)
            and ((applied.instance != current.instance) == action.endswith("recreate"))
            and ((applied.policy_etag != current.policy_etag) == (current.state["policy"] != desired["policy"]))
            and _proof(session, plan["binding"]) == fence,
            "SERVICE_WRITE_READBACK_MISMATCH",
        )
        return {"applied_etag": _digest(applied.state), "applied_generation": applied.generation,
                "policy_etag": applied.policy_etag, "instance": applied.instance}

    receipt = journal_write(store, name, {
        "action": action, "fence": fence.serial, "prior_generation": current.generation,
        "prior_policy_etag": current.policy_etag, "prior_etag": _digest(current.state),
    }, write)
    if action in ("grants", "undo-grants"):
        try:
            applied = _observe(session, desired, _applied_version(receipt))
            if action == "grants":
                _release_prerequisites(session, plan, applied, action)
            _verify_access(session, plan, applied, active=action == "grants")
            store.write(name, "acceptance", {
                "operation_id": receipt["operation_id"], "generation": receipt["applied_generation"],
                "access": "active" if action == "grants" else "withdrawn",
            })
        except Exception as exc:
            raise ServiceAcceptanceError(receipt) from exc
    return receipt


def _applied_version(receipt: dict) -> dict:
    return {"generation": receipt["applied_generation"], "policy_etag": receipt["policy_etag"],
            "instance": receipt["instance"]}


def recover_receipts(
    plan: dict, authority: ReleaseAuthority, *, approved_sha256: str,
) -> tuple[list[dict], list[dict]]:
    """Recover confirmed progress for compensation using the owned journal and exact readback."""
    _require(_digest(plan) == approved_sha256, "SERVICE_PLAN_HASH_MISMATCH")
    stages = plan["stages"]
    confirmed: list[dict] = []
    reversals: list[dict] = []
    with authority.exclusive(plan["binding"]) as session, _attempt_store(plan, approved_sha256) as store:
        fence = _proof(session, plan["binding"])
        state, version = plan["baseline"], plan["readback"]

        def recover(name, action, desired):
            nonlocal state, version
            receipt = store.recover(name)
            _require(
                receipt["fence"] == fence.serial and receipt["action"] == action
                and receipt["prior_generation"] == version["generation"]
                and receipt["prior_policy_etag"] == version["policy_etag"]
                and receipt["prior_etag"] == _digest(state) and receipt["applied_etag"] == _digest(desired),
                "SERVICE_RECOVERY_LINEAGE_UNQUALIFIED",
            )
            state, version = desired, _applied_version(receipt)
            return receipt

        for index, stage in enumerate(stages):
            if store.started(f"apply-{index}"):
                _require(index == len(confirmed), "SERVICE_RECOVERY_LINEAGE_UNQUALIFIED")
                confirmed.append(recover(f"apply-{index}", stage["action"], stage["state"]))
        for index in reversed(range(len(stages))):
            if store.started(f"undo-{index}"):
                _require(index == len(confirmed) - len(reversals) - 1, "SERVICE_RECOVERY_LINEAGE_UNQUALIFIED")
                desired = stages[index - 1]["state"] if index else plan["baseline"]
                reversals.append(recover(f"undo-{index}", "undo-" + stages[index]["action"], desired))
        _require(bool(confirmed) and not store.started("withdrawal"), "SERVICE_RECOVERY_LINEAGE_UNQUALIFIED")
        _observe(session, state, version)
        _require(_proof(session, plan["binding"]) == fence, "SERVICE_AUTHORITY_CHANGED")
        return confirmed, reversals


def apply_next(plan: dict, authority: ReleaseAuthority | None, receipts: list[dict], *, approved_sha256: str) -> dict:
    """Apply one ordered effect and return its confirmed receipt, never auto-retry."""
    _require(_digest(plan) == approved_sha256, "SERVICE_PLAN_HASH_MISMATCH")
    if authority is None:
        raise PolicyError("SERVICE_EXCLUSIVE_AUTHORITY_REQUIRED")
    stages = plan["stages"]
    index = len(receipts)
    _require(index < len(stages), "SERVICE_APPLY_COMPLETE")
    with authority.exclusive(plan["binding"]) as session, _attempt_store(plan, approved_sha256) as store:
        fence = _proof(session, plan["binding"])
        _receipt_chain(store, receipts, [f"apply-{i}" for i in range(index)], fence)
        _require(not any(store.started(f"undo-{i}") for i in range(index)), "SERVICE_ROLLBACK_STARTED")
        _require(not store.started(f"apply-{index}"), "SERVICE_ATTEMPT_ALREADY_STARTED")
        before = stages[index - 1]["state"] if index else plan["baseline"]
        version = _applied_version(receipts[-1]) if index else plan["readback"]
        current = _observe(session, before, version)
        stage = stages[index]
        _release_prerequisites(session, plan, current, stage["action"])
        return _transition(session, plan, store, fence, f"apply-{index}", stage["action"], current, stage["state"])


def rollback_next(
    plan: dict, authority: ReleaseAuthority | None, receipts: list[dict], reversals: list[dict],
    *, approved_sha256: str,
) -> dict:
    """Reverse one confirmed effect; an uncertain apply or undo requires reconciliation."""
    _require(_digest(plan) == approved_sha256, "SERVICE_PLAN_HASH_MISMATCH")
    if authority is None:
        raise PolicyError("SERVICE_EXCLUSIVE_AUTHORITY_REQUIRED")
    count = len(receipts)
    index = count - len(reversals) - 1
    _require(0 <= index < count <= len(plan["stages"]), "SERVICE_ROLLBACK_RECEIPTS_REQUIRED")
    with authority.exclusive(plan["binding"]) as session, _attempt_store(plan, approved_sha256) as store:
        fence = _proof(session, plan["binding"])
        _receipt_chain(store, receipts, [f"apply-{i}" for i in range(count)], fence)
        _receipt_chain(store, reversals, [f"undo-{i}" for i in range(count - 1, index, -1)], fence)
        _require(not store.started(f"apply-{count}"), "SERVICE_UNCERTAIN_APPLY_HELD")
        before = plan["stages"][index]["state"]
        version = _applied_version((reversals or receipts)[-1])
        current = _observe(session, before, version)
        if reversals and reversals[0]["action"] == "undo-grants":
            _verify_access(session, plan, current, active=False)
        desired = plan["stages"][index - 1]["state"] if index else plan["baseline"]
        return _transition(session, plan, store, fence, f"undo-{index}",
                           "undo-" + plan["stages"][index]["action"], current, desired)


def finish_withdrawal(
    plan: dict, authority: ReleaseAuthority, receipts: list[dict], reversals: list[dict], *, approved_sha256: str,
) -> dict:
    _require(_digest(plan) == approved_sha256, "SERVICE_PLAN_HASH_MISMATCH")
    count = len(receipts)
    _require(0 < count == len(reversals) <= len(plan["stages"]), "SERVICE_ROLLBACK_RECEIPTS_REQUIRED")
    with authority.exclusive(plan["binding"]) as session, _attempt_store(plan, approved_sha256) as store:
        fence = _proof(session, plan["binding"])
        _receipt_chain(store, receipts, [f"apply-{i}" for i in range(count)], fence)
        _receipt_chain(store, reversals, [f"undo-{i}" for i in range(count - 1, -1, -1)], fence)
        _require(not store.started(f"apply-{count}"), "SERVICE_UNCERTAIN_APPLY_HELD")
        restored = _observe(session, plan["baseline"], _applied_version(reversals[-1]))
        _verify_access(session, plan, restored, active=False)

        def release(_operation_id):
            _require(_proof(session, plan["binding"]) == fence, "SERVICE_AUTHORITY_CHANGED")
            session.finish_withdrawal(restored, fence)
            return {"applied_etag": _digest(restored.state), "applied_generation": restored.generation,
                    "policy_etag": restored.policy_etag, "instance": restored.instance}

        return journal_write(store, "withdrawal", {"fence": fence.serial}, release)
