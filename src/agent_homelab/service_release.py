"""Offline two-Service planning and guarded effect contracts.

There is deliberately no provider, Windows, or Traefik effect adapter here.
"""
from __future__ import annotations

import re
from contextlib import AbstractContextManager, contextmanager, nullcontext
from copy import deepcopy
from dataclasses import dataclass
from ipaddress import ip_address, ip_network
from pathlib import Path
from typing import Protocol

import yaml

from .service_journal import _attempt_store, _directory_identity, _valid_version, journal_write
from .service_namespace import Namespace, check_disjoint, check_separate_paths, hold_namespace
from .service_policy import CandidateError, candidate_policy
from .service_render import APPS, artifact_digest, render_service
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
    suffix = selected[APPS[0]]["hostname"].split(".", 1)[1]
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


def inspect_services(bundle: dict, baseline: dict, rendered_dir: Path) -> dict:
    """Render only the Service candidate against independently supplied incumbent evidence."""
    evidence, _ = _inspect_services(bundle, baseline, rendered_dir)
    return evidence


def _inspect_services(bundle: dict, baseline: dict, rendered_dir: Path) -> tuple[dict, dict[str, str]]:
    try:
        selected = {name: bundle["tailnet_services"][name] for name in APPS}
        tailnet, host, records = _identity(baseline, selected)
        incumbent = baseline["incumbent"]
        _require(
            set(incumbent) == {"root", "ancestry", "installed_sha256", "runtime_sha256",
                               "dependencies_sha256", "witness"}
            and all(_SHA.fullmatch(incumbent[key]) for key in
                    ("installed_sha256", "runtime_sha256", "dependencies_sha256"))
            and _ID.fullmatch(incumbent["witness"]) is not None,
            "SERVICE_INCUMBENT_EVIDENCE_UNQUALIFIED",
        )
        check_disjoint(baseline["namespace"], incumbent)
        check_separate_paths(str(rendered_dir), incumbent["root"])
        check_separate_paths(str(rendered_dir), baseline["namespace"]["parent"])
        _require(not rendered_dir.exists(), "SERVICE_RENDER_DIRECTORY_EXISTS")
        current = baseline["traefik"]
        _require(set(current) == {"installed_sha256", "runtime"}
                 and ((current["installed_sha256"] is None and current["runtime"] is None)
                      or (_SHA.fullmatch(current["installed_sha256"]) and isinstance(current["runtime"], dict))),
                 "SERVICE_INSTALLED_TREE_UNVERIFIED")
        candidate, artifact = render_service(bundle, rendered_dir)
        _require(current["installed_sha256"] != candidate["desired_digest"], "SERVICE_NO_RENDER_CHANGE")
        return {"tailnet": tailnet, "host": host, "records": records, **candidate,
                "baseline_sha256": _digest(baseline)}, artifact
    except (KeyError, TypeError, ValueError, AttributeError, OSError, yaml.YAMLError) as exc:
        if isinstance(exc, PolicyError):
            raise
        raise PolicyError("SERVICE_INPUT_UNQUALIFIED") from exc


def _stages(baseline: dict, evidence: dict, candidate: str) -> list[dict]:
    """Version-free targets, compared with complete, versioned adapter readback."""
    states = []

    def add(action: str, state: dict) -> dict:
        states.append({"action": action, "state": state})
        return deepcopy(state)

    current = deepcopy(baseline)
    current["traefik"] = {
        "installed_sha256": evidence["desired_digest"], "runtime": evidence["runtime"],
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


def _valid_tree_identity(identity, *, present):
    if not present:
        return identity is None
    return (isinstance(identity, dict) and set(identity) == {"device", "inode", "mount"}
            and all(type(value) is int and value >= 0 for value in identity.values()))


def prepare_services(
    bundle: dict, baseline: dict, approval: dict, *, rendered_dir: Path, state_dir: Path,
) -> dict:
    try:
        evidence, artifact = _inspect_services(bundle, baseline, rendered_dir)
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
            set(readback) == {"generation", "policy_etag", "instance", "tree_generation", "tree_identity"}
            and _valid_version(_digest(preimage), readback["generation"])
            and isinstance(readback["instance"], str) and bool(readback["instance"])
            and ((readback["tree_generation"] is None) == (preimage["traefik"]["installed_sha256"] is None))
            and _valid_tree_identity(readback["tree_identity"], present=readback["tree_generation"] is not None),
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
            "artifact": artifact,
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
    tree_generation: str | None
    tree_identity: dict[str, int] | None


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
    The target executor receives only the locked Service capability. It uses
    the verified generation descriptor for promotion, generation-bound launch
    and rollback. The controller stages candidates before calling replace.
    The independent witness authenticates incumbent evidence without giving
    this executor access to the incumbent tree.
    """

    def proof(self) -> AuthorityProof: ...
    def target_host(self) -> str: ...
    def incumbent_witness(self) -> tuple[dict, int]: ...
    def clock_seconds(self) -> int: ...
    # With a held descriptor, attest the effective runtime object's identity
    # independently and bind it to the launch. Never echo the expected identity.
    def read(self, *, tree_fd: int | None = None) -> Observation: ...
    def windows_routes(self, observation: Observation) -> dict: ...
    def access_readback(self, observation: Observation) -> dict: ...
    def replace(self, action: str, before: Observation, desired: dict, *,
                operation_id: str, fence: AuthorityProof, namespace: Namespace,
                tree_generation: str | None, tree_fd: int | None,
                tree_sha256: str | None) -> WriteProof: ...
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
        and current.instance == version["instance"] and current.tree_generation == version["tree_generation"]
        and current.tree_identity == version["tree_identity"]
        and _valid_version(_digest(current.state), current.generation),
        "SERVICE_READBACK_DRIFT",
    )
    _if_match(current.policy_etag)
    return current


def _verify_incumbent(session, plan):
    expected = plan["baseline"]["incumbent"]
    evidence, observed = session.incumbent_witness()
    now = session.clock_seconds()
    _require(evidence == expected and type(observed) is int and type(now) is int and 0 <= now - observed <= 300,
             "SERVICE_INCUMBENT_EVIDENCE_STALE")


@contextmanager
def _held_release(plan, authority, digest):
    with authority.exclusive(plan["binding"]) as session:
        binding = plan["baseline"]["namespace"]
        _require(session.target_host() == binding["host"], "SERVICE_DESTINATION_HOST_MISMATCH")
        check_disjoint(binding, plan["baseline"]["incumbent"])
        _verify_incumbent(session, plan)
        with hold_namespace(binding) as namespace, _attempt_store(plan, digest) as store:
            yield session, namespace, store


def _verify_service_tree(namespace, observation, *, tree_fd=None):
    current = namespace.current()
    _require(current == observation.tree_generation, "SERVICE_GENERATION_DRIFT")
    expected_sha256 = observation.state["traefik"]["installed_sha256"]
    if tree_fd is not None:
        identity, actual_sha256 = namespace.read_generation(tree_fd)
        _require(observation.tree_identity == identity and actual_sha256 == expected_sha256,
                 "SERVICE_GENERATION_DRIFT")
    elif current is not None:
        with namespace.verified_generation(current, expected_sha256) as fd:
            identity, _ = namespace.read_generation(fd)
            _require(observation.tree_identity == identity, "SERVICE_GENERATION_DRIFT")
    else:
        _require(observation.tree_identity is None and expected_sha256 is None, "SERVICE_GENERATION_DRIFT")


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


def _transition(session, namespace, plan, store, fence, name, action, current, desired):
    _verify_service_tree(namespace, current)

    tree_sha256 = desired["traefik"]["installed_sha256"]
    next_tree = current.tree_generation
    if action == "recreate":
        _require(artifact_digest(plan["artifact"]) == tree_sha256, "SERVICE_CANDIDATE_MISMATCH")
    elif action == "undo-recreate":
        next_tree = plan["readback"]["tree_generation"]
        if next_tree is not None:
            with namespace.generation(next_tree) as fd:
                identity, digest = namespace.read_generation(fd)
                _require(identity == plan["readback"]["tree_identity"] and digest == tree_sha256,
                         "SERVICE_ROLLBACK_PREIMAGE_MISMATCH")

    def write(operation_id):
        _require(_proof(session, plan["binding"]) == fence, "SERVICE_AUTHORITY_CHANGED")
        store.verify()
        namespace.verify()
        _verify_incumbent(session, plan)
        expected_tree = next_tree
        if action == "recreate":
            files = {name: body.encode() for name, body in plan["artifact"].items()}
            expected_tree = namespace.stage(operation_id, files)
        if expected_tree is not None:
            generation = namespace.verified_generation(expected_tree, tree_sha256)
        else:
            generation = nullcontext()
        with generation as tree_fd:
            if action == "undo-recreate" and tree_fd is not None:
                identity, _ = namespace.read_generation(tree_fd)
                _require(identity == plan["readback"]["tree_identity"], "SERVICE_ROLLBACK_PREIMAGE_MISMATCH")
            proof = session.replace(
                action, current, deepcopy(desired), operation_id=operation_id, fence=fence, namespace=namespace,
                tree_generation=expected_tree, tree_fd=tree_fd, tree_sha256=tree_sha256,
            )
            _require(
                isinstance(proof, WriteProof) and proof.operation_id == operation_id
                and proof.previous_generation == current.generation and proof.generation != current.generation
                and _valid_version(_digest(desired), proof.generation),
                "SERVICE_WRITE_LINEAGE_UNQUALIFIED",
            )
            applied = session.read(tree_fd=tree_fd)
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
            _verify_service_tree(namespace, applied, tree_fd=tree_fd)
            _verify_incumbent(session, plan)
            _require(applied.tree_generation == expected_tree, "SERVICE_GENERATION_DRIFT")
            return {"tree_generation": applied.tree_generation, "applied_etag": _digest(applied.state),
                    "applied_generation": applied.generation, "policy_etag": applied.policy_etag,
                    "instance": applied.instance, "tree_identity": applied.tree_identity}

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
            namespace.verify()
            _verify_incumbent(session, plan)
            store.write(name, "acceptance", {
                "operation_id": receipt["operation_id"], "generation": receipt["applied_generation"],
                "access": "active" if action == "grants" else "withdrawn",
            })
        except Exception as exc:
            raise ServiceAcceptanceError(receipt) from exc
    return receipt


def _applied_version(receipt: dict) -> dict:
    return {"generation": receipt["applied_generation"], "policy_etag": receipt["policy_etag"],
            "instance": receipt["instance"], "tree_generation": receipt["tree_generation"],
            "tree_identity": receipt["tree_identity"]}


def recover_receipts(
    plan: dict, authority: ReleaseAuthority, *, approved_sha256: str,
) -> tuple[list[dict], list[dict]]:
    """Recover confirmed progress for compensation using the owned journal and exact readback."""
    _require(_digest(plan) == approved_sha256, "SERVICE_PLAN_HASH_MISMATCH")
    stages = plan["stages"]
    confirmed: list[dict] = []
    reversals: list[dict] = []
    with _held_release(plan, authority, approved_sha256) as (session, namespace, store):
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
        _verify_service_tree(namespace, _observe(session, state, version))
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
    with _held_release(plan, authority, approved_sha256) as (session, namespace, store):
        fence = _proof(session, plan["binding"])
        _receipt_chain(store, receipts, [f"apply-{i}" for i in range(index)], fence)
        _require(not any(store.started(f"undo-{i}") for i in range(index)), "SERVICE_ROLLBACK_STARTED")
        _require(not store.started(f"apply-{index}"), "SERVICE_ATTEMPT_ALREADY_STARTED")
        before = stages[index - 1]["state"] if index else plan["baseline"]
        version = _applied_version(receipts[-1]) if index else plan["readback"]
        current = _observe(session, before, version)
        stage = stages[index]
        _release_prerequisites(session, plan, current, stage["action"])
        return _transition(session, namespace, plan, store, fence, f"apply-{index}",
                           stage["action"], current, stage["state"])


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
    with _held_release(plan, authority, approved_sha256) as (session, namespace, store):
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
        return _transition(session, namespace, plan, store, fence, f"undo-{index}",
                           "undo-" + plan["stages"][index]["action"], current, desired)


def finish_withdrawal(
    plan: dict, authority: ReleaseAuthority, receipts: list[dict], reversals: list[dict], *, approved_sha256: str,
) -> dict:
    _require(_digest(plan) == approved_sha256, "SERVICE_PLAN_HASH_MISMATCH")
    count = len(receipts)
    _require(0 < count == len(reversals) <= len(plan["stages"]), "SERVICE_ROLLBACK_RECEIPTS_REQUIRED")
    with _held_release(plan, authority, approved_sha256) as (session, namespace, store):
        fence = _proof(session, plan["binding"])
        _receipt_chain(store, receipts, [f"apply-{i}" for i in range(count)], fence)
        _receipt_chain(store, reversals, [f"undo-{i}" for i in range(count - 1, -1, -1)], fence)
        _require(not store.started(f"apply-{count}"), "SERVICE_UNCERTAIN_APPLY_HELD")
        restored = _observe(session, plan["baseline"], _applied_version(reversals[-1]))
        _verify_service_tree(namespace, restored)
        _verify_access(session, plan, restored, active=False)

        def release(_operation_id):
            _require(_proof(session, plan["binding"]) == fence, "SERVICE_AUTHORITY_CHANGED")
            namespace.verify()
            _verify_incumbent(session, plan)
            session.finish_withdrawal(restored, fence)
            return {"applied_etag": _digest(restored.state), "applied_generation": restored.generation,
                    "policy_etag": restored.policy_etag, "instance": restored.instance}

        return journal_write(store, "withdrawal", {"fence": fence.serial}, release)
