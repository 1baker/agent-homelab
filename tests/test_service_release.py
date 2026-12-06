import fcntl
import json
import os
import subprocess
import sys
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import replace
from ipaddress import ip_network
from pathlib import Path

import pytest
import yaml

from agent_homelab import release_boundary, service_cli, tunnel_edge
from agent_homelab.cli import main
from agent_homelab.model import load_inventory
from agent_homelab.render import render_inventory, tree_digest
from agent_homelab.service_namespace import hold_namespace, namespace_binding
from agent_homelab.service_release import (
    AuthorityProof,
    Observation,
    ServiceAcceptanceError,
    WriteProof,
    _digest,
    apply_next,
    finish_withdrawal,
    inspect_services,
    prepare_services,
    recover_receipts,
    rollback_next,
)
from agent_homelab.tailscale_policy import PolicyError, _json, _sha

APPS = ("screenshot-to-code", "ollama")
DEVICE = "device-phone"
NODE = "node-windows"
FAKE_DNS_SUFFIX = "example" + ".ts.net"
ACCOUNT = "operator@example.invalid"
POLICY = '{\n // incumbent access\n "grants": [{"src":["*"],"dst":["192.0.2.50"],"ip":["tcp:443"]}],\n}\n'


def save_inventory(tmp_path, example):
    path = tmp_path / "inventory.yaml"
    path.write_text(yaml.safe_dump(example))
    path.chmod(0o600)
    return load_inventory(path)


def bundle(example):
    return {"inventory": {key: val for key, val in example.items() if key != "tailnet_services"},
            "tailnet_services": example["tailnet_services"]}


@pytest.fixture
def example(monkeypatch):
    monkeypatch.setattr("agent_homelab.service_release._TAILNET_NETWORKS", (ip_network("192.0.2.0/24"),))
    data = yaml.safe_load((Path(__file__).parent / "fixtures" / "tunnel.yaml").read_text())
    data["nodes"]["edge"]["deploy"] = {"root": "/var/lib/agent-homelab/deploy", "mode": "local"}
    data["tailnet_services"] = {"node": "edge"}
    for i, name in enumerate(APPS):
        data["services"][name] = {
            "upstream": {"node": "edge", "scheme": "http", "host": "127.0.0.1",
                         "port": 9200 + i, "port_source": "synthetic application", "bridge": {
                             "port": 9300 + i, "unit_name": f"agent-homelab-private-services-{name}-edge",
                         }},
            "public": {"enabled": False, "auth": {"provider": "authelia", "policy": "two_factor"}},
        }
        data["tailnet_services"][name] = {
            "hostname": f"{name}.{FAKE_DNS_SUFFIX}", "port": 9100 + i,
            "routes": [
                {"path": "/generate-code" if i == 0 else "/api/generate", "match": "exact",
                 "method": "GET" if i == 0 else "POST", "target": "root", "priority": 10, "websocket": i == 0},
            ],
        }
    data["tailnet_services"]["screenshot-to-code"]["routes"].append(
        {"path": "/assets", "match": "subtree", "method": "GET", "target": "root", "priority": 20, "websocket": False},
    )
    return data


@pytest.fixture
def saved(example, tmp_path, tmp_path_factory):
    old = deepcopy(example)
    del old["tailnet_services"]
    for app in APPS:
        del old["services"][app]["upstream"]["bridge"]
    inventory = save_inventory(tmp_path, old)
    old_render = tmp_path_factory.mktemp("ordinary-release") / "incumbent"
    render_inventory(inventory, old_render)
    old_runtime = tunnel_edge.dynamic_config(old, "edge")
    for router in old_runtime["http"]["routers"].values():
        router["status"] = "enabled"
    service_parent = tmp_path / "service"
    service_parent.mkdir(mode=0o700)
    (service_parent / "release.lock").touch(mode=0o600)
    incumbent = old_render / "nodes" / "edge"
    ancestry = [{"device": item.stat().st_dev, "inode": item.stat().st_ino} for item in (*incumbent.parents, incumbent)]
    return {
        "tailnet": "tailnet-owner",
        "readback": {"generation": "generation-0", "policy_etag": '"policy-0"', "instance": "traefik-0",
                     "tree_generation": None, "tree_identity": None},
        "policy": POLICY,
        "windows": {
            "node": {"id": NODE, "tags": ["tag:incumbent"], "version": "1.94.0", "https_dns": True},
            "node_handlers": {"Web": {"download.example.net:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:9080"}}}}},
            "services": {},
        },
        "control": {
            "services": {
                f"svc:{app}": {"hostname": f"{app}.{FAKE_DNS_SUFFIX}", "endpoints": ["tcp:443"], "hosts": {},
                               "addresses": [f"192.0.2.{20 + i}"], "tags": [f"tag:{app}"], "funnel": False}
                for i, app in enumerate(APPS)
            },
        },
        "devices": {
            DEVICE: {"account": ACCOUNT, "eligible": True, "addresses": ["192.0.2.11"]},
            "device-other": {"account": ACCOUNT, "eligible": True, "addresses": ["192.0.2.12"]},
        },
        "traefik": {"installed_sha256": None, "runtime": None},
        "namespace": namespace_binding(str(service_parent), "target-fixture"),
        "incumbent": {"root": str(incumbent), "ancestry": ancestry, "installed_sha256": tree_digest(incumbent),
                      "runtime_sha256": _digest(old_runtime), "dependencies_sha256": "e" * 64,
                      "witness": "incumbent-fixture"},
    }


def approved(inv, saved, tmp_path):
    evidence = inspect_services(inv, saved, tmp_path / "reviewed-render")
    return {"account": ACCOUNT, "devices": [DEVICE], "actor": "release-actor", "authority_sha256": "a" * 64,
            "evidence_sha256": _digest(evidence), "baseline_sha256": _digest(saved)}


def prepare(tmp_path, example, saved):
    inv = bundle(example)
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    approval = approved(inv, saved, tmp_path)
    return prepare_services(inv, saved, approval, rendered_dir=state / "render", state_dir=state)


class FakeAuthority:
    """In-memory exclusive compare-and-replace, including the full state and fence."""

    def __init__(self, plan):
        self.plan = plan
        self.observation = Observation(deepcopy(plan["baseline"]), **plan["readback"])
        self.fence = AuthorityProof(
            _digest(plan["binding"]), plan["binding"]["authority_sha256"], "lease-1",
            frozenset({"admin_roles", "console", "api_oauth", "automation", "delegation", "auto_approval"}), True,
        )
        self.effects = []
        self.closed = False
        self.drift_in_grant_write = False
        self.windows_fail = False
        self.failed_route_case = None
        self.access_fail = False
        self.drift_after = None
        self.proof_fail = None
        self.confirmed_writes = 0
        self.observed = 900
        self.now = 1000
        self.incumbent = deepcopy(plan["baseline"]["incumbent"])
        self.host = "target-fixture"
        self.during_read = None

    @contextmanager
    def exclusive(self, binding):
        assert binding == self.plan["binding"]
        if self.closed:
            raise PolicyError("FAKE_AUTHORITY_CLOSED")
        yield self

    def proof(self):
        return self.fence

    def target_host(self):
        return self.host

    def incumbent_witness(self):
        return self.incumbent, self.observed

    def clock_seconds(self):
        return self.now

    def read(self, *, tree_fd=None):
        if tree_fd is not None:
            assert os.path.isdir(f"/proc/self/fd/{tree_fd}")
        if self.during_read is not None:
            self.during_read()
        return deepcopy(self.observation)

    def windows_routes(self, observation):
        if self.windows_fail:
            return {}
        evidence = {}
        for name, route in self.plan["evidence"]["routes"].items():
            observations = {}
            for key, row in route["routes"].items():
                refusals = dict.fromkeys((
                    "wrong_service_hostname", "wrong_proxy_authority", "unknown_method", "unknown_path",
                    "wrong_rewrite", "sibling_hostname", "retained_hostname",
                ), "denied")
                if self.failed_route_case == ("missing", name):
                    del refusals["wrong_proxy_authority"]
                elif self.failed_route_case and self.failed_route_case[1] == name:
                    refusals[self.failed_route_case[0]] = "allowed"
                observations[key] = {"route_sha256": _digest(row), "observed_proxy_authority": route["hostname"],
                                     "authenticated_flow": "allowed", "refusals": refusals}
            evidence[name] = {"hostname": route["hostname"], "origin": route["origin"],
                              "instance": observation.instance, "routes": observations}
        return evidence

    def access_readback(self, observation):
        allowed = self.plan["devices"] if observation.state["policy"] != POLICY else []
        return {"allowed_devices_by_service": {sid: allowed for sid in self.plan["binding"]["services"]},
                "denied_other_devices": True, "denied_extra_ports": True, "denied_lan_bastion": True,
                "funnel_off": True, "propagated": not self.access_fail}

    def replace(self, action, before, desired, *, operation_id, fence, namespace,
                tree_generation, tree_fd, tree_sha256):
        if self.drift_in_grant_write and action == "grants":
            # The policy ETag and generation are unchanged. Inject a second host
            # after the caller's final good read, at the fake effect boundary.
            self.observation.state["control"]["services"]["svc:ollama"]["hosts"]["other-host"] = "serving"
        if self.observation != before or fence != self.fence:
            raise PolicyError("FAKE_CONDITIONAL_WRITE_REFUSED")
        self._assert_locked()
        tree = tree_generation
        if action.endswith("recreate"):
            if tree is not None:
                assert os.path.isdir(f"/proc/self/fd/{tree_fd}")
            namespace.activate(tree, operation_id, expected=before.tree_generation, expected_sha256=tree_sha256,
                               tree_fd=tree_fd)
            self.during_read = self._assert_locked
        self.effects.append(action)
        self.confirmed_writes += 1
        n = self.confirmed_writes
        version = before.policy_etag if before.state["policy"] == desired["policy"] else f'"policy-{n}"'
        instance = f"traefik-{n}" if action.endswith("recreate") else before.instance
        identity = namespace.read_generation(tree_fd)[0] if tree_fd is not None else None
        self.observation = Observation(deepcopy(desired), f"generation-{n}", version, instance, tree, identity)
        if action == self.drift_after:
            self.observation.state["windows"]["node_handlers"] = {}
        prior = before.generation if action != self.proof_fail else "incorrect-preimage"
        return WriteProof(operation_id, prior, self.observation.generation, version)

    def _assert_locked(self):
        lock = Path(self.plan["baseline"]["namespace"]["parent"]) / "release.lock"
        with lock.open("rb") as stream, pytest.raises(BlockingIOError):
            fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

    def finish_withdrawal(self, observation, fence):
        assert self.observation == observation and fence == self.fence
        assert observation.state["policy"] == POLICY
        self.closed = True


@pytest.fixture
def transaction(tmp_path, example, saved):
    plan = prepare(tmp_path, example, saved)
    return plan, FakeAuthority(plan), _digest(plan)


def advance(plan, authority, digest, count):
    receipts = []
    for _ in range(count):
        receipts.append(apply_next(plan, authority, receipts, approved_sha256=digest))
    return receipts


def test_dedicated_render_only_has_approved_routers_and_private_management(example, saved, tmp_path):
    plan = prepare(tmp_path, example, saved)
    runtime = plan["stages"][0]["state"]["traefik"]["runtime"]
    routers = runtime["http"]["routers"]
    assert set(runtime["entrypoints"]) == {"service-screenshot-to-code", "service-ollama", "service-management"}
    assert routers["service-api"]["entryPoints"] == ["service-management"]
    assert set(routers) == {"service-api", "service-ollama-10", "service-screenshot-to-code-10",
                            "service-screenshot-to-code-20"}
    for index, app in enumerate(APPS):
        port = 9100 + index
        assert runtime["publications"][f"service-{app}"] == f"127.0.0.1:{port}:{port}"
        assert plan["evidence"]["routes"][app]["origin"] == f"http://127.0.0.1:{port}"
    compose = yaml.safe_load(plan["artifact"]["compose.yaml"])
    assert compose["name"] == "agent-homelab-private-services"
    assert compose["services"]["traefik"]["ports"] == list(runtime["publications"].values())
    ws = routers["service-screenshot-to-code-10"]["rule"]
    assert f'Header(`Origin`, `https://screenshot-to-code.{FAKE_DNS_SUFFIX}`)' in ws
    assert 'Path(`/generate-code`)' in ws and '(?i)^websocket$' in ws
    assert 'PathPrefix(`/assets/`)' in routers["service-screenshot-to-code-20"]["rule"]
    assert '"src":["192.0.2.11/32"],"dst":["svc:ollama","svc:screenshot-to-code"],"ip":["tcp:443"]' in (
        plan["stages"][-1]["state"]["policy"]
    )
    assert plan["stages"][-1]["state"]["windows"]["node_handlers"] == saved["windows"]["node_handlers"]
    assert tree_digest(Path(saved["incumbent"]["root"])) == saved["incumbent"]["installed_sha256"]


@pytest.mark.parametrize("change", ["missing", "duplicate_port", "opaque", "unsafe_path", "browser"])
def test_schema_and_semantics_refuse_extra_or_unsafe_bindings(example, saved, tmp_path, change):
    spec = example["tailnet_services"]
    if change == "missing":
        del spec["ollama"]
    elif change == "duplicate_port":
        spec["ollama"]["port"] = spec["screenshot-to-code"]["port"]
    elif change == "opaque":
        example["services"]["ollama"]["upstream"]["bridge"]["requires_unit"] = "unknown.service"
    elif change == "unsafe_path":
        spec["ollama"]["routes"][0]["path"] = "/api/../admin"
    else:
        spec["browser"] = deepcopy(spec["ollama"])
    with pytest.raises(PolicyError):
        inspect_services(bundle(example), saved, tmp_path / "unqualified")
    assert not (tmp_path / "unqualified").exists()


@pytest.mark.parametrize("change", ["wrong_host", "occupied_service", "no_tag", "old_client",
                                    "auto_service", "auto_tag", "auto_global", "broad", "funnel"])
def test_prepare_holds_on_unqualified_baseline(example, saved, tmp_path, change):
    if change == "wrong_host":
        saved["control"]["services"]["svc:ollama"]["hostname"] = f"other.{FAKE_DNS_SUFFIX}"
    elif change == "occupied_service":
        saved["control"]["services"]["svc:ollama"]["hosts"] = {NODE: "serving"}
    elif change == "no_tag":
        saved["windows"]["node"]["tags"] = []
    elif change == "old_client":
        saved["windows"]["node"]["version"] = "1.84.0"
    elif change.startswith("auto_"):
        selector = {"auto_service": "svc:ollama", "auto_tag": "tag:ollama", "auto_global": "autogroup:tagged"}[change]
        saved["policy"] = json.dumps({"autoApprovers": {"services": {selector: ["tag:incumbent"]}}})
    elif change == "broad":
        saved["policy"] = json.dumps({"acls": [{"action": "accept", "src": ["*"], "dst": ["*:443"]}]})
    else:
        saved["policy"] = json.dumps({"nodeAttrs": [{"target": ["tag:incumbent"], "attr": ["funnel"]}]})
    with pytest.raises(PolicyError):
        prepare(tmp_path, example, saved)


def fake_boundary(monkeypatch, role, ordinary, service):
    uid = os.getuid()
    pair = release_boundary.BoundaryPair(
        release_boundary.ReleaseBoundary(*ordinary, uid),
        release_boundary.ReleaseBoundary(*service, uid),
    )
    monkeypatch.setattr(release_boundary, "current", lambda name: pair if name == role else pytest.fail(name))


def fake_service_boundary(monkeypatch, workspace, baseline):
    incumbent = Path(baseline["incumbent"]["root"])
    fake_boundary(monkeypatch, "service", (incumbent.parents[2], incumbent),
                  (workspace, Path(baseline["namespace"]["parent"])))


@pytest.mark.parametrize("notation", ["absolute", "home"])
def test_offline_cli_renders_and_freezes_approved_plan(example, saved, tmp_path, monkeypatch, notation):
    fake_service_boundary(monkeypatch, tmp_path, saved)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)

    def argument(path):
        return "~/" + str(path.relative_to(tmp_path)) if notation == "home" else str(path)
    from agent_homelab import tailscale_policy
    monkeypatch.setattr(tailscale_policy, "PolicyClient", lambda *_: pytest.fail("live client constructed"))
    bundle_file, baseline_file, approval_file = [tmp_path / name for name in
                                                  ("bundle.json", "baseline.json", "approval.json")]
    for path in (bundle_file, baseline_file, approval_file):
        path.touch(mode=0o600)
    bundle_file.write_bytes(_json(bundle(example)))
    baseline_file.write_bytes(_json(saved))
    for kind in ("inspect", "prepare"):
        (tmp_path / kind).mkdir(mode=0o700)
    args = ["--bundle", argument(bundle_file), "--baseline", argument(baseline_file)]
    assert main(["service-release", "render", *args, "--output-dir", argument(tmp_path / "inspect")]) == 0
    evidence = (tmp_path / "inspect" / "evidence.json").read_bytes()
    approval_file.write_bytes(_json({
        "account": ACCOUNT, "devices": [DEVICE], "actor": "release-actor", "authority_sha256": "a" * 64,
        "evidence_sha256": _sha(evidence), "baseline_sha256": _digest(saved),
    }))
    assert main(["service-release", "plan", *args, "--approval", argument(approval_file),
                 "--approval-sha256", _sha(approval_file.read_bytes()),
                 "--output-dir", argument(tmp_path / "prepare")]) == 0
    assert (tmp_path / "prepare" / "plan.json").stat().st_mode & 0o777 == 0o600


def test_second_serving_host_after_good_read_never_writes_grants(transaction):
    plan, authority, digest = transaction
    receipts = advance(plan, authority, digest, len(plan["stages"]) - 1)
    baseline_version = authority.observation.policy_etag
    authority.drift_in_grant_write = True
    with pytest.raises(PolicyError, match="SERVICE_WRITE_UNCERTAIN"):
        apply_next(plan, authority, receipts, approved_sha256=digest)
    assert authority.observation.policy_etag == baseline_version
    assert authority.observation.state["policy"] == POLICY
    assert "grants" not in authority.effects
    with pytest.raises(PolicyError, match="SERVICE_UNCERTAIN_APPLY_HELD"):
        rollback_next(plan, authority, receipts, [], approved_sha256=digest)
    with pytest.raises(PolicyError, match="SERVICE_ATTEMPT_HELD"):
        recover_receipts(plan, authority, approved_sha256=digest)
    assert not authority.closed


@pytest.mark.parametrize("missing", ["all", "coverage", "expiry"])
def test_unqualified_authority_stops_before_even_recreation(transaction, missing):
    plan, authority, digest = transaction
    if missing == "coverage":
        authority.fence = replace(authority.fence, excluded_paths=frozenset({"console"}))
    if missing == "expiry":
        authority.fence = replace(authority.fence, through_confirmed_withdrawal=False)
    with pytest.raises(PolicyError, match="SERVICE_EXCLUSIVE_AUTHORITY_REQUIRED"):
        apply_next(plan, None if missing == "all" else authority, [], approved_sha256=digest)
    assert not authority.effects


def test_wrong_render_or_extra_effective_router_stops_before_windows_stage(transaction):
    plan, authority, digest = transaction
    receipts = advance(plan, authority, digest, 1)
    authority.observation.state["traefik"]["runtime"]["http"]["routers"]["foreign"] = {
        "entryPoints": ["tailnet-ollama"], "service": "wrong",
    }
    with pytest.raises(PolicyError, match="SERVICE_READBACK_DRIFT"):
        apply_next(plan, authority, receipts, approved_sha256=digest)
    assert authority.effects == ["recreate"]


def test_confirmed_partial_rolls_back_runtime_and_preserves_existing_serve(transaction):
    plan, authority, digest = transaction
    receipts = advance(plan, authority, digest, 1)
    authority.windows_fail = True
    with pytest.raises(PolicyError, match="SERVICE_WINDOWS_ROUTE_UNQUALIFIED"):
        apply_next(plan, authority, receipts, approved_sha256=digest)
    reversed_receipt = rollback_next(plan, authority, receipts, [], approved_sha256=digest)
    finish_withdrawal(plan, authority, receipts, [reversed_receipt], approved_sha256=digest)
    assert authority.effects == ["recreate", "undo-recreate"]
    assert authority.observation.state == plan["baseline"]
    assert authority.closed


def test_full_round_trip_keeps_authority_through_propagated_denial(transaction):
    plan, authority, digest = transaction
    receipts = advance(plan, authority, digest, len(plan["stages"]))
    assert authority.effects[-1] == "grants" and authority.observation.state["policy"] != POLICY
    assert not authority.closed
    reversals = []
    for _ in receipts:
        reversals.append(rollback_next(plan, authority, receipts, reversals, approved_sha256=digest))
    assert authority.effects[len(receipts)] == "undo-grants"
    assert authority.effects[-1] == "undo-recreate"
    assert authority.observation.state == plan["baseline"]
    assert not authority.closed
    finish_withdrawal(plan, authority, receipts, reversals, approved_sha256=digest)
    assert authority.closed


@pytest.mark.parametrize("failure", ["readback", "lineage"])
def test_uncertain_effect_holds_and_cannot_be_retried(transaction, failure):
    plan, authority, digest = transaction
    if failure == "readback":
        authority.drift_after = "recreate"
    else:
        authority.proof_fail = "recreate"
    with pytest.raises(PolicyError, match="SERVICE_WRITE_UNCERTAIN"):
        apply_next(plan, authority, [], approved_sha256=digest)
    writes = list(authority.effects)
    with pytest.raises(PolicyError):
        apply_next(plan, authority, [], approved_sha256=digest)
    assert authority.effects == writes and not authority.closed


def test_confirmed_grant_can_be_withdrawn_after_failed_propagation(transaction):
    plan, authority, digest = transaction
    receipts = advance(plan, authority, digest, len(plan["stages"]) - 1)
    authority.access_fail = True
    with pytest.raises(ServiceAcceptanceError) as grant:
        apply_next(plan, authority, receipts, approved_sha256=digest)
    receipts.append(grant.value.receipt)
    assert authority.effects[-1] == "grants" and not authority.closed
    with pytest.raises(ServiceAcceptanceError) as withdrawal:
        rollback_next(plan, authority, receipts, [], approved_sha256=digest)
    reversals = [withdrawal.value.receipt]
    assert authority.effects[-1] == "undo-grants" and authority.observation.state["policy"] == POLICY
    with pytest.raises(PolicyError, match="SERVICE_ACCESS_READBACK_UNQUALIFIED"):
        rollback_next(plan, authority, receipts, reversals, approved_sha256=digest)
    assert authority.effects[-1] == "undo-grants" and not authority.closed
    authority.access_fail = False
    for _ in receipts[1:]:
        reversals.append(rollback_next(plan, authority, receipts, reversals, approved_sha256=digest))
    finish_withdrawal(plan, authority, receipts, reversals, approved_sha256=digest)
    assert authority.closed and authority.observation.state == plan["baseline"]


@pytest.mark.parametrize("case", [
    "missing", "wrong_service_hostname", "wrong_proxy_authority", "unknown_method", "unknown_path", "wrong_rewrite",
    "sibling_hostname", "retained_hostname",
])
def test_each_refusal_case_must_pass_before_grants(transaction, case):
    plan, authority, digest = transaction
    receipts = advance(plan, authority, digest, len(plan["stages"]) - 1)
    authority.failed_route_case = (case, "ollama")
    with pytest.raises(PolicyError, match="SERVICE_WINDOWS_ROUTE_UNQUALIFIED"):
        apply_next(plan, authority, receipts, approved_sha256=digest)
    assert "grants" not in authority.effects


def test_restart_recovers_unreturned_confirmed_receipt_for_withdrawal(transaction, monkeypatch):
    plan, authority, digest = transaction
    receipts = advance(plan, authority, digest, len(plan["stages"]) - 1)

    def interrupted(*args, **kwargs):
        raise KeyboardInterrupt

    with monkeypatch.context() as patch:
        patch.setattr("agent_homelab.service_release._verify_access", interrupted)
        with pytest.raises(KeyboardInterrupt):
            apply_next(plan, authority, receipts, approved_sha256=digest)
    restarted = FakeAuthority(deepcopy(plan))
    restarted.observation = deepcopy(authority.observation)
    restarted.confirmed_writes = authority.confirmed_writes
    recovered, reversals = recover_receipts(deepcopy(plan), restarted, approved_sha256=digest)
    assert len(recovered) == len(plan["stages"]) and not reversals and restarted.effects == []
    original = restarted.observation
    restarted.observation = replace(original, generation="unexpected-generation")
    with pytest.raises(PolicyError, match="SERVICE_READBACK_DRIFT"):
        recover_receipts(plan, restarted, approved_sha256=digest)
    restarted.observation = original
    restored = rollback_next(plan, restarted, recovered, [], approved_sha256=digest)
    assert restored["action"] == "undo-grants" and restarted.effects == ["undo-grants"]
    assert restarted.observation.state["policy"] == POLICY and not restarted.closed


def test_private_reader_refuses_fifo_without_waiting(tmp_path):
    tmp_path.chmod(0o700)
    fifo = tmp_path / "private-input"
    os.mkfifo(fifo, 0o600)
    result = subprocess.run(
        [sys.executable, "-c", "import sys; from agent_homelab.service_cli import _read;"
         " _read(sys.argv[1])", str(fifo)], capture_output=True, text=True, timeout=5, check=False,
    )
    assert result.returncode != 0 and "PRIVATE_FILE_UNSAFE" in result.stderr


def test_stale_rollback_refuses_a_new_equivalent_observation(transaction):
    plan, authority, digest = transaction
    receipts = advance(plan, authority, digest, 1)
    authority.observation = replace(authority.observation, generation="intervening")
    with pytest.raises(PolicyError, match="SERVICE_READBACK_DRIFT"):
        rollback_next(plan, authority, receipts, [], approved_sha256=digest)
    assert authority.effects == ["recreate"]


def deny_tree_access(monkeypatch, forbidden):
    """Trace filesystem operations underneath the opposite release tree."""
    forbidden = os.fspath(forbidden)

    def check(path, dir_fd=None):
        if isinstance(path, int):
            return
        name = os.fsdecode(path)
        if not os.path.isabs(name):
            root = os.getcwd() if dir_fd is None else os.readlink(f"/proc/self/fd/{dir_fd}")
            name = os.path.join(root, name)
        assert os.path.commonpath((os.path.normpath(name), forbidden)) != forbidden, name

    for operation in ("open", "stat", "lstat", "mkdir", "unlink", "rmdir", "listdir", "scandir"):
        original = getattr(os, operation)

        def traced(path, *args, _original=original, **kwargs):
            check(path, kwargs.get("dir_fd"))
            return _original(path, *args, **kwargs)

        monkeypatch.setattr(os, operation, traced)
    for operation in ("rename", "replace"):
        original = getattr(os, operation)

        def traced_rename(source, target, *args, _original=original, **kwargs):
            check(source, kwargs.get("src_dir_fd"))
            check(target, kwargs.get("dst_dir_fd"))
            return _original(source, target, *args, **kwargs)

        monkeypatch.setattr(os, operation, traced_rename)
    original_open = Path.open

    def traced_path(path, *args, **kwargs):
        check(path)
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", traced_path)


@pytest.mark.parametrize("notation", ["absolute", "home"])
def test_service_cli_applies_and_rolls_back_without_opening_incumbent(transaction, monkeypatch, tmp_path, notation):
    plan, authority, digest = transaction
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)

    def argument(path):
        return "~/" + str(path.relative_to(tmp_path)) if notation == "home" else str(path)

    directory = tmp_path / "state"
    plan_file = directory / "plan.json"
    plan_file.touch(mode=0o600)
    plan_file.write_bytes(_json(plan))
    args = ["--plan", argument(plan_file), "--approved-sha256", digest]
    progress = directory / "progress.json"
    original = service_cli.run
    fake_service_boundary(monkeypatch, tmp_path, plan["baseline"])
    with monkeypatch.context() as patch:
        deny_tree_access(patch, Path(plan["baseline"]["incumbent"]["root"]))
        assert main(["service-release", "deploy", *args, "--receipt", argument(progress)]) == 2
        assert not progress.exists()
        patch.setattr(service_cli, "run", lambda args: original(args, authority=authority))
        assert main(["service-release", "deploy", *args, "--receipt", argument(progress)]) == 0
        undo = directory / "undo.json"
        assert main(["service-release", "rollback", *args, "--progress", argument(progress),
                     "--receipt", argument(undo)]) == 0
        closed = directory / "closed.json"
        assert main(["service-release", "rollback", *args, "--progress", argument(undo),
                     "--receipt", argument(closed)]) == 0
    assert authority.effects == ["recreate", "undo-recreate"]
    assert authority.closed
    root = Path(plan["baseline"]["incumbent"]["root"])
    assert tree_digest(root) == plan["baseline"]["incumbent"]["installed_sha256"]


@pytest.mark.parametrize("notation", ["absolute", "home"])
def test_ordinary_cli_apply_and_automatic_rollback_ignore_service_tree(tmp_path, example, saved, monkeypatch, notation):
    old = deepcopy(bundle(example)["inventory"])
    for name in APPS:
        old["services"][name]["upstream"].pop("bridge")
    work = tmp_path / "ordinary"
    work.mkdir(mode=0o700)
    destination = work / "incumbent"
    destination.mkdir(mode=0o700)
    render_path = work / "ordinary-render"
    old["nodes"]["edge"]["deploy"] = {
        "mode": "local", "root": str(destination), "reload_command": ["fixture-reload"],
    }
    inventory = save_inventory(work, old)
    applied = []
    baseline_digest = tree_digest(destination)

    def fail_reload(cmd, *, cwd, check):
        assert cmd == ["fixture-reload"] and check
        applied.append(tree_digest(cwd))
        raise subprocess.CalledProcessError(1, cmd)

    service = Path(saved["namespace"]["parent"])
    original_service = tree_digest(service)
    fake_boundary(monkeypatch, "ordinary", (work, destination), (service, service / "installed"))
    monkeypatch.setenv("HOME", str(work))
    monkeypatch.chdir(work)
    inventory_arg = "~/inventory.yaml" if notation == "home" else str(inventory.path)
    render_arg = "~/ordinary-render" if notation == "home" else str(render_path)
    with monkeypatch.context() as patch:
        deny_tree_access(patch, service)
        patch.setattr("agent_homelab.deploy.subprocess.run", fail_reload)
        assert main(["render", "--inventory", inventory_arg, "--output", render_arg]) == 0
        changed = render_path / "nodes" / "edge" / "fixture-change"
        changed.write_text("new")
        changed.chmod(0o600)
        args = ["--inventory", inventory_arg, "--rendered", render_arg, "--node", "edge"]
        assert main(["plan", *args]) == 0
        with pytest.raises(subprocess.CalledProcessError):
            main(["apply", *args])
        assert tree_digest(destination) == baseline_digest
    assert len(applied) == 1 and applied[0] != baseline_digest
    assert tree_digest(service) == original_service


@pytest.mark.parametrize("rollback", [False, True])
@pytest.mark.parametrize("damage", ["parent", "lock", "writable", "symlink", "busy", "mount"])
def test_destination_substitution_has_zero_effects(transaction, rollback, damage):
    plan, authority, digest = transaction
    receipts = advance(plan, authority, digest, int(rollback))
    parent = Path(plan["baseline"]["namespace"]["parent"])
    lock = parent / "release.lock"
    locked = None
    if damage == "parent" or damage == "symlink":
        retired = parent.with_name("original-parent")
        parent.rename(retired)
        if damage == "parent":
            parent.mkdir(mode=0o700)
            lock.touch(mode=0o600)
        else:
            parent.symlink_to(retired, target_is_directory=True)
    elif damage == "lock":
        lock.rename(parent / "original-lock")
        lock.touch(mode=0o600)
    elif damage == "writable":
        parent.chmod(0o770)
    elif damage == "mount":
        plan["baseline"]["namespace"]["ancestry"][-1]["mount"] += 1
        digest = _digest(plan)
    else:
        locked = lock.open("rb")
        fcntl.flock(locked.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    before = tree_digest(parent)
    previous_effects = list(authority.effects)
    try:
        with pytest.raises(PolicyError, match="SERVICE_(DESTINATION|LOCK)"):
            if rollback:
                rollback_next(plan, authority, receipts, [], approved_sha256=digest)
            else:
                apply_next(plan, authority, [], approved_sha256=digest)
        assert authority.effects == previous_effects
        assert tree_digest(parent) == before
    finally:
        if locked:
            locked.close()


@pytest.mark.parametrize("damage", ["same", "ancestor", "child", "alias"])
def test_no_cross_root_overlap_is_accepted(example, saved, tmp_path, damage):
    root = Path(saved["namespace"]["parent"])
    if damage == "same":
        saved["incumbent"]["root"] = str(root)
    elif damage == "ancestor":
        saved["incumbent"]["root"] = str(root.parent)
    elif damage == "child":
        saved["incumbent"]["root"] = str(root / "child")
    else:
        identity = saved["namespace"]["ancestry"][-1]
        saved["incumbent"]["ancestry"].append({"device": identity["device"], "inode": identity["inode"]})
    with pytest.raises(PolicyError, match="SERVICE_DESTINATION_OVERLAP"):
        inspect_services(bundle(example), saved, tmp_path / "refused")
    assert not (tmp_path / "refused").exists()


@pytest.mark.parametrize("damage", ["stale-witness", "wrong-witness", "wrong-host"])
def test_stale_or_wrong_authority_refuses_effects(transaction, damage):
    plan, authority, digest = transaction
    if damage == "stale-witness":
        authority.observed = 1
    elif damage == "wrong-witness":
        authority.incumbent["runtime_sha256"] = "0" * 64
    else:
        authority.host = "other-fixture"
    with pytest.raises(PolicyError, match="SERVICE_(DESTINATION_HOST|INCUMBENT_EVIDENCE)"):
        apply_next(plan, authority, [], approved_sha256=digest)
    assert not authority.effects


def test_service_cli_refuses_malformed_private_input_before_output(tmp_path, saved, monkeypatch):
    fake_service_boundary(monkeypatch, tmp_path, saved)
    source = tmp_path / "source.json"
    source.touch(mode=0o600)
    source.write_bytes(b'{"inventory": {}, "inventory": {}}')
    output = tmp_path / "output"
    output.mkdir(mode=0o700)
    assert main(["service-release", "render", "--bundle", str(source), "--baseline", str(source),
                 "--output-dir", str(output)]) == 2
    assert list(output.iterdir()) == []


@pytest.mark.parametrize("step", range(7))
def test_unverified_transition_at_each_stage_holds_entire_owned_lineage(transaction, step):
    plan, authority, digest = transaction
    receipts = advance(plan, authority, digest, step)
    authority.proof_fail = plan["stages"][step]["action"]
    with pytest.raises(PolicyError, match="SERVICE_WRITE_UNCERTAIN"):
        apply_next(plan, authority, receipts, approved_sha256=digest)
    with pytest.raises(PolicyError, match="SERVICE_ATTEMPT_ALREADY_STARTED"):
        apply_next(plan, authority, receipts, approved_sha256=digest)
    with pytest.raises(PolicyError, match="SERVICE_ATTEMPT_HELD"):
        recover_receipts(plan, authority, approved_sha256=digest)
    assert len(authority.effects) == step + 1 and not authority.closed


def test_lost_custody_after_entry_holds_without_using_replacement_tree(transaction, monkeypatch):
    plan, authority, digest = transaction
    root = Path(plan["baseline"]["namespace"]["parent"])
    original = authority.replace

    def lose_target(*args, **kwargs):
        proof = original(*args, **kwargs)
        root.rename(root.with_name("retired-service"))
        root.mkdir(mode=0o700)
        (root / "release.lock").touch(mode=0o600)
        authority.during_read = None
        return proof

    monkeypatch.setattr(authority, "replace", lose_target)
    with pytest.raises(PolicyError, match="SERVICE_WRITE_UNCERTAIN"):
        apply_next(plan, authority, [], approved_sha256=digest)
    with pytest.raises(PolicyError, match="SERVICE_DESTINATION_DRIFT"):
        recover_receipts(plan, authority, approved_sha256=digest)
    assert [p.name for p in root.iterdir()] == ["release.lock"]
    assert authority.effects == ["recreate"] and not authority.closed


def test_service_cli_rejects_output_in_incumbent_before_any_access(example, saved, tmp_path, monkeypatch):
    fake_service_boundary(monkeypatch, tmp_path, saved)
    source, baseline = tmp_path / "bundle.json", tmp_path / "baseline.json"
    for path, data in ((source, bundle(example)), (baseline, saved)):
        path.touch(mode=0o600)
        path.write_bytes(_json(data))
    destination = Path(saved["incumbent"]["root"])
    with monkeypatch.context() as patch:
        deny_tree_access(patch, destination)
        assert main(["service-release", "render", "--bundle", str(source), "--baseline", str(baseline),
                     "--output-dir", str(destination)]) == 2


@pytest.mark.parametrize("field", ["bundle", "baseline", "approval", "output-dir", "plan", "progress", "receipt"])
@pytest.mark.parametrize("alias", ["direct", "symlink", "mount", "home"])
def test_service_cli_rejects_every_opposite_root_operand(saved, tmp_path, monkeypatch, field, alias, capsys):
    fake_service_boundary(monkeypatch, tmp_path, saved)
    forbidden = Path(saved["incumbent"]["root"])
    trusted = tmp_path / "local"
    trusted.mkdir(mode=0o700)
    suspect = forbidden / "fixture-input"
    if alias == "symlink":
        symlink = tmp_path / "alias"
        symlink.symlink_to(forbidden, target_is_directory=True)
        suspect = symlink / "fixture-input"
    elif alias == "mount":
        mount = tmp_path / "alias"
        monkeypatch.setattr(release_boundary, "_mounts", lambda: {mount})
        suspect = mount / "fixture-input"
    elif alias == "home":
        monkeypatch.setenv("HOME", str(forbidden))
        monkeypatch.chdir(tmp_path)
        suspect = "~/fixture-input"
    if field in {"bundle", "baseline", "approval", "output-dir"}:
        action = "plan"
        values = dict.fromkeys(("bundle", "baseline", "approval", "output-dir"), str(trusted))
        values["approval-sha256"] = "1" * 64
    else:
        action = "deploy"
        values = dict.fromkeys(("plan", "progress", "receipt"), str(trusted))
        values["approved-sha256"] = "1" * 64
    values[field] = str(suspect)
    with monkeypatch.context() as patch:
        deny_tree_access(patch, forbidden)
        patch.setattr(service_cli, "_read", lambda _: pytest.fail("Service input opened before boundary check"))
        args = [item for key, value in values.items() for item in ("--" + key, value)]
        assert main(["service-release", action, *args]) == 2
    if alias == "home":
        assert "RELEASE_OPERAND_OUTSIDE_WORKSPACE" in capsys.readouterr().err


@pytest.mark.parametrize("field", ["inventory", "output", "rendered", "destination", "alias",
                                    "home-inventory", "home-output", "home-rendered"])
def test_ordinary_cli_rejects_opposite_root_before_access(example, saved, tmp_path, monkeypatch, field, capsys):
    service = Path(saved["namespace"]["parent"])
    work = tmp_path / "ordinary"
    work.mkdir(mode=0o700)
    target = work / "incumbent"
    old = deepcopy(bundle(example)["inventory"])
    for name in APPS:
        old["services"][name]["upstream"].pop("bridge")
    old["nodes"]["edge"]["deploy"] = {"mode": "local", "root": str(service if field == "destination" else target)}
    inventory = save_inventory(work, old)
    rendered = work / "rendered"
    rendered.mkdir()
    alias = work / "alias"
    alias.symlink_to(service, target_is_directory=True)
    fake_boundary(monkeypatch, "ordinary", (work, target), (service, service / "installed"))
    monkeypatch.setenv("HOME", str(service))
    monkeypatch.chdir(work)
    with monkeypatch.context() as patch:
        deny_tree_access(patch, service)
        if field.removeprefix("home-") in {"inventory", "output"}:
            selected_inventory = {"inventory": service / "input", "home-inventory": "~/input"}
            selected_output = {"output": service / "render", "home-output": "~/render"}
            args = ["render", "--inventory", str(selected_inventory.get(field, inventory.path)),
                    "--output", str(selected_output.get(field, rendered))]
        else:
            selected = {"rendered": service, "alias": alias, "home-rendered": "~/rendered"}.get(field, rendered)
            args = ["apply", "--inventory", str(inventory.path), "--node", "edge", "--rendered", str(selected)]
        assert main(args) == 2
    if field.startswith("home-"):
        assert "RELEASE_OPERAND_OUTSIDE_WORKSPACE" in capsys.readouterr().err


def test_modified_candidate_refused_before_publication(transaction):
    plan, authority, _ = transaction
    plan["artifact"]["compose.yaml"] += "\nfixture drift\n"
    with pytest.raises(PolicyError, match="SERVICE_CANDIDATE_MISMATCH"):
        apply_next(plan, authority, [], approved_sha256=_digest(plan))
    assert authority.effects == []
    assert list(Path(plan["baseline"]["namespace"]["parent"]).glob("generation-*")) == []


def test_modified_staging_bytes_refused_before_effect(transaction, monkeypatch):
    from agent_homelab.service_namespace import Namespace

    plan, authority, digest = transaction
    original = Namespace.stage

    def corrupt_stage(namespace, operation, artifact):
        return original(namespace, operation, {**artifact, "compose.yaml": b"fixture tamper"})

    monkeypatch.setattr(Namespace, "stage", corrupt_stage)
    with pytest.raises(PolicyError, match="SERVICE_WRITE_UNCERTAIN"):
        apply_next(plan, authority, [], approved_sha256=digest)
    assert authority.effects == []
    assert not (Path(plan["baseline"]["namespace"]["parent"]) / "active-generation").exists()


@pytest.mark.parametrize("damage", ["bytes", "identity"])
def test_modified_retained_preimage_refused_before_rollback(tmp_path, example, saved, damage):
    operation = "1" * 32
    with hold_namespace(saved["namespace"]) as namespace:
        existing = namespace.stage(operation, {"compose.yaml": b"previous private config"})
        previous_digest = namespace.generation_digest(existing)
        with namespace.generation(existing) as tree_fd:
            identity, _ = namespace.read_generation(tree_fd)
            namespace.activate(existing, operation, expected=None, expected_sha256=previous_digest, tree_fd=tree_fd)
    saved["readback"]["tree_generation"] = existing
    saved["readback"]["tree_identity"] = identity
    saved["traefik"] = {"installed_sha256": previous_digest, "runtime": {}}
    plan = prepare(tmp_path, example, saved)
    authority, digest = FakeAuthority(plan), _digest(plan)
    receipts = advance(plan, authority, digest, 1)
    root = Path(saved["namespace"]["parent"])
    if damage == "bytes":
        (root / existing / "compose.yaml").write_bytes(b"tampered preimage")
    else:
        (root / existing).rename(root / "retired-preimage")
        with hold_namespace(saved["namespace"]) as namespace:
            assert namespace.stage(operation, {"compose.yaml": b"previous private config"}) == existing
    with pytest.raises(PolicyError, match="SERVICE_ROLLBACK_PREIMAGE_MISMATCH"):
        rollback_next(plan, authority, receipts, [], approved_sha256=digest)
    assert authority.effects == ["recreate"]


def test_unqualified_executor_is_rejected_before_opening_workspace(saved, tmp_path, monkeypatch):
    ordinary_root = Path(saved["incumbent"]["root"])
    ordinary = release_boundary.ReleaseBoundary(ordinary_root.parent, ordinary_root, os.getuid() + 1)
    service = release_boundary.ReleaseBoundary(tmp_path, Path(saved["namespace"]["parent"]), os.getuid() + 2)
    pair = release_boundary.BoundaryPair(ordinary, service)
    monkeypatch.setattr(release_boundary, "_qualified_bindings", lambda: (pair, {}))
    with monkeypatch.context() as patch:
        deny_tree_access(patch, ordinary.workspace)
        with pytest.raises(PolicyError, match="RELEASE_WRONG_EXECUTOR"):
            release_boundary.current("ordinary")


def test_qualified_executor_reuses_only_its_workspace_identity(saved, tmp_path, monkeypatch):
    uid = os.getuid()
    incumbent = Path(saved["incumbent"]["root"])
    home = tmp_path / "service-workspace"
    home.mkdir(mode=0o700)
    (home / "release.lock").touch(mode=0o600)
    expected = namespace_binding(str(home), "fixture")["ancestry"][-1]
    pair = release_boundary.BoundaryPair(
        release_boundary.ReleaseBoundary(incumbent.parent, incumbent, uid + 1),
        release_boundary.ReleaseBoundary(home, home / "installed", uid),
    )
    records = {"service": {"identity": expected}}
    monkeypatch.setattr(release_boundary, "_qualified_bindings", lambda: (pair, records))
    with monkeypatch.context() as patch:
        deny_tree_access(patch, incumbent.parent)
        assert release_boundary.current("service") is pair
        records["service"]["identity"] = {**expected, "inode": expected["inode"] + 1}
        with pytest.raises(PolicyError, match="RELEASE_WORKSPACE_DRIFT"):
            release_boundary.current("service")


def test_imported_plan_cannot_point_journal_at_incumbent(transaction, monkeypatch, tmp_path):
    plan, authority, _ = transaction
    fake_service_boundary(monkeypatch, tmp_path, plan["baseline"])
    directory = tmp_path / "state"
    forbidden = Path(plan["baseline"]["incumbent"]["root"])
    plan["transaction_directory"]["path"] = str(forbidden)
    source = directory / "plan.json"
    source.touch(mode=0o600)
    source.write_bytes(_json(plan))
    original = service_cli.run
    with monkeypatch.context() as patch:
        deny_tree_access(patch, forbidden)
        patch.setattr(service_cli, "run", lambda args: original(args, authority=authority))
        assert main(["service-release", "deploy", "--plan", str(source), "--approved-sha256", _digest(plan),
                     "--receipt", str(directory / "receipt.json")]) == 2
    assert authority.effects == []


@pytest.mark.parametrize("command", ["render", "plan", "apply"])
def test_ordinary_refuses_missing_policy_before_opening_operands(saved, monkeypatch, command, capsys):
    artifact = Path(saved["namespace"]["parent"])
    monkeypatch.setattr(release_boundary, "BINDING", Path("/etc/agent-homelab-fake-missing/release-boundary.json"))
    with monkeypatch.context() as patch:
        deny_tree_access(patch, artifact)
        args = ["--output", str(artifact)] if command == "render" else ["--rendered", str(artifact), "--node", "edge"]
        assert main([command, "--inventory", str(artifact / "fixture"), *args]) == 2
    assert "RELEASE_BOUNDARY_REQUIRED" in capsys.readouterr().err


@pytest.mark.parametrize("action", ["deploy", "rollback", "recover"])
@pytest.mark.parametrize("changed_role", ["ordinary", "service"])
def test_service_rechecks_imported_plan_against_refreshed_targets(transaction, monkeypatch, tmp_path,
                                                                  action, changed_role, capsys):
    plan, authority, digest = transaction
    baseline = plan["baseline"]
    fake_service_boundary(monkeypatch, tmp_path, baseline)
    pair = release_boundary.current("service")
    role = getattr(pair, changed_role)
    moved = replace(pair, **{changed_role: replace(role, target=role.target.with_name("other-target"))})
    bindings = iter((pair, moved))
    monkeypatch.setattr(release_boundary, "current", lambda _: next(bindings))
    directory = tmp_path / "state"
    plan_file = directory / "plan.json"
    plan_file.touch(mode=0o600)
    plan_file.write_bytes(_json(plan))
    receipt = directory / "receipt.json"
    original = service_cli.run
    monkeypatch.setattr(service_cli, "run", lambda args: original(args, authority=authority))
    args = ["--plan", str(plan_file), "--approved-sha256", digest, "--receipt", str(receipt)]
    assert main(["service-release", action, *args]) == 2
    assert "RELEASE_WRONG_DESTINATION" in capsys.readouterr().err
    assert not receipt.exists() and not authority.effects
    assert list(Path(baseline["namespace"]["parent"]).iterdir()) == [
        Path(baseline["namespace"]["parent"]) / "release.lock",
    ]


def test_byte_identical_runtime_object_is_not_the_held_generation(transaction, monkeypatch):
    plan, authority, digest = transaction
    effect, read = authority.replace, authority.read
    reported = None

    def launch_with_wrong_object(*args, **kwargs):
        nonlocal reported
        namespace = kwargs["namespace"]
        files = {path: body.encode() for path, body in plan["artifact"].items()}
        duplicate = namespace.stage("a" * 32, files)
        with namespace.generation(duplicate) as fd:
            reported, duplicate_digest = namespace.read_generation(fd)
        assert duplicate_digest == kwargs["tree_sha256"]
        return effect(*args, **kwargs)

    def attest(*, tree_fd=None):
        observed = read(tree_fd=tree_fd)
        if tree_fd is not None:
            assert reported != observed.tree_identity
            return replace(observed, tree_identity=reported)
        return observed

    monkeypatch.setattr(authority, "replace", launch_with_wrong_object)
    monkeypatch.setattr(authority, "read", attest)
    with pytest.raises(PolicyError, match="SERVICE_WRITE_UNCERTAIN"):
        apply_next(plan, authority, [], approved_sha256=digest)
    with pytest.raises(PolicyError, match="SERVICE_ATTEMPT_HELD"):
        recover_receipts(plan, authority, approved_sha256=digest)
    assert authority.effects == ["recreate"]
