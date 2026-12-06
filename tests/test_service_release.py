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

from agent_homelab import tunnel_edge
from agent_homelab.cli import main
from agent_homelab.deploy import apply_plan, build_plan
from agent_homelab.model import InventoryError, load_inventory
from agent_homelab.render import render_inventory, tree_digest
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
    return load_inventory(path)


@pytest.fixture
def example(monkeypatch):
    monkeypatch.setattr("agent_homelab.service_release._TAILNET_NETWORKS", (ip_network("192.0.2.0/24"),))
    data = yaml.safe_load((Path(__file__).parent / "fixtures" / "tunnel.yaml").read_text())
    data["nodes"]["edge"]["deploy"] = {"root": "/var/lib/agent-homelab/deploy", "mode": "local"}
    data["tailnet_services"] = {"node": "edge"}
    for i, name in enumerate(APPS):
        data["services"][name] = {
            "upstream": {"node": "edge", "scheme": "http", "host": "127.0.0.1",
                         "port": 9200 + i, "port_source": "synthetic application", "bridge": {"port": 9300 + i}},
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
def saved(example, tmp_path):
    old = deepcopy(example)
    del old["tailnet_services"]
    for app in APPS:
        del old["services"][app]["upstream"]["bridge"]
    inventory = save_inventory(tmp_path, old)
    old_render = tmp_path / "incumbent"
    render_inventory(inventory, old_render)
    old_runtime = tunnel_edge.dynamic_config(old, "edge")
    for router in old_runtime["http"]["routers"].values():
        router["status"] = "enabled"
    static = tunnel_edge.static_config(old["nodes"]["edge"])
    return {
        "tailnet": "tailnet-owner",
        "readback": {"generation": "generation-0", "policy_etag": '"policy-0"', "instance": "traefik-0"},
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
        "traefik": {
            "installed_sha256": tree_digest(old_render / "nodes" / "edge"),
            "runtime": {**old_runtime, "entrypoints": static["entryPoints"],
                        "tcp": {"routers": {}}, "udp": {"routers": {}}},
        },
    }


def approved(inv, saved, tmp_path):
    evidence = inspect_services(inv, saved, tmp_path / "reviewed-render")
    return {"account": ACCOUNT, "devices": [DEVICE], "actor": "release-actor", "authority_sha256": "a" * 64,
            "evidence_sha256": _digest(evidence), "baseline_sha256": _digest(saved)}


def prepare(tmp_path, example, saved):
    inv = save_inventory(tmp_path, example)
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

    @contextmanager
    def exclusive(self, binding):
        assert binding == self.plan["binding"]
        if self.closed:
            raise PolicyError("FAKE_AUTHORITY_CLOSED")
        yield self

    def proof(self):
        return self.fence

    def read(self):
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

    def replace(self, action, before, desired, *, operation_id, fence):
        if self.drift_in_grant_write and action == "grants":
            # The policy ETag and generation are unchanged. Inject a second host
            # after the caller's final good read, at the fake effect boundary.
            self.observation.state["control"]["services"]["svc:ollama"]["hosts"]["other-host"] = "serving"
        if self.observation != before or fence != self.fence:
            raise PolicyError("FAKE_CONDITIONAL_WRITE_REFUSED")
        self.effects.append(action)
        self.confirmed_writes += 1
        n = self.confirmed_writes
        version = before.policy_etag if before.state["policy"] == desired["policy"] else f'"policy-{n}"'
        instance = f"traefik-{n}" if action.endswith("recreate") else before.instance
        self.observation = Observation(deepcopy(desired), f"generation-{n}", version, instance)
        if action == self.drift_after:
            self.observation.state["windows"]["node_handlers"] = {}
        prior = before.generation if action != self.proof_fail else "incorrect-preimage"
        return WriteProof(operation_id, prior, self.observation.generation, version)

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


def test_narrow_render_preserves_health_default_attachments_and_incumbent_ingress(example, saved, tmp_path):
    plan = prepare(tmp_path, example, saved)
    runtime = plan["stages"][0]["state"]["traefik"]["runtime"]
    incumbent = saved["traefik"]["runtime"]
    assert runtime["http"]["routers"]["agent-homelab-health"] == incumbent["http"]["routers"]["agent-homelab-health"]
    for name, router in incumbent["http"]["routers"].items():
        assert runtime["http"]["routers"][name] == router
    ports = tunnel_edge.private_ports(example, "edge")
    assert set(ports) == {"tailnet-screenshot-to-code", "tailnet-ollama"}
    paths = tmp_path / "state" / "render" / "nodes" / "edge"
    static = yaml.safe_load((paths / "traefik" / "traefik.yaml").read_text())["entryPoints"]
    assert all(static[name]["asDefault"] is False for name in ports)
    assert all(static[name]["asDefault"] is True for name in incumbent["entrypoints"])
    for name, port in ports.items():
        assert runtime["entrypoints"][name]["published"] == f"127.0.0.1:{port}:{port}"
        assert all(router["entryPoints"] == [name] and "Host(" in router["rule"] and "Method(" in router["rule"]
                   for router in runtime["http"]["routers"].values() if name in router["entryPoints"])
    ws = runtime["http"]["routers"]["tailnet-screenshot-to-code-10"]["rule"]
    assert f'Header(`Origin`, `https://screenshot-to-code.{FAKE_DNS_SUFFIX}`)' in ws
    assert 'Path(`/generate-code`)' in ws and '(?i)^websocket$' in ws
    assert 'PathPrefix(`/assets/`)' in runtime["http"]["routers"]["tailnet-screenshot-to-code-20"]["rule"]
    assert set(plan["evidence"]["routes"]) == set(APPS)
    assert '"src":["192.0.2.11/32"],"dst":["svc:ollama","svc:screenshot-to-code"],"ip":["tcp:443"]' in (
        plan["stages"][-1]["state"]["policy"]
    )
    assert plan["stages"][-1]["state"]["windows"]["node_handlers"] == saved["windows"]["node_handlers"]


@pytest.mark.parametrize("change", ["missing", "duplicate_port", "opaque", "unsafe_path", "browser"])
def test_schema_and_semantics_refuse_extra_or_unsafe_bindings(example, tmp_path, change):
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
    with pytest.raises(InventoryError):
        save_inventory(tmp_path, example)


@pytest.mark.parametrize("change", ["health", "implicit", "wrong_host", "occupied_service", "no_tag", "old_client",
                                    "auto_service", "auto_tag", "auto_global", "broad", "funnel"])
def test_prepare_holds_on_unqualified_baseline(example, saved, tmp_path, change):
    if change == "health":
        del saved["traefik"]["runtime"]["http"]["routers"]["agent-homelab-health"]
    elif change == "implicit":
        saved["traefik"]["runtime"]["tcp"]["routers"]["unknown"] = {"entryPoints": []}
    elif change == "wrong_host":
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


def test_offline_cli_renders_and_freezes_approved_plan(example, saved, tmp_path, monkeypatch):
    from agent_homelab import tailscale_policy
    monkeypatch.setattr(tailscale_policy, "PolicyClient", lambda *_: pytest.fail("live client constructed"))
    inv = save_inventory(tmp_path, example)
    baseline_file, approval_file = tmp_path / "baseline.json", tmp_path / "approval.json"
    for path in (baseline_file, approval_file):
        path.touch(mode=0o600)
    baseline_file.write_bytes(_json(saved))
    for kind in ("inspect", "prepare"):
        (tmp_path / kind).mkdir(mode=0o700)
    args = ["--inventory", str(inv.path), "--baseline", str(baseline_file)]
    assert main(["tailscale-policy", "inspect-services", *args, "--output-dir", str(tmp_path / "inspect")]) == 0
    evidence = (tmp_path / "inspect" / "evidence.json").read_bytes()
    approval_file.write_bytes(_json({
        "account": ACCOUNT, "devices": [DEVICE], "actor": "release-actor", "authority_sha256": "a" * 64,
        "evidence_sha256": _sha(evidence), "baseline_sha256": _digest(saved),
    }))
    assert main(["tailscale-policy", "prepare-services", *args, "--approval", str(approval_file),
                 "--approval-sha256", _sha(approval_file.read_bytes()), "--output-dir", str(tmp_path / "prepare")]) == 0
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


@pytest.mark.parametrize("kind", ["routers", "services"])
def test_non_health_incumbent_mismatch_cannot_prepare_recreation(example, saved, tmp_path, kind):
    graph = saved["traefik"]["runtime"]["http"][kind]
    name = next(name for name in graph if name != "agent-homelab-health")
    graph[name]["drift"] = "changed"
    inv = save_inventory(tmp_path, example)
    with pytest.raises(PolicyError, match="SERVICE_INCUMBENT_GRAPH_DRIFT"):
        inspect_services(inv, saved, tmp_path / "drifted-render")


def test_changed_rendered_incumbent_cannot_prepare_recreation(example, saved, tmp_path, monkeypatch):
    def render_with_changed_incumbent(inventory, directory):
        render_inventory(inventory, directory)
        path = directory / "nodes" / "edge" / "traefik" / "dynamic" / "services.yaml"
        document = yaml.safe_load(path.read_text())
        document["http"]["services"]["authelia"]["loadBalancer"]["servers"][0]["url"] = "http://wrong.example.net"
        path.write_text(yaml.safe_dump(document))

    monkeypatch.setattr("agent_homelab.service_release.render_inventory", render_with_changed_incumbent)
    with pytest.raises(PolicyError, match="SERVICE_INCUMBENT_GRAPH_DRIFT"):
        inspect_services(save_inventory(tmp_path, example), saved, tmp_path / "changed-render")


@pytest.mark.parametrize("relative", ["authelia/access_control.yml", "cloudflared/ingress.yml"])
def test_unrelated_file_drift_blocks_before_recreation(example, saved, tmp_path, monkeypatch, relative):
    def render_with_drift(inventory, directory):
        render_inventory(inventory, directory)
        if "tailnet_services" in inventory.data:
            path = directory / "nodes" / "edge" / relative
            document = yaml.safe_load(path.read_text())
            if relative.startswith("authelia"):
                row = next(row for row in document["access_control"]["rules"] if row["domain"].endswith(".example.net"))
                row["policy"] = "two_factor" if row["policy"] == "bypass" else "bypass"
            else:
                document["ingress"][-1]["service"] = "http_status:418"
            path.write_text(yaml.safe_dump(document))

    monkeypatch.setattr("agent_homelab.service_release.render_inventory", render_with_drift)
    with pytest.raises(PolicyError, match="SERVICE_INCUMBENT_TREE_DRIFT"):
        inspect_services(save_inventory(tmp_path, example), saved, tmp_path / "unrelated-drift")


def test_ordinary_apply_refuses_service_tree_and_keeps_incumbent_path(example, tmp_path):
    destination = tmp_path / "deploy"
    example["nodes"]["edge"]["deploy"]["root"] = str(destination)
    selected = save_inventory(tmp_path, example)
    selected_render = tmp_path / "selected"
    render_inventory(selected, selected_render)
    old = deepcopy(example)
    del old["tailnet_services"]
    for app in APPS:
        del old["services"][app]["upstream"]["bridge"]
    incumbent = save_inventory(tmp_path, old)
    selected_plan = build_plan(incumbent, selected_render, "edge")
    for inventory in (selected, incumbent):
        with pytest.raises(InventoryError, match="requires the guarded release plan"):
            apply_plan(inventory, selected_plan)
    assert not destination.exists()
    old_render = tmp_path / "incumbent"
    render_inventory(incumbent, old_render)
    apply_plan(incumbent, build_plan(incumbent, old_render, "edge"))
    assert tree_digest(destination) == tree_digest(old_render / "nodes" / "edge")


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
        [sys.executable, "-c", "import sys; from agent_homelab.tailscale_policy import _private_read;"
         " _private_read(sys.argv[1])", str(fifo)], capture_output=True, text=True, timeout=5, check=False,
    )
    assert result.returncode != 0 and "PRIVATE_FILE_UNSAFE" in result.stderr


def test_stale_rollback_refuses_a_new_equivalent_observation(transaction):
    plan, authority, digest = transaction
    receipts = advance(plan, authority, digest, 1)
    authority.observation = replace(authority.observation, generation="intervening")
    with pytest.raises(PolicyError, match="SERVICE_READBACK_DRIFT"):
        rollback_next(plan, authority, receipts, [], approved_sha256=digest)
    assert authority.effects == ["recreate"]
