import json
import os
import stat
from copy import deepcopy
from dataclasses import replace
from ipaddress import IPv4Address, ip_network
from pathlib import Path

import pytest
import yaml

from agent_homelab import tunnel_edge
from agent_homelab.cli import main
from agent_homelab.model import InventoryError, load_inventory
from agent_homelab.serve_grant import CandidateError
from agent_homelab.serve_plan import (
    ServeState,
    ServeWriteProof,
    apply_serve,
    inspect_serve,
    prepare_serve,
    rollback_serve,
)
from agent_homelab.tailscale_policy import PolicyError, _json, _private_write, _sha

HOST = "node.example.net"
ADDRESS = "192.0.2.22"
SERVICES = ("browser", "capture", "model")
POLICY = b'{\n // unrelated access\n "grants": [{"src":["*"],"dst":["192.0.2.50/32"],"ip":["tcp:443"]}],\n}\n'


@pytest.fixture
def example(monkeypatch):
    monkeypatch.setattr("agent_homelab.serve_plan._TAILNET_DNS_SUFFIX", ".example.net")
    monkeypatch.setattr("agent_homelab.serve_plan._TAILNET_NETWORKS", (ip_network("192.0.2.0/24"),))
    data = yaml.safe_load((Path(__file__).parent / "fixtures" / "tunnel.yaml").read_text())
    node = data["nodes"]["edge"]["edge"]
    node["entrypoints"].pop("apps")
    for index, name in enumerate(SERVICES):
        node["entrypoints"][name] = {"port": 9100 + index, "health_probe": False}
    data["services"] = {
        name: {
            "upstream": {
                "node": "edge", "scheme": "http", "host": "127.0.0.1", "port": 9400 + index,
                "port_source": "synthetic application", "bridge": {"port": 9500 + index, "terminal_service": name},
            },
            "public": {"enabled": True, "hostname": f"{name}.example.net", "aliases": [HOST],
                       "edge_node": "edge", "entrypoint": name},
        }
        for index, name in enumerate(SERVICES)
    }
    viewer = deepcopy(data["services"]["browser"]["upstream"])
    viewer.update(port=9410, bridge={"port": 9510, "terminal_service": "browser"})
    data["services"]["browser"]["path_routes"] = [
        {"name": "viewer", "path_prefix": "/viewer", "upstream": viewer}
    ]
    data["tailscale_serve_plan"] = {
        "node": "edge", "hostname": HOST, "addresses": [ADDRESS], "services": list(SERVICES),
        "port_range": [10442, 10446], "occupied_ports": [10442],
    }
    return data


def inventory(root, data):
    path = root / "inventory.yaml"
    path.write_text(yaml.safe_dump(data))
    return load_inventory(path)


def approval(inv):
    return {"scope": "option-a", "account": "operator@example.invalid",
            "listener_sha256": _sha(_json(inspect_serve(inv)))}


def baseline():
    return ServeState({}, _sha(_json({})), HOST, (ADDRESS,), "fixture-generation-0")


def test_offline_cli_compiles_exact_serve_and_policy_candidate(example, tmp_path, monkeypatch):
    def provider_forbidden(*args, **kwargs):
        pytest.fail("offline preparation tried to use the provider")

    monkeypatch.setattr("agent_homelab.tailscale_policy.PolicyClient", provider_forbidden)
    inv = inventory(tmp_path, example)
    evidence = tmp_path / "evidence.json"
    assert main(["tailscale-policy", "inspect-serve", "--inventory", str(inv.path), "--output", str(evidence)]) == 0
    approved = {
        "scope": "option-a", "account": "operator@example.invalid", "listener_sha256": _sha(evidence.read_bytes()),
    }
    files = {
        "approval": approved,
        "state": {"configuration": {}, "etag": baseline().etag, "hostname": HOST, "addresses": [ADDRESS],
                  "generation": baseline().generation},
    }
    for name, payload in files.items():
        _private_write(tmp_path / f"{name}.json", _json(payload))
    for name in ("snapshot", "out"):
        (tmp_path / name).mkdir(mode=0o700)
    _private_write(tmp_path / "snapshot" / "policy.hujson", POLICY)
    _private_write(tmp_path / "snapshot" / "manifest.json", _json({
        "version": 1, "authority": "console", "etag": '"fixture"', "sha256": _sha(POLICY),
    }))
    assert main([
        "tailscale-policy", "prepare-serve", "--inventory", str(inv.path),
        "--approval", str(tmp_path / "approval.json"), "--approval-sha256", _sha(_json(approved)),
        "--serve-snapshot", str(tmp_path / "state.json"), "--snapshot", str(tmp_path / "snapshot"),
        "--output-dir", str(tmp_path / "out"),
    ]) == 0
    output = tmp_path / "out"
    serve = json.loads((output / "serve.json").read_bytes())
    assert set(serve) == {"TCP", "Web"}
    assert serve["TCP"] == {str(port): {"HTTPS": True} for port in range(10443, 10446)}
    for index, web in enumerate(serve["Web"].values()):
        assert web == {"Handlers": {"/": {"Proxy": f"http://127.0.0.1:{9100 + index}"}}}
    text = (output / "candidate.hujson").read_text()
    assert '// unrelated access' in text
    assert '"dst":["192.0.2.22/32"],"ip":["tcp:10443","tcp:10444","tcp:10445"]' in text
    assert json.loads((output / "rollback.json").read_bytes()) == {}
    assert json.loads((output / "plan.json").read_bytes())["baseline_serve_generation"] == baseline().generation


def test_funnel_and_extra_serve_hold(example, tmp_path):
    inv = inventory(tmp_path, example)
    for configuration, error in (
        ({"AllowFunnel": {f"{HOST}:443": True}}, "SERVE_FUNNEL_PRESENT"),
        ({"Web": {f"{HOST}:443": {"Handlers": {"/": {"Text": "extra"}}}}}, "SERVE_EXISTING_CONFIGURATION_HELD"),
    ):
        with pytest.raises(PolicyError, match=error):
            prepare_serve(
                inv, approval(inv), replace(baseline(), configuration=configuration), POLICY, '"fixture"',
                state_dir=tmp_path,
            )


def test_refuses_shared_service_and_unapproved_backend(example, tmp_path):
    approved = approval(inventory(tmp_path, example))
    example["services"]["browser"]["upstream"]["port"] = 9490
    with pytest.raises(PolicyError, match="SERVE_APPROVAL_SCOPE_MISMATCH"):
        prepare_serve(inventory(tmp_path, example), approved, baseline(), POLICY, '"fixture"', state_dir=tmp_path)
    upstream = example["services"]["browser"]["upstream"]
    upstream.update(host="192.0.2.31")
    del upstream["bridge"]
    with pytest.raises(PolicyError, match="SERVE_BACKEND_UNQUALIFIED"):
        inspect_serve(inventory(tmp_path, example))
    upstream.update(host="127.0.0.1", bridge={"port": 9500, "terminal_service": "browser"})
    extra = deepcopy(example["services"]["model"])
    extra["public"].update(hostname="other.example.net", aliases=[])
    example["services"]["extra"] = extra
    with pytest.raises(PolicyError, match="SERVE_SHARED_OR_AMBIGUOUS_ORIGIN"):
        inspect_serve(inventory(tmp_path, example))


def test_holds_policy_that_can_already_allow_the_target_port(example, tmp_path):
    inv = inventory(tmp_path, example)
    broad = b'{"grants":[{"src":["*"],"dst":["*"],"ip":["tcp:10443"]}]}'
    with pytest.raises(CandidateError, match="existing_access_unresolved"):
        prepare_serve(inv, approval(inv), baseline(), broad, '"fixture"', state_dir=tmp_path)


def test_renderer_safety_gate_blocks_offline_command(example, tmp_path, monkeypatch, capsys):
    from agent_homelab import tunnel_edge

    original = tunnel_edge.dynamic_config

    def unsafe(*args):
        document = original(*args)
        document["http"]["routers"]["browser-public"]["middlewares"] = ["authelia-forward-auth"]
        return document

    monkeypatch.setattr(tunnel_edge, "dynamic_config", unsafe)
    inv = inventory(tmp_path, example)
    output = tmp_path / "evidence.json"
    assert main(["tailscale-policy", "inspect-serve", "--inventory", str(inv.path), "--output", str(output)]) == 2
    assert "SERVE_RENDER_UNSAFE" in capsys.readouterr().err
    assert not output.exists()


def test_refuses_opaque_terminal_and_ambiguous_path_precedence(example, tmp_path):
    browser = example["services"]["browser"]
    bridge = browser["upstream"]["bridge"]
    bridge["requires_unit"] = "synthetic-relay.service"
    with pytest.raises(PolicyError, match="SERVE_TERMINAL_UNQUALIFIED"):
        inspect_serve(inventory(tmp_path, example))
    del bridge["requires_unit"]
    del bridge["terminal_service"]
    with pytest.raises(PolicyError, match="SERVE_TERMINAL_UNQUALIFIED"):
        inspect_serve(inventory(tmp_path, example))
    bridge["terminal_service"] = "browser"
    shadow = deepcopy(browser["path_routes"][0])
    shadow.update(name="shadow", path_prefix="/view")
    browser["path_routes"].append(shadow)
    with pytest.raises(PolicyError, match="SERVE_AMBIGUOUS_ROUTE_PRECEDENCE"):
        inspect_serve(inventory(tmp_path, example))


class FakeTransport:
    def __init__(self, state=None, *, failure=None):
        self.state = state or baseline()
        self.writes = []
        self.failure = failure
        self.generation_count = 0

    def read(self):
        return self.state

    def replace(self, configuration, *, if_match, if_generation, operation_id):
        assert if_match == self.state.etag
        assert if_generation == self.state.generation
        self.writes.append((configuration, if_match))
        if self.failure == "before-write":
            raise OSError("synthetic reply lost before state changed")
        self.generation_count += 1
        current = replace(self.state, configuration=configuration, etag=_sha(_json(configuration)),
                          generation=f"fixture-generation-{self.generation_count}")
        self.state = current
        if self.failure == "malformed-readback":
            self.state = replace(current, etag=None)
        if self.failure == "unrelated-readback":
            self.state = replace(current, generation="another-write")
        if self.failure == "missing-proof":
            return None
        return ServeWriteProof(operation_id, current.etag, current.generation)


@pytest.fixture
def transaction(example, tmp_path):
    inv = inventory(tmp_path, example)
    journal = tmp_path / "journal"
    journal.mkdir(mode=0o700)
    plan, candidate = prepare_serve(inv, approval(inv), baseline(), POLICY, '"fixture"', state_dir=journal)
    keys = {"approved_sha256": _sha(_json(plan)), "installed_policy": candidate,
            "installed_rendered_sha256": plan["evidence"]["rendered_sha256"]}
    return plan, keys


def test_exact_apply_unchanged_repeat_and_rollback(transaction):
    plan, keys = transaction
    transport = FakeTransport()
    receipt = apply_serve(plan, transport, **keys)
    assert transport.state.configuration == plan["evidence"]["serve"]
    assert apply_serve(plan, transport, prior_receipt=receipt, **keys) == receipt
    assert len(transport.writes) == 1
    rollback_serve(plan, receipt, transport, approved_sha256=keys["approved_sha256"])
    assert transport.state.configuration == {}
    assert [etag for _, etag in transport.writes] == [baseline().etag, receipt["applied_etag"]]
    with pytest.raises(PolicyError, match="SERVE_ATTEMPT_HELD"):
        rollback_serve(plan, receipt, transport, approved_sha256=keys["approved_sha256"])
    assert len(transport.writes) == 2


@pytest.mark.parametrize("failure", ["before-write", "missing-proof", "malformed-readback", "unrelated-readback"])
def test_uncertain_apply_does_not_replay_after_restart(transaction, failure):
    plan, keys = transaction
    transport = FakeTransport(failure=failure)
    with pytest.raises(PolicyError, match="SERVE_WRITE_UNCERTAIN"):
        apply_serve(plan, transport, **keys)
    assert len(transport.writes) == 1
    # Even an identical original configuration and version cannot authorize a retry.
    restarted = FakeTransport()
    with pytest.raises(PolicyError, match="SERVE_ATTEMPT_HELD"):
        apply_serve(plan, restarted, **keys)
    assert not restarted.writes


def test_content_etag_cannot_prove_apply_or_rollback_lineage(transaction):
    plan, keys = transaction
    stale = FakeTransport(replace(baseline(), generation="intervening-restore"))
    with pytest.raises(PolicyError, match="SERVE_PLAN_STALE"):
        apply_serve(plan, stale, **keys)
    assert not stale.writes
    content_only = FakeTransport(replace(baseline(), generation=baseline().etag))
    with pytest.raises(PolicyError, match="SERVE_VERSION_REQUIRED"):
        apply_serve(plan, content_only, **keys)
    assert not content_only.writes
    wrong_node = FakeTransport(replace(baseline(), hostname="other.example.net"))
    with pytest.raises(PolicyError, match="SERVE_NODE_DRIFT"):
        apply_serve(plan, wrong_node, **keys)
    assert not wrong_node.writes
    transport = FakeTransport()
    receipt = apply_serve(plan, transport, **keys)
    transport.state = replace(transport.state, generation="identical-publication-by-another-operation")
    with pytest.raises(PolicyError, match="SERVE_ROLLBACK_STALE"):
        rollback_serve(plan, receipt, transport, approved_sha256=keys["approved_sha256"])
    assert len(transport.writes) == 1


def test_uncertain_rollback_never_replays(transaction):
    plan, keys = transaction
    transport = FakeTransport()
    receipt = apply_serve(plan, transport, **keys)
    transport.failure = "before-write"
    with pytest.raises(PolicyError, match="SERVE_WRITE_UNCERTAIN"):
        rollback_serve(plan, receipt, transport, approved_sha256=keys["approved_sha256"])
    restarted = FakeTransport(transport.state)
    with pytest.raises(PolicyError, match="SERVE_ATTEMPT_HELD"):
        rollback_serve(plan, receipt, restarted, approved_sha256=keys["approved_sha256"])
    assert len(transport.writes) == 2
    assert not restarted.writes


def test_refuses_rendered_proxy_named_as_terminal(example, tmp_path):
    browser = example["services"]["browser"]
    viewer = browser["path_routes"][0]["upstream"]
    viewer["port"] = example["nodes"]["edge"]["edge"]["entrypoints"]["capture"]["port"]
    with pytest.raises(PolicyError, match="SERVE_TERMINAL_UNQUALIFIED"):
        inspect_serve(inventory(tmp_path, example))
    viewer["port"] = example["services"]["capture"]["upstream"]["port"]
    with pytest.raises(PolicyError, match="SERVE_TERMINAL_UNQUALIFIED"):
        inspect_serve(inventory(tmp_path, example))


@pytest.mark.parametrize("host", ["localhost", "relay.example.net"])
def test_serve_inventory_refuses_hostname_upstream(example, tmp_path, host):
    example["services"]["private"] = {
        "upstream": {"node": "edge", "scheme": "http", "host": host, "port": 9410,
                     "port_source": "synthetic private application"},
    }
    with pytest.raises(InventoryError, match=r"services\.private\.upstream\.host: .*literal IP"):
        inventory(tmp_path, example)


SECOND_LOOPBACK_HOST = str(IPv4Address("127.0.0.1") + 1)


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "::ffff:0.0.0.0", SECOND_LOOPBACK_HOST])
def test_serve_inventory_requires_specific_upstream(example, tmp_path, host):
    example["services"]["private"] = {
        "upstream": {"node": "edge", "scheme": "http", "host": host, "port": 9411,
                     "port_source": "synthetic private application"},
    }
    if host == SECOND_LOOPBACK_HOST:
        assert inspect_serve(inventory(tmp_path, example))["routes"]
    else:
        with pytest.raises(InventoryError, match=r"services\.private\.upstream\.host: .*unspecified IP"):
            inventory(tmp_path, example)


@pytest.mark.parametrize("host", [
    "127.0.0.1", str(IPv4Address("127.0.0.1") + 1), "::1", "[0:0:0:0:0:0:0:1]",
    "::ffff:127.0.0.1", "[::FFFF:7f00:2]",
])
def test_serve_terminal_loopback_ownership_is_per_port(example, tmp_path, host):
    viewer = example["services"]["browser"]["path_routes"][0]["upstream"]
    competing = {"node": "edge", "scheme": "http", "host": host, "port": viewer["port"],
                 "port_source": "synthetic private application"}
    example["services"]["private"] = {"upstream": competing}
    with pytest.raises(PolicyError, match="SERVE_TERMINAL_UNQUALIFIED"):
        inspect_serve(inventory(tmp_path, example))
    competing["port"] += 1
    assert inspect_serve(inventory(tmp_path, example))["routes"]


def test_serve_terminal_refuses_second_loopback_claim_within_service(example, tmp_path):
    browser = example["services"]["browser"]
    browser["path_routes"][0]["upstream"]["port"] = browser["upstream"]["port"]
    with pytest.raises(PolicyError, match="SERVE_TERMINAL_UNQUALIFIED"):
        inspect_serve(inventory(tmp_path, example))


def test_tunnel_requires_a_health_entrypoint(example, tmp_path):
    entrypoints = example["nodes"]["edge"]["edge"]["entrypoints"]
    for settings in entrypoints.values():
        settings["health_probe"] = False
    with pytest.raises(InventoryError, match="at least one entrypoint must retain the tunnel health probe"):
        inventory(tmp_path, example)
    entrypoints["health"] = {"port": 9103}
    inv = inventory(tmp_path, example)
    router = tunnel_edge.dynamic_config(inv.data, "edge")["http"]["routers"]["agent-homelab-health"]
    assert router["entryPoints"] == ["health"]
    assert router["service"] == "ping@internal"
    assert inspect_serve(inv)["routes"]


def test_directory_drift_during_preflight_refuses_effect(transaction, tmp_path):
    plan, keys = transaction
    journal = tmp_path / "journal"
    moved = tmp_path / "reviewed-journal"

    class MovedOnRead(FakeTransport):
        def read(self):
            journal.rename(moved)
            journal.mkdir(mode=0o700)
            return super().read()

    transport = MovedOnRead()
    with pytest.raises(PolicyError, match="SERVE_ATTEMPT_DIRECTORY_DRIFT"):
        apply_serve(plan, transport, **keys)
    assert not transport.writes
    assert list(journal.iterdir()) == list(moved.iterdir()) == []


def test_directory_drift_after_write_retains_original_hold(transaction, tmp_path):
    plan, keys = transaction
    journal = tmp_path / "journal"
    moved = tmp_path / "reviewed-journal"

    class MovedOnWrite(FakeTransport):
        def replace(self, configuration, **kwargs):
            proof = super().replace(configuration, **kwargs)
            journal.rename(moved)
            journal.mkdir(mode=0o700)
            return proof

    transport = MovedOnWrite()
    with pytest.raises(PolicyError, match="SERVE_WRITE_UNCERTAIN"):
        apply_serve(plan, transport, **keys)
    assert len(transport.writes) == 1
    assert len(list(moved.glob("*.attempt.json"))) == 1
    assert not list(journal.iterdir())


def test_readable_receipt_after_failed_directory_sync_cannot_rollback(transaction, tmp_path, monkeypatch):
    plan, keys = transaction
    journal = tmp_path / "journal"
    original_sync = os.fsync

    def fail_receipt_sync(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode) and list(journal.glob("*.receipt.json")):
            raise OSError("synthetic receipt directory sync failure")
        original_sync(fd)

    monkeypatch.setattr(os, "fsync", fail_receipt_sync)
    transport = FakeTransport()
    with pytest.raises(PolicyError, match="SERVE_WRITE_UNCERTAIN"):
        apply_serve(plan, transport, **keys)
    visible = json.loads(next(journal.glob("*.receipt.json")).read_text())
    assert "receipt_key" not in visible
    with pytest.raises(PolicyError, match="SERVE_ATTEMPT_HELD"):
        apply_serve(plan, transport, **keys)
    with pytest.raises(PolicyError, match="SERVE_ATTEMPT_HELD"):
        rollback_serve(plan, {**visible, "receipt_key": "unknown"}, transport,
                       approved_sha256=keys["approved_sha256"])
    assert len(transport.writes) == 1
