import json
from copy import deepcopy
from dataclasses import replace
from ipaddress import ip_network
from pathlib import Path

import pytest
import yaml

from agent_homelab.cli import main
from agent_homelab.model import load_inventory
from agent_homelab.serve_grant import CandidateError
from agent_homelab.serve_plan import ServeState, apply_serve, inspect_serve, prepare_serve, rollback_serve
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
                "port_source": "synthetic application", "bridge": {"port": 9500 + index},
            },
            "public": {"enabled": True, "hostname": f"{name}.example.net", "aliases": [HOST],
                       "edge_node": "edge", "entrypoint": name},
        }
        for index, name in enumerate(SERVICES)
    }
    viewer = deepcopy(data["services"]["browser"]["upstream"])
    viewer.update(port=9410, bridge={"port": 9510})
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
    return ServeState({}, "a" * 64, HOST, (ADDRESS,))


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
        "state": {"configuration": {}, "etag": baseline().etag, "hostname": HOST, "addresses": [ADDRESS]},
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


def test_funnel_and_extra_serve_hold(example, tmp_path):
    inv = inventory(tmp_path, example)
    for configuration, error in (
        ({"AllowFunnel": {f"{HOST}:443": True}}, "SERVE_FUNNEL_PRESENT"),
        ({"Web": {f"{HOST}:443": {"Handlers": {"/": {"Text": "extra"}}}}}, "SERVE_EXISTING_CONFIGURATION_HELD"),
    ):
        with pytest.raises(PolicyError, match=error):
            prepare_serve(inv, approval(inv), replace(baseline(), configuration=configuration), POLICY, '"fixture"')


def test_refuses_shared_service_and_unapproved_backend(example, tmp_path):
    approved = approval(inventory(tmp_path, example))
    example["services"]["browser"]["upstream"]["port"] = 9490
    with pytest.raises(PolicyError, match="SERVE_APPROVAL_SCOPE_MISMATCH"):
        prepare_serve(inventory(tmp_path, example), approved, baseline(), POLICY, '"fixture"')
    upstream = example["services"]["browser"]["upstream"]
    upstream.update(host="192.0.2.31")
    del upstream["bridge"]
    with pytest.raises(PolicyError, match="SERVE_BACKEND_UNQUALIFIED"):
        inspect_serve(inventory(tmp_path, example))
    upstream.update(host="127.0.0.1", bridge={"port": 9500})
    extra = deepcopy(example["services"]["model"])
    extra["public"].update(hostname="other.example.net", aliases=[])
    example["services"]["extra"] = extra
    with pytest.raises(PolicyError, match="SERVE_SHARED_OR_AMBIGUOUS_ORIGIN"):
        inspect_serve(inventory(tmp_path, example))


def test_holds_policy_that_can_already_allow_the_target_port(example, tmp_path):
    inv = inventory(tmp_path, example)
    broad = b'{"grants":[{"src":["*"],"dst":["*"],"ip":["tcp:10443"]}]}'
    with pytest.raises(CandidateError, match="existing_access_unresolved"):
        prepare_serve(inv, approval(inv), baseline(), broad, '"fixture"')


class FakeTransport:
    def __init__(self, state=None):
        self.state = state or baseline()
        self.writes = []
        self.lose_reply = False

    def read(self):
        return self.state

    def replace(self, configuration, *, if_match):
        assert if_match == self.state.etag
        self.writes.append((configuration, if_match))
        self.state = replace(self.state, configuration=configuration, etag=str(len(self.writes)) * 64)
        if self.lose_reply:
            raise OSError("synthetic reply lost")


def test_exact_apply_and_rollback(example, tmp_path):
    inv = inventory(tmp_path, example)
    plan, candidate = prepare_serve(inv, approval(inv), baseline(), POLICY, '"fixture"')
    transport = FakeTransport()
    digest = _sha(_json(plan))
    receipt = apply_serve(plan, transport, approved_sha256=digest, installed_policy=candidate,
                          installed_rendered_sha256=plan["evidence"]["rendered_sha256"])
    assert transport.state.configuration == plan["evidence"]["serve"]
    rollback_serve(plan, receipt, transport, approved_sha256=digest)
    assert transport.state.configuration == {}
    assert [etag for _, etag in transport.writes] == [baseline().etag, receipt["applied_etag"]]


def test_stale_or_uncertain_configuration_has_no_retry(example, tmp_path):
    inv = inventory(tmp_path, example)
    plan, candidate = prepare_serve(inv, approval(inv), baseline(), POLICY, '"fixture"')
    arguments = {"approved_sha256": _sha(_json(plan)), "installed_policy": candidate,
                 "installed_rendered_sha256": plan["evidence"]["rendered_sha256"]}
    changed = FakeTransport(replace(baseline(), etag="f" * 64))
    with pytest.raises(PolicyError, match="SERVE_PLAN_STALE"):
        apply_serve(plan, changed, **arguments)
    assert not changed.writes
    wrong_node = FakeTransport(replace(baseline(), hostname="other.example.net"))
    with pytest.raises(PolicyError, match="SERVE_NODE_DRIFT"):
        apply_serve(plan, wrong_node, **arguments)
    assert not wrong_node.writes
    transport = FakeTransport()
    transport.lose_reply = True
    with pytest.raises(PolicyError, match="SERVE_WRITE_UNCERTAIN"):
        apply_serve(plan, transport, **arguments)
    assert len(transport.writes) == 1
    transport = FakeTransport()
    receipt = apply_serve(plan, transport, **arguments)
    transport.state = replace(transport.state, etag="f" * 64)
    with pytest.raises(PolicyError, match="SERVE_ROLLBACK_STALE"):
        rollback_serve(plan, receipt, transport, approved_sha256=arguments["approved_sha256"])
    assert len(transport.writes) == 1
