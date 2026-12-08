from __future__ import annotations

import json
from pathlib import Path

import yaml

from agent_homelab.deploy import build_plan
from agent_homelab.model import load_inventory
from agent_homelab.render import render_inventory, tree_digest

FIXTURES = Path(__file__).parent / "fixtures"


def read_yaml(path: Path) -> dict:
    return yaml.safe_load(path.read_text())


def test_direct_render_targets_local_upstream(tmp_path: Path) -> None:
    inventory = load_inventory(FIXTURES / "direct.yaml")
    render_inventory(inventory, tmp_path / "rendered")
    dynamic = read_yaml(tmp_path / "rendered/nodes/homelab/traefik/dynamic/services.yaml")
    assert dynamic["http"]["services"]["hello-edge"]["loadBalancer"]["servers"][0]["url"] == (
        "http://host.docker.internal:8080"
    )
    assert dynamic["http"]["routers"]["hello-public"]["tls"]["certResolver"] == "letsencrypt"
    assert dynamic["http"]["routers"]["agent-homelab-health"]["service"] == "ping@internal"


def test_relay_render_targets_origin_and_pairs_authelia_rule(tmp_path: Path) -> None:
    inventory = load_inventory(FIXTURES / "relay.yaml")
    render_inventory(inventory, tmp_path / "rendered")
    edge = read_yaml(tmp_path / "rendered/nodes/gateway/traefik/dynamic/services.yaml")
    origin = read_yaml(tmp_path / "rendered/nodes/app-host/traefik/dynamic/services.yaml")
    auth = read_yaml(tmp_path / "rendered/nodes/gateway/authelia/configuration.yml")
    assert edge["http"]["services"]["photos-edge"]["loadBalancer"]["servers"][0]["url"] == "http://192.0.2.10:80"
    assert edge["http"]["routers"]["photos-public"]["middlewares"] == ["authelia-forward-auth"]
    assert origin["http"]["routers"]["photos-origin"]["rule"] == "Host(`photos.example.net`)"
    assert origin["http"]["routers"]["photos-viewer-origin"]["priority"] == 100
    assert origin["http"]["routers"]["photos-viewer-origin"]["middlewares"] == ["photos-viewer-auth"]
    assert origin["http"]["middlewares"]["photos-viewer-auth"]["forwardAuth"]["authResponseHeaders"] == [
        "Remote-User"
    ]
    assert auth["access_control"]["rules"] == [{"domain": "photos.example.net", "policy": "one_factor"}]


def test_render_is_deterministic_and_manifest_matches_tree(tmp_path: Path) -> None:
    inventory = load_inventory(FIXTURES / "relay.yaml")
    first = tmp_path / "first"
    second = tmp_path / "second"
    manifest_one = render_inventory(inventory, first)
    manifest_two = render_inventory(inventory, second)
    assert manifest_one == manifest_two
    assert tree_digest(first / "nodes/gateway") == tree_digest(second / "nodes/gateway")
    on_disk = json.loads((first / "manifest.json").read_text())
    assert on_disk == manifest_one


def test_unix_socket_upstream_renders_single_owner_and_stable_plan(tmp_path: Path) -> None:
    data = read_yaml(FIXTURES / "relay.yaml")
    data["nodes"]["app-host"]["deploy"] = {"mode": "local", "root": str(tmp_path / "installed")}
    source = tmp_path / "inventory.yaml"
    source.write_text(yaml.safe_dump(data))
    baseline = tmp_path / "baseline"
    render_inventory(load_inventory(source), baseline)

    data["browser_socket_upstream"] = {"node": "app-host", "principal": "fixture.operator"}
    source.write_text(yaml.safe_dump(data))
    inventory = load_inventory(source)
    rendered = tmp_path / "rendered"
    first = render_inventory(inventory, rendered)
    node = rendered / "nodes/app-host"
    units = node / "systemd/user"
    owner = units / "agent-browser-dashboard.service.d/50-chromiumq-ingress.conf"
    proxy = units / "agent-browser-viewer-proxy.service.d/50-chromiumq-ingress.conf"
    assert owner.read_text() == (
        "[Service]\n"
        "# The dashboard owns this directory because it binds the socket at the existing proxy-named path.\n"
        "RuntimeDirectory=agent-browser-viewer-proxy\n"
        "RuntimeDirectoryMode=0700\n"
        "RuntimeDirectoryPreserve=restart\n"
    )
    assert proxy.read_text() == (
        "[Service]\n"
        "Environment=PRIVATE_APPS_BAKER_SOCKET=%t/agent-browser-viewer-proxy/chromiumq-ingress.sock\n"
        "Environment=PRIVATE_APPS_BAKER_PRINCIPAL=fixture.operator\n"
    )
    baseline_paths = {path.relative_to(baseline) for path in (baseline / "nodes").rglob("*") if path.is_file()}
    rendered_paths = {path.relative_to(rendered) for path in (rendered / "nodes").rglob("*") if path.is_file()}
    assert rendered_paths - baseline_paths == {owner.relative_to(rendered), proxy.relative_to(rendered)}
    for path in baseline_paths:
        assert (rendered / path).read_bytes() == (baseline / path).read_bytes()
    plan = build_plan(inventory, rendered, "app-host")
    assert plan.changed
    assert plan.desired_digest == first["nodes"]["app-host"]["digest"]
    assert plan.desired_digest != tree_digest(baseline / "nodes/app-host")
    assert render_inventory(inventory, rendered) == first
    assert build_plan(inventory, rendered, "app-host") == plan
