from __future__ import annotations

import copy
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from agent_homelab.deploy import apply_plan, build_plan
from agent_homelab.model import Inventory, InventoryError
from agent_homelab.promotion import SERVICE_MARKER, SERVICE_MARKER_BYTES
from agent_homelab.render import render_inventory

FIXTURES = Path(__file__).parent / "fixtures"


def local_inventory(tmp_path: Path, *, reload_command: list[str] | None = None) -> Inventory:
    data = yaml.safe_load((FIXTURES / "direct.yaml").read_text())
    data["nodes"]["homelab"]["deploy"] = {"mode": "local", "root": str(tmp_path / "installed")}
    if reload_command:
        data["nodes"]["homelab"]["deploy"]["reload_command"] = reload_command
    source = tmp_path / "inventory.yaml"
    source.write_text(yaml.safe_dump(data, sort_keys=False))
    return Inventory(source, data)


def test_apply_is_atomic_and_second_apply_is_unchanged(tmp_path: Path) -> None:
    inventory = local_inventory(tmp_path)
    rendered = tmp_path / "rendered"
    render_inventory(inventory, rendered)
    plan = build_plan(inventory, rendered, "homelab")
    result = apply_plan(inventory, plan)
    assert result["status"] == "applied"
    second = build_plan(inventory, rendered, "homelab")
    assert second.changed is False
    assert apply_plan(inventory, second)["status"] == "unchanged"


def test_invalid_stage_does_not_replace_installed_tree(tmp_path: Path) -> None:
    inventory = local_inventory(tmp_path)
    rendered = tmp_path / "rendered"
    render_inventory(inventory, rendered)
    apply_plan(inventory, build_plan(inventory, rendered, "homelab"))
    marker = tmp_path / "installed/marker.txt"
    marker.write_text("known-good")
    (rendered / "nodes/homelab/traefik/dynamic/services.yaml").write_text("http: [invalid")
    plan = build_plan(inventory, rendered, "homelab")
    with pytest.raises(InventoryError, match="Generated YAML is invalid"):
        apply_plan(inventory, plan)
    assert marker.read_text() == "known-good"


def test_reload_failure_restores_previous_tree(tmp_path: Path) -> None:
    inventory = local_inventory(tmp_path)
    rendered = tmp_path / "rendered"
    render_inventory(inventory, rendered)
    apply_plan(inventory, build_plan(inventory, rendered, "homelab"))
    marker = tmp_path / "installed/marker.txt"
    marker.write_text("known-good")
    failing = local_inventory(tmp_path, reload_command=["false"])
    changed = copy.deepcopy(failing.data)
    changed["services"]["hello"]["upstream"]["port"] = 8081
    changed["services"]["hello"]["upstream"]["port_source"] = "compose.yaml ports 8081:8081"
    failing = Inventory(failing.path, changed)
    render_inventory(failing, rendered)
    with pytest.raises(subprocess.CalledProcessError):
        apply_plan(failing, build_plan(failing, rendered, "homelab"))
    assert marker.read_text() == "known-good"


@pytest.fixture(params=["local", "ssh"])
def transport(request, tmp_path, monkeypatch):
    inventory = local_inventory(tmp_path)
    node = inventory.nodes["homelab"]
    node["deploy"]["mode"] = request.param
    node["connect"]["ssh_alias"] = "deployment-fixture"
    run = subprocess.run

    def fake_ssh(argv, **kwargs):
        if argv[0] == "ssh":
            assert argv[1] == "deployment-fixture"
            assert len(argv) == 3
            argv = shlex.split(argv[2])
            assert argv[:2] == ["python3", "-c"]
            argv[0] = sys.executable
            archive = kwargs.pop("stdin", None)
            if archive is not None:
                result = run(argv, **(kwargs | {"input": archive.read(), "text": False, "check": False}))
                result.stdout = result.stdout.decode()
                result.stderr = result.stderr.decode()
                if kwargs.get("check"):
                    result.check_returncode()
                return result
        return run(argv, **kwargs)

    monkeypatch.setattr(subprocess, "run", fake_ssh)
    rendered = tmp_path / "rendered"
    render_inventory(inventory, rendered)
    return inventory, rendered, tmp_path / "installed"


def test_protected_destination_refuses_legacy_and_stale_plans(transport):
    inventory, rendered, installed = transport
    stale = build_plan(inventory, rendered, "homelab")
    shutil.copytree(rendered / "nodes/homelab", installed)
    marker = installed / SERVICE_MARKER
    marker.write_bytes(SERVICE_MARKER_BYTES)
    ordinary_file = installed / "keep.txt"
    ordinary_file.write_text("preserve")
    fresh = build_plan(inventory, rendered, "homelab")
    for plan in (stale, fresh):
        with pytest.raises(InventoryError, match="requires the guarded release plan"):
            apply_plan(inventory, plan)
    assert marker.read_bytes() == SERVICE_MARKER_BYTES
    assert ordinary_file.read_text() == "preserve"
    assert not list(installed.parent.glob(".installed.stage-*"))
    assert not list(installed.parent.glob(".installed.backup-*"))


def test_protected_artifact_refuses_promotion_over_incumbent(transport):
    inventory, rendered, installed = transport
    apply_plan(inventory, build_plan(inventory, rendered, "homelab"))
    marker = rendered / "nodes/homelab" / SERVICE_MARKER
    marker.write_bytes(SERVICE_MARKER_BYTES)
    keep = installed / "keep.txt"
    keep.write_text("preserve")
    with pytest.raises(InventoryError, match="requires the guarded release plan"):
        apply_plan(inventory, build_plan(inventory, rendered, "homelab"))
    assert keep.read_text() == "preserve"
    assert not (installed / SERVICE_MARKER).exists()


def test_stale_incumbent_plan_refuses_changed_destination(transport):
    inventory, rendered, installed = transport
    stale = build_plan(inventory, rendered, "homelab")
    installed.mkdir()
    sentinel = installed / "unrelated-change"
    sentinel.write_text("preserve")
    with pytest.raises(InventoryError, match="changed after planning"):
        apply_plan(inventory, stale)
    assert sentinel.read_text() == "preserve"


def test_protected_destination_appearing_during_validation_is_preserved(transport):
    inventory, rendered, installed = transport
    marker = installed / SERVICE_MARKER
    script = "import sys; from pathlib import Path; p = Path(sys.argv[1]); p.parent.mkdir(); p.write_bytes(b'guarded')"
    inventory.nodes["homelab"]["deploy"]["validate_command"] = [sys.executable, "-c", script, str(marker)]
    with pytest.raises(InventoryError, match="requires the guarded release plan"):
        apply_plan(inventory, build_plan(inventory, rendered, "homelab"))
    assert list(installed.iterdir()) == [marker]
    assert not list(installed.parent.glob(".installed.backup-*"))


def test_legacy_prefix_and_lock_through_reload(transport):
    inventory, rendered, installed = transport
    static = rendered / "nodes/homelab/traefik/traefik.yaml"
    document = yaml.safe_load(static.read_text())
    document["entryPoints"]["tailnet-example"] = {"address": ":8443"}
    static.write_text(yaml.safe_dump(document))
    witness = installed.parent / "reload-witness"
    script = """
import fcntl, sys
from pathlib import Path
lock, witness = map(Path, sys.argv[1:])
with lock.open("rb") as handle:
    try:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        witness.write_text("lock held")
    else:
        raise SystemExit("promotion lock was released before reload")
"""
    lock = installed.parent / ".installed.promotion.lock"
    inventory.nodes["homelab"]["deploy"]["reload_command"] = [sys.executable, "-c", script, str(lock), str(witness)]
    assert apply_plan(inventory, build_plan(inventory, rendered, "homelab"))["status"] == "applied"
    assert witness.read_text() == "lock held"
    assert "tailnet-example" in (installed / "traefik/traefik.yaml").read_text()


@pytest.mark.parametrize("malformed", ["entryPoints: [bad", "entryPoints: [wrong-shape]", "entryPoints: {3: {}}"])
def test_malformed_entrypoints_refuse_before_promotion(transport, malformed):
    inventory, rendered, installed = transport
    (rendered / "nodes/homelab/traefik/traefik.yaml").write_text(malformed)
    plan = build_plan(inventory, rendered, "homelab")
    with pytest.raises(InventoryError, match="Generated.*invalid"):
        apply_plan(inventory, plan)
    assert not installed.exists()
    assert not (installed.parent / ".installed.promotion.lock").exists()
