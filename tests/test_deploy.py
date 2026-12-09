from __future__ import annotations

import copy
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest
import yaml

from agent_homelab.deploy import apply_plan, build_plan
from agent_homelab.model import Inventory, InventoryError
from agent_homelab.render import RenderError, render_inventory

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
    overlay = tmp_path / "installed/traefik/dynamic/zz-private-view.yml"
    overlay.write_bytes(b"synthetic rollback bytes")
    overlay.chmod(0o600)
    failing = local_inventory(tmp_path, reload_command=["false"])
    changed = copy.deepcopy(failing.data)
    changed["services"]["hello"]["upstream"]["port"] = 8081
    changed["services"]["hello"]["upstream"]["port_source"] = "compose.yaml ports 8081:8081"
    failing = Inventory(failing.path, changed)
    render_inventory(failing, rendered)
    with pytest.raises(subprocess.CalledProcessError):
        apply_plan(failing, build_plan(failing, rendered, "homelab"))
    assert marker.read_text() == "known-good"
    assert overlay.read_bytes() == b"synthetic rollback bytes"
    assert not list(tmp_path.glob(".installed.backup-*"))


def test_changed_applies_preserve_private_overlay_outside_digests_and_backups(tmp_path: Path) -> None:
    inventory = local_inventory(tmp_path)
    rendered = tmp_path / "rendered"
    render_inventory(inventory, rendered)
    apply_plan(inventory, build_plan(inventory, rendered, "homelab"))
    overlay = tmp_path / "installed/traefik/dynamic/zz-private-view.yml"
    payload = b"synthetic fixture bytes"
    overlay.write_bytes(payload)
    overlay.chmod(0o600)
    assert not build_plan(inventory, rendered, "homelab").changed

    for version in ("one", "two"):
        (rendered / "nodes/homelab/version.txt").write_text(version)
        plan = build_plan(inventory, rendered, "homelab")
        assert apply_plan(inventory, plan, dry_run=True)["status"] == "planned"
        result = apply_plan(inventory, plan)
        assert result["status"] == "applied"
        assert overlay.read_bytes() == payload
        assert overlay.stat().st_mode & 0o777 == 0o600
        assert not list(Path(result["backup"]).rglob("zz-private-*.yml"))
        assert not build_plan(inventory, rendered, "homelab").changed


def test_reserved_overlay_in_shared_tree_is_rejected_without_removal(tmp_path: Path) -> None:
    inventory = local_inventory(tmp_path)
    rendered = tmp_path / "rendered"
    render_inventory(inventory, rendered)
    reserved = rendered / "nodes/homelab/traefik/dynamic/zz-private-view.yml"
    reserved.write_text("synthetic fixture bytes")
    with pytest.raises(RenderError, match="reserved private overlay"):
        render_inventory(inventory, rendered)
    with pytest.raises(InventoryError, match="reserved private overlay"):
        build_plan(inventory, rendered, "homelab")
    assert reserved.read_text() == "synthetic fixture bytes"


def test_ssh_deploy_preserves_private_overlay_without_transferring_it(tmp_path: Path, monkeypatch) -> None:
    inventory = local_inventory(tmp_path)
    node = inventory.data["nodes"]["homelab"]
    node["deploy"]["mode"] = "ssh"
    node["connect"]["ssh_alias"] = "synthetic-target"
    destination = Path(node["deploy"]["root"])
    original_run = subprocess.run
    archive_count = 0

    def synthetic_transport(argv, **kwargs):
        nonlocal archive_count
        if argv[0] == "ssh":
            assert argv[1] == "synthetic-target"
            return original_run(["sh", "-c", " ".join(argv[2:])], **kwargs)
        assert argv[0] == "scp"
        with tarfile.open(argv[1]) as archive:
            assert not any("zz-private-" in member.name for member in archive.getmembers())
        _, path = argv[2].split(":", 1)
        shutil.copyfile(argv[1], path)
        archive_count += 1
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(subprocess, "run", synthetic_transport)
    rendered = tmp_path / "rendered"
    render_inventory(inventory, rendered)
    apply_plan(inventory, build_plan(inventory, rendered, "homelab"))
    overlay = destination / "traefik/dynamic/zz-private-view.yml"
    overlay.write_bytes(b"synthetic SSH fixture")
    overlay.chmod(0o600)
    assert not build_plan(inventory, rendered, "homelab").changed
    (rendered / "nodes/homelab/version.txt").write_text("updated")
    result = apply_plan(inventory, build_plan(inventory, rendered, "homelab"))
    assert archive_count == 2
    assert overlay.read_bytes() == b"synthetic SSH fixture"
    assert not list(Path(result["backup"]).rglob("zz-private-*.yml"))
    assert not build_plan(inventory, rendered, "homelab").changed
