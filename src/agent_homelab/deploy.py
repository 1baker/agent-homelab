from __future__ import annotations

import json
import shlex
import shutil
import subprocess
import tarfile
import tempfile
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

import yaml

from .deploy_tree import private_overlay_name, promote_tree, tree_digest
from .model import Inventory, InventoryError


@dataclass(frozen=True)
class DeploymentPlan:
    node: str
    mode: str
    source: str
    destination: str
    current_digest: str | None
    desired_digest: str
    changed: bool
    validate_command: list[str]
    reload_command: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def build_plan(inventory: Inventory, rendered_dir: str | Path, node_name: str) -> DeploymentPlan:
    if node_name not in inventory.nodes:
        raise InventoryError(f"Unknown node: {node_name}")
    node = inventory.nodes[node_name]
    deploy = node.get("deploy")
    if not deploy:
        raise InventoryError(f"nodes.{node_name}.deploy is required for plan/apply")
    source = Path(rendered_dir).resolve() / "nodes" / node_name
    if not source.is_dir():
        raise InventoryError(f"Rendered node directory is missing: {source}")
    _reject_shared_overlays(source)
    mode = deploy.get("mode", "local")
    destination = deploy["root"]
    current_digest = _current_digest(node, destination, mode)
    desired_digest = tree_digest(source)
    return DeploymentPlan(
        node=node_name,
        mode=mode,
        source=str(source),
        destination=destination,
        current_digest=current_digest,
        desired_digest=desired_digest,
        changed=current_digest != desired_digest,
        validate_command=list(deploy.get("validate_command", [])),
        reload_command=list(deploy.get("reload_command", [])),
    )


def apply_plan(inventory: Inventory, plan: DeploymentPlan, *, dry_run: bool = False) -> dict[str, Any]:
    if dry_run or not plan.changed:
        return {"status": "planned" if dry_run else "unchanged", "plan": plan.to_dict(), "reloaded": False}
    _reject_shared_overlays(Path(plan.source))
    if plan.mode == "local":
        return _apply_local(plan)
    if plan.mode == "ssh":
        return _apply_ssh(inventory, plan)
    raise InventoryError(f"Unsupported deployment mode: {plan.mode}")


def _apply_local(plan: DeploymentPlan) -> dict[str, Any]:
    source = Path(plan.source)
    destination = Path(plan.destination).expanduser().resolve()
    parent = destination.parent
    parent.mkdir(parents=True, exist_ok=True)
    stamp = _deployment_stamp()
    stage = parent / f".{destination.name}.stage-{stamp}"
    backup = parent / f".{destination.name}.backup-{stamp}"
    shutil.copytree(source, stage, ignore=_ignore_private_overlays)
    _validate_tree(stage, plan.validate_command)
    had_destination = promote_tree(stage, destination, backup, plan.reload_command)
    return {
        "status": "applied",
        "plan": plan.to_dict(),
        "backup": str(backup) if had_destination else None,
        "reloaded": bool(plan.reload_command),
    }


def _apply_ssh(inventory: Inventory, plan: DeploymentPlan) -> dict[str, Any]:
    node = inventory.nodes[plan.node]
    alias = node["connect"]["ssh_alias"]
    destination = plan.destination
    stamp = _deployment_stamp()
    remote_stage = f"{destination}.stage-{stamp}"
    remote_backup = f"{destination}.backup-{stamp}"

    with tempfile.TemporaryDirectory() as temp_dir:
        archive = Path(temp_dir) / "node.tar.gz"
        with tarfile.open(archive, "w:gz") as tar:
            tar.add(plan.source, arcname=".", filter=_filter_shared_archive)
        subprocess.run(["ssh", alias, "mkdir", "-p", remote_stage], check=True)
        subprocess.run(["scp", str(archive), f"{alias}:{remote_stage}/node.tar.gz"], check=True)
        subprocess.run(
            ["ssh", alias, f"cd {shlex.quote(remote_stage)} && tar -xzf node.tar.gz && rm node.tar.gz"], check=True
        )

    _validate_remote(alias, remote_stage, plan.validate_command)
    result = _remote_tree(
        alias, "promote", remote_stage, destination, remote_backup, *plan.reload_command, check=True
    )
    return {
        "status": "applied",
        "plan": plan.to_dict(),
        "backup": remote_backup if result.stdout.strip().endswith("1") else None,
        "reloaded": bool(plan.reload_command),
    }


def _validate_tree(root: Path, command: list[str]) -> None:
    for yaml_path in root.rglob("*.y*ml"):
        try:
            yaml.safe_load(yaml_path.read_text())
        except yaml.YAMLError as exc:
            raise InventoryError(f"Generated YAML is invalid: {yaml_path}: {exc}") from exc
    if command:
        subprocess.run(command, cwd=root, check=True)


def _validate_remote(alias: str, root: str, command: list[str]) -> None:
    if not command:
        return
    remote_command = "cd " + shlex.quote(root) + " && " + shlex.join(command)
    subprocess.run(["ssh", alias, remote_command], check=True)


def _current_digest(node: dict[str, Any], destination: str, mode: str) -> str | None:
    if mode == "local":
        path = Path(destination).expanduser()
        return tree_digest(path) if path.is_dir() else None
    alias = node.get("connect", {}).get("ssh_alias")
    if not alias:
        return None
    result = _remote_tree(alias, "digest", destination, check=False)
    return result.stdout.strip() if result.returncode == 0 and result.stdout.strip() else None


def _remote_tree(alias: str, action: str, *args: str, check: bool) -> subprocess.CompletedProcess[str]:
    script = Path(__file__).with_name("deploy_tree.py").read_text()
    command = shlex.join(["python3", "-c", script, action, *args])
    return subprocess.run(["ssh", alias, command], capture_output=True, text=True, check=check)


def _deployment_stamp() -> str:
    return f"{datetime.now(UTC):%Y%m%dT%H%M%SZ}-{uuid4().hex}"


def _reject_shared_overlays(root: Path) -> None:
    if any(private_overlay_name(path.name) for path in root.rglob("*")):
        raise InventoryError("Shared deployment tree contains a reserved private overlay")


def _ignore_private_overlays(_directory: str, names: list[str]) -> set[str]:
    return {name for name in names if private_overlay_name(name)}


def _filter_shared_archive(member: tarfile.TarInfo) -> tarfile.TarInfo | None:
    return None if private_overlay_name(Path(member.name).name) else member


def format_plan(plan: DeploymentPlan) -> str:
    return json.dumps(plan.to_dict(), indent=2, sort_keys=True)
