from __future__ import annotations

import json
import shlex
import shutil
import subprocess
import tarfile
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import yaml

from . import tunnel_edge
from .model import Inventory, InventoryError
from .promotion import (
    SERVICE_REFUSAL,
    PromotionRefused,
    destination_path,
    digest_tree,
    promote,
    refuse_service,
)

_READ_INSTALLED = object()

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


def build_plan(
    inventory: Inventory, rendered_dir: str | Path, node_name: str, *,
    observed_digest: object = _READ_INSTALLED,
) -> DeploymentPlan:
    if node_name not in inventory.nodes:
        raise InventoryError(f"Unknown node: {node_name}")
    node = inventory.nodes[node_name]
    deploy = node.get("deploy")
    if not deploy:
        raise InventoryError(f"nodes.{node_name}.deploy is required for plan/apply")
    source = Path(rendered_dir).resolve() / "nodes" / node_name
    if not source.is_dir():
        raise InventoryError(f"Rendered node directory is missing: {source}")
    mode = deploy.get("mode", "local")
    destination = deploy["root"]
    current_digest = _current_digest(node, destination, mode) if observed_digest is _READ_INSTALLED else observed_digest
    if current_digest is not None and not isinstance(current_digest, str):
        raise InventoryError("Invalid installed tree observation")
    try:
        desired_digest = digest_tree(source)
    except PromotionRefused as exc:
        raise InventoryError(str(exc)) from exc
    if desired_digest is None:
        raise InventoryError("Rendered deployment is unavailable")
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
    if dry_run:
        return {"status": "planned", "plan": plan.to_dict(), "reloaded": False}
    if tunnel_edge.private_ports(inventory.data, plan.node):
        raise InventoryError(SERVICE_REFUSAL)
    source = Path(plan.source)
    try:
        refuse_service(source)
        _validate_tree(source)
        if digest_tree(source, ordinary=True) != plan.desired_digest:
            raise PromotionRefused("Rendered deployment changed after planning")
        if plan.mode == "local":
            result = promote(plan.destination, plan.current_digest, plan.desired_digest,
                             lambda stage: shutil.copytree(source, stage), plan.validate_command, plan.reload_command)
        elif plan.mode == "ssh":
            result = _apply_ssh(inventory, plan)
        else:
            raise InventoryError(f"Unsupported deployment mode: {plan.mode}")
    except PromotionRefused as exc:
        raise InventoryError(str(exc)) from exc
    return {**result, "plan": plan.to_dict()}


def _remote(alias: str, operation: str, destination: str, argument: str = "", *, archive=None):
    helper = Path(__file__).with_name("promotion.py").read_text()
    command = shlex.join(["python3", "-c", helper, operation, destination, argument])
    try:
        result = subprocess.run(["ssh", alias, command], stdin=archive, capture_output=True, text=True, check=True)
    except subprocess.CalledProcessError as exc:
        if exc.returncode == 2:
            raise InventoryError(exc.stderr.strip() or "Remote deployment refused") from exc
        raise
    try:
        return json.loads(result.stdout)
    except ValueError as exc:
        raise InventoryError("Remote deployment returned an invalid receipt") from exc


def _apply_ssh(inventory: Inventory, plan: DeploymentPlan) -> dict[str, Any]:
    alias = inventory.nodes[plan.node]["connect"]["ssh_alias"]
    with tempfile.TemporaryFile() as archive:
        with tarfile.open(fileobj=archive, mode="w:gz") as tar:
            tar.add(plan.source, arcname=".")
        archive.seek(0)
        return _remote(alias, "promote", plan.destination, json.dumps(plan.to_dict()), archive=archive)


def _validate_tree(root: Path) -> None:
    for yaml_path in root.rglob("*.y*ml"):
        try:
            parsed = yaml.safe_load(yaml_path.read_text())
        except (RecursionError, UnicodeError, yaml.YAMLError) as exc:
            raise InventoryError(f"Generated YAML is invalid: {yaml_path}: {exc}") from exc
        if yaml_path.relative_to(root) == Path("traefik/traefik.yaml"):
            entries = parsed.get("entryPoints") if isinstance(parsed, dict) else None
            if not isinstance(entries, dict) or any(
                not isinstance(name, str) or not isinstance(entry, dict) for name, entry in entries.items()
            ):
                raise InventoryError(f"Generated Traefik entryPoints are invalid: {yaml_path}")


def _current_digest(node: dict[str, Any], destination: str, mode: str) -> str | None:
    try:
        if mode == "local":
            return digest_tree(destination_path(destination))
        return _remote(node["connect"]["ssh_alias"], "observe", destination)
    except PromotionRefused as exc:
        raise InventoryError(str(exc)) from exc


def format_plan(plan: DeploymentPlan) -> str:
    return json.dumps(plan.to_dict(), indent=2, sort_keys=True)
