"""Host-provisioned separation for ordinary and private Service CLI operands."""

import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from .service_namespace import _held_path, check_separate_paths
from .service_policy import parse_private_json
from .tailscale_policy import PolicyError

BINDING = Path("/etc/agent-homelab/release-boundary.json")
_OPERANDS = ("bundle", "baseline", "approval", "output_dir", "plan", "progress", "receipt")
_ESCAPE = re.compile(r"\\([0-7]{3})")


def _require(ok, code="RELEASE_BOUNDARY_UNQUALIFIED"):
    if not ok:
        raise PolicyError(code)


def _absolute(value):
    try:
        path = Path(value).expanduser().absolute()
    except RuntimeError:
        raise PolicyError("RELEASE_OPERAND_UNQUALIFIED") from None
    _require(".." not in path.parts and path.anchor == "/", "RELEASE_OPERAND_UNQUALIFIED")
    return path


def record_path(value):
    """Read a canonical path from frozen policy or plan data."""
    _require(isinstance(value, str))
    path = Path(value)
    _require(path.anchor == "/" and str(path) == value and ".." not in path.parts)
    return path


def _mounts():
    with open("/proc/self/mountinfo", encoding="utf-8") as stream:
        return {
            Path(_ESCAPE.sub(lambda match: chr(int(match[1], 8)), row.split()[4]))
            for row in stream
        }


@dataclass(frozen=True)
class ReleaseBoundary:
    workspace: Path
    target: Path
    uid: int

    def operand(self, value, *, tree=False, allow_target=False):
        path = _absolute(value)
        _require(self.workspace in path.parents, "RELEASE_OPERAND_OUTSIDE_WORKSPACE")
        permitted = allow_target and path == self.target
        if not permitted:
            check_separate_paths(str(path), str(self.target))
        mounts = _mounts()
        _require(not any(self.workspace == mount or self.workspace in mount.parents for mount in mounts),
                 "RELEASE_MOUNT_ALIAS")
        for name in (*reversed(path.relative_to(self.workspace).parents), path.relative_to(self.workspace)):
            current = self.workspace / name
            try:
                info = current.lstat()
            except FileNotFoundError:
                # Callers may create directories below an admitted parent.
                return path
            _require(info.st_uid == self.uid and not info.st_mode & 0o022, "RELEASE_OPERAND_UNQUALIFIED")
            _require(stat.S_ISDIR(info.st_mode) or (
                current == path and stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            ), "RELEASE_OPERAND_UNQUALIFIED")
        if tree:
            _require(path.is_dir(), "RELEASE_OPERAND_UNQUALIFIED")
            for root, directories, files in os.walk(path, followlinks=False):
                for entry in directories + files:
                    info = (Path(root) / entry).lstat()
                    _require(info.st_uid == self.uid and not info.st_mode & 0o022 and (
                        stat.S_ISDIR(info.st_mode) or (stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
                    ), "RELEASE_OPERAND_UNQUALIFIED")
        return path

    def side_inputs(self, args):
        for field in _OPERANDS:
            value = getattr(args, field, None)
            if value is not None:
                setattr(args, field, self.operand(value))

@dataclass(frozen=True)
class BoundaryPair:
    ordinary: ReleaseBoundary
    service: ReleaseBoundary


def _read_policy():
    """Read the fixed operator-owned policy. An absent policy grants no mode."""
    for part in reversed(BINDING.parents):
        try:
            info = part.lstat()
        except FileNotFoundError:
            raise PolicyError("RELEASE_BOUNDARY_REQUIRED") from None
        _require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022)
    try:
        fd = os.open(BINDING, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        raise PolicyError("RELEASE_BOUNDARY_REQUIRED") from None
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        _require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
                 and stat.S_IMODE(info.st_mode) == 0o644)
        payload = stream.read(8193)
    _require(len(payload) <= 8192)
    return parse_private_json(payload)


def _qualified_bindings():
    data = _read_policy()
    if data == {"mode": "ordinary-only"}:
        return None
    _require(set(data) == {"ordinary", "service"})
    bindings = []
    for role in ("ordinary", "service"):
        record = data[role]
        _require(isinstance(record, dict) and set(record) == {"uid", "workspace", "target", "identity"})
        uid = record["uid"]
        _require(type(uid) is int and uid > 0)
        workspace = record_path(record["workspace"])
        target = record_path(record["target"])
        _require(workspace in target.parents)
        bindings.append(ReleaseBoundary(workspace, target, uid))
    ordinary, service = bindings
    _require(ordinary.uid != service.uid)
    check_separate_paths(str(ordinary.workspace), str(service.workspace))
    return BoundaryPair(ordinary, service), data


def current(role):
    qualified = _qualified_bindings()
    if qualified is None:
        _require(role == "ordinary", "RELEASE_BOUNDARY_REQUIRED")
        return None
    pair, data = qualified
    own = getattr(pair, role)
    _require(os.getuid() == os.geteuid() == own.uid, "RELEASE_WRONG_EXECUTOR")
    with _held_path(str(own.workspace)) as (_, chain):
        _require(chain[-1] == data[role]["identity"], "RELEASE_WORKSPACE_DRIFT")
    return pair


def ordinary_inputs(args):
    pair = current("ordinary")
    field = "output" if args.command == "render" else "rendered"
    if pair is None:
        args.inventory = _absolute(args.inventory)
        setattr(args, field, _absolute(getattr(args, field)))
        return None
    owned = pair.ordinary
    args.inventory = owned.operand(args.inventory)
    setattr(args, field, owned.operand(getattr(args, field), tree=True))
    return owned


def ordinary_destination(boundary, inventory, args):
    if boundary is None or args.command == "render":
        return
    deployment = inventory.nodes.get(args.node, {}).get("deploy", {})
    _require(deployment.get("mode", "local") == "local"
             and _absolute(deployment.get("root", "")) == boundary.target, "RELEASE_WRONG_DESTINATION")
    deployment["root"] = str(boundary.operand(boundary.target, tree=True, allow_target=True))
