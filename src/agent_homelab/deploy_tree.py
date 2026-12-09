"""Filesystem operations shared by local and SSH deployment.

Only standard-library imports are used so the same code can run on an SSH target.
"""

from __future__ import annotations

import hashlib
import shutil
import subprocess
import sys
from pathlib import Path

PRIVATE_PREFIX = "zz-private-"
PRIVATE_SUFFIX = ".yml"
DYNAMIC_DIR = Path("traefik/dynamic")


def private_overlay_name(name: str) -> bool:
    return name.startswith(PRIVATE_PREFIX) and name.endswith(PRIVATE_SUFFIX)


def tree_digest(path: str | Path) -> str:
    root = Path(path)
    digest = hashlib.sha256()
    for file_path in sorted(root.rglob("*")):
        relative = file_path.relative_to(root)
        if any(private_overlay_name(part) for part in relative.parts) or not file_path.is_file():
            continue
        digest.update(relative.as_posix().encode())
        digest.update(b"\0")
        digest.update(file_path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def promote_tree(stage: Path, destination: Path, backup: Path, reload_command: list[str]) -> bool:
    installed_dynamic = destination / DYNAMIC_DIR
    staged_dynamic = stage / DYNAMIC_DIR
    overlays = sorted(installed_dynamic.glob(f"{PRIVATE_PREFIX}*{PRIVATE_SUFFIX}"))
    if any(
        private_overlay_name(path.name) and path.parent != installed_dynamic
        for path in destination.rglob("*")
    ):
        raise ValueError("Installed private overlay must be in the watched dynamic directory")
    if overlays and (installed_dynamic.is_symlink() or installed_dynamic.parent.is_symlink()):
        raise ValueError("Private overlay directory must be a real directory")
    for path in overlays:
        if path.is_symlink() or not path.is_file() or path.stat().st_mode & 0o777 != 0o600:
            raise ValueError("Installed private overlay must be a regular mode-0600 file")

    had_destination = destination.exists()
    moved: list[str] = []
    promoted = False
    backed_up = False
    try:
        if overlays:
            if not staged_dynamic.is_dir() or staged_dynamic.is_symlink() or staged_dynamic.parent.is_symlink():
                raise ValueError("Staged private overlay directory must be a real directory")
            for path in overlays:
                path.rename(staged_dynamic / path.name)
                moved.append(path.name)
        if had_destination:
            destination.rename(backup)
            backed_up = True
        stage.rename(destination)
        promoted = True
        if reload_command:
            subprocess.run(reload_command, cwd=destination, check=True)
    except Exception:
        if promoted:
            destination.rename(stage)
        if backed_up:
            backup.rename(destination)
        for name in moved:
            (staged_dynamic / name).rename(installed_dynamic / name)
        if promoted:
            shutil.rmtree(stage)
        raise
    return had_destination


if __name__ == "__main__":
    action, *args = sys.argv[1:]
    if action == "digest" and Path(args[0]).is_dir():
        print(tree_digest(args[0]))
    elif action == "promote":
        print(int(promote_tree(Path(args[0]), Path(args[1]), Path(args[2]), args[3:])))
