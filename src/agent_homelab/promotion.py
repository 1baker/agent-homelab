"""Shared local and SSH promotion boundary. This file uses only the standard library."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from contextlib import contextmanager
from pathlib import Path, PurePosixPath
from uuid import uuid4

SERVICE_MARKER = ".agent-homelab-two-service"
SERVICE_MARKER_BYTES = b"agent-homelab.two-service.v1\n"
SERVICE_REFUSAL = "Private Service deployment requires the guarded release plan"


class PromotionRefused(ValueError):
    """The artifact or destination is unqualified for ordinary promotion."""


def destination_path(value: str) -> Path:
    path = Path(value).expanduser().absolute()
    if not path.name:
        raise PromotionRefused("Deployment destination must name a directory")
    return path.parent.resolve() / path.name


def refuse_service(root: Path) -> None:
    if os.path.lexists(root / SERVICE_MARKER):
        raise PromotionRefused(SERVICE_REFUSAL)


def digest_tree(root: Path, *, ordinary: bool = False) -> str | None:
    if not os.path.lexists(root):
        return None
    if root.is_symlink() or not root.is_dir():
        raise PromotionRefused("Deployment tree must be a real directory")
    if ordinary:
        refuse_service(root)
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*")):
        mode = path.lstat().st_mode
        if stat.S_ISDIR(mode):
            continue
        if not stat.S_ISREG(mode):
            raise PromotionRefused("Deployment tree must contain only directories and regular files")
        digest.update(path.relative_to(root).as_posix().encode())
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


@contextmanager
def destination_guard(destination: Path):
    """Lock the stable sibling shared by ordinary and guarded deployment writers."""
    import fcntl

    lock_path = destination.with_name(f".{destination.name}.promotion.lock")
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise PromotionRefused("Deployment destination lock is unqualified")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise PromotionRefused("Deployment destination is already guarded") from None

        def verify_lock():
            current = lock_path.lstat()
            if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
                raise PromotionRefused("Deployment destination lock changed")

        verify_lock()
        yield verify_lock
    finally:
        os.close(fd)


def promote(destination_value, current_digest, desired_digest, prepare, validate, reload):
    """Hold destination identity through stage admission, promotion and any rollback."""
    destination = destination_path(destination_value)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination_guard(destination) as verify_lock:
        def check_destination():
            verify_lock()
            observed = digest_tree(destination, ordinary=True)
            if observed != current_digest:
                raise PromotionRefused("Deployment destination changed after planning")
            return observed

        if check_destination() == desired_digest:
            return {"status": "unchanged", "reloaded": False}
        with tempfile.TemporaryDirectory(prefix=f".{destination.name}.stage-", dir=destination.parent) as scratch:
            stage = Path(scratch) / "tree"
            prepare(stage)
            if digest_tree(stage, ordinary=True) != desired_digest:
                raise PromotionRefused("Rendered deployment changed after planning")
            if validate:
                subprocess.run(validate, cwd=stage, check=True, stdout=sys.stderr)
            if digest_tree(stage, ordinary=True) != desired_digest:
                raise PromotionRefused("Validated deployment stage changed")
            previous = check_destination()
            backup = destination.with_name(f".{destination.name}.backup-{uuid4().hex}")
            if previous is not None:
                destination.rename(backup)
            installed = False
            try:
                stage.rename(destination)
                installed = True
                if reload:
                    subprocess.run(reload, cwd=destination, check=True, stdout=sys.stderr)
            except BaseException:
                if installed:
                    shutil.rmtree(destination)
                if previous is not None:
                    backup.rename(destination)
                raise
    return {"status": "applied", "backup": str(backup) if previous is not None else None,
            "reloaded": bool(reload)}


def _extract_archive(stage: Path) -> None:
    stage.mkdir()
    directories = []
    with tarfile.open(fileobj=sys.stdin.buffer, mode="r|gz") as archive:
        for member in archive:
            path = PurePosixPath(member.name)
            if path.is_absolute() or ".." in path.parts or not (member.isfile() or member.isdir()):
                raise PromotionRefused("Deployment archive contains an unsafe entry")
            target = stage.joinpath(*path.parts)
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                directories.append((target, member.mode))
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                source = archive.extractfile(member)
                if source is None:
                    raise PromotionRefused("Deployment archive contains an unreadable file")
                with source, target.open("xb") as output:
                    shutil.copyfileobj(source, output)
                target.chmod(member.mode & 0o777)
    for directory, mode in reversed(directories):
        directory.chmod(mode & 0o777)


def _main():
    operation, destination, *arguments = sys.argv[1:]
    try:
        if operation == "observe":
            result = digest_tree(destination_path(destination))
        elif operation == "promote":
            plan = json.loads(arguments[0])
            result = promote(destination, plan["current_digest"], plan["desired_digest"], _extract_archive,
                             plan["validate_command"], plan["reload_command"])
        else:
            raise PromotionRefused("Unknown deployment operation")
        print(json.dumps(result))
    except (PromotionRefused, OSError, tarfile.TarError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(_main())
