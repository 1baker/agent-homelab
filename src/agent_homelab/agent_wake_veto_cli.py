"""Fixed bastion veto operations for the separately qualified host packet."""

import json
import os
import stat
import sys
from contextlib import ExitStack
from fcntl import LOCK_EX, LOCK_NB, flock
from time import time_ns
from uuid import uuid4

from .agent_wake_bastion_reader import _qualified_home
from .agent_wake_veto import (
    VETO_LOCK,
    VETO_PENDING,
    VETO_READY,
    _check_lock,
    _lock_ready,
    _owned_directory,
    _sync_lock_state,
    write_bastion_veto,
)

ROLES = frozenset({"provision", "sleep-publish", "disable", "sleep-clear", "recover"})
DEFERRED = frozenset({"sleep-clear", "recover"})


def _directory(stack, parent, name, *, private=False):
    try:
        os.mkdir(name, mode=0o700, dir_fd=parent)
    except FileExistsError:
        pass
    directory = _owned_directory(stack, name, parent)
    if private and stat.S_IMODE(os.fstat(directory).st_mode) != 0o700:
        raise PermissionError("unexpected authority directory mode")
    os.fsync(directory)
    os.fsync(parent)
    return directory


def _require_no_pending(authority):
    try:
        os.stat(VETO_PENDING, dir_fd=authority, follow_symlinks=False)
    except FileNotFoundError:
        return
    raise ValueError("veto transition is incomplete")


def _provision(home):
    """Create only absent authority entries after the fixed manifest qualifies."""
    with ExitStack() as stack:
        root = _owned_directory(stack, home)
        local = _directory(stack, root, ".local")
        state = _directory(stack, local, "state")
        authority = _directory(stack, state, "agent-wake", private=True)
        config = _directory(stack, root, ".config")
        _directory(stack, config, "agent-wake", private=True)
        _directory(stack, state, "maintenance", private=True)

        _require_no_pending(authority)
        flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_NONBLOCK
        try:
            fd = os.open(VETO_LOCK, flags, 0o600, dir_fd=authority)
        except FileExistsError:
            _, identity = _lock_ready(stack, authority, exclusive=True)
        else:
            stack.callback(os.close, fd)
            flock(fd, LOCK_EX | LOCK_NB)
            os.fchmod(fd, 0o600)
            identity = os.fstat(fd)
            _check_lock(authority, identity)
            _require_no_pending(authority)
            _sync_lock_state(fd, VETO_READY)
        os.fsync(authority)
        _check_lock(authority, identity)


def main():
    args = sys.argv[1:]
    if len(args) != 1 or args[0] not in ROLES:
        print("invalid veto role", file=sys.stderr)
        return 2
    role = args[0]
    if role in DEFERRED:
        print("veto role held", file=sys.stderr)
        return 1

    try:
        home = _qualified_home()
        if role == "provision":
            _provision(home)
            receipt = "provisioned"
        elif role == "sleep-publish":
            marker = {"generation": uuid4().hex, "at": time_ns() // 1_000_000_000}
            write_bastion_veto(home, sleep_intended=marker)
            receipt = json.dumps(marker, separators=(",", ":"))
        else:
            write_bastion_veto(home, disabled=True)
            receipt = "disabled"
        print(receipt, flush=True)
    except (OSError, ValueError):
        print("veto operation unconfirmed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
