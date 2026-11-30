"""Read fixed veto entries locally under the qualified bastion owner."""

import os
import stat
from contextlib import ExitStack
from fcntl import LOCK_NB, LOCK_SH, flock
from pathlib import Path

from .agent_wake import read_wake_record

VETO_LOCK = "veto.lock"
VETO_READY = b"v1 ready\n"


def _owned_directory(stack, name, parent=None):
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    stack.callback(os.close, fd)
    info = os.fstat(fd)
    if info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise PermissionError("untrusted bastion veto directory")
    return fd


def _present(parent, name):
    try:
        os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def _sleep_marker(parent):
    try:
        descriptor = os.open(
            "sleep-intended",
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=parent,
        )
    except FileNotFoundError:
        return None
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise PermissionError("untrusted intentional-sleep marker")
        record = read_wake_record(stream)
        if type(record) is not dict:
            raise ValueError("intentional-sleep marker must be a record")
        return record


def _lock_ready(stack, authority):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(VETO_LOCK, flags, dir_fd=authority)
    stack.callback(os.close, fd)
    info = os.fstat(fd)
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_nlink != 1
        or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o600
    ):
        raise PermissionError("untrusted bastion veto lock")
    flock(fd, LOCK_SH | LOCK_NB)
    if os.read(fd, len(VETO_READY) + 1) != VETO_READY:
        raise ValueError("veto transition is incomplete")
    return info


def read_bastion_entries(home, *, writer_protocol_verified=False):
    """Read all three entries under one shared lock once the writers qualify.

    Every writer uses this stable lock inode exclusively. Before mutation, it
    syncs a changing record on the lock. After the entire transition is durable,
    it restores and syncs the ready record before releasing the lock.
    """
    if writer_protocol_verified is not True:
        raise PermissionError("bastion veto writer protocol is unqualified")
    home = Path(home)
    if not home.is_absolute():
        raise ValueError("bastion home must be an absolute path")
    with ExitStack() as stack:
        root = _owned_directory(stack, home)
        local = _owned_directory(stack, ".local", root)
        state = _owned_directory(stack, "state", local)
        state_wake = _owned_directory(stack, "agent-wake", state)
        original_lock = _lock_ready(stack, state_wake)
        config = _owned_directory(stack, ".config", root)
        config_wake = _owned_directory(stack, "agent-wake", config)
        maintenance = _owned_directory(stack, "maintenance", state)
        entries = {
            "disabled": _present(config_wake, "DISABLE"),
            "sleep_intended": _sleep_marker(state_wake),
            "lock_present": _present(maintenance, "lock.json"),
        }
        current_lock = os.stat(VETO_LOCK, dir_fd=state_wake, follow_symlinks=False)
        if not os.path.samestat(original_lock, current_lock) or current_lock.st_nlink != 1:
            raise PermissionError("bastion veto lock changed during observation")
        return entries
