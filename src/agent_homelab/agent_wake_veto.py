"""Read fixed veto entries locally under the qualified bastion owner."""

import os
import stat
from contextlib import ExitStack
from pathlib import Path

from .agent_wake import read_wake_record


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


def read_bastion_entries(home):
    """Read all three veto entries without treating absent parents as clear."""
    home = Path(home)
    if not home.is_absolute():
        raise ValueError("bastion home must be an absolute path")
    with ExitStack() as stack:
        root = _owned_directory(stack, home)
        config = _owned_directory(stack, ".config", root)
        config_wake = _owned_directory(stack, "agent-wake", config)
        local = _owned_directory(stack, ".local", root)
        state = _owned_directory(stack, "state", local)
        state_wake = _owned_directory(stack, "agent-wake", state)
        maintenance = _owned_directory(stack, "maintenance", state)
        return {
            "disabled": _present(config_wake, "DISABLE"),
            "sleep_intended": _sleep_marker(state_wake),
            "lock_present": _present(maintenance, "lock.json"),
        }
