"""Coordinate fixed veto entries locally under the qualified bastion owner."""

import json
import os
import stat
from contextlib import ExitStack
from fcntl import LOCK_EX, LOCK_NB, LOCK_SH, flock
from pathlib import Path
from secrets import token_hex

from .agent_wake import WAKE_RECORD_BYTES, read_wake_record

VETO_LOCK = "veto.lock"
VETO_PENDING = "veto.pending"
VETO_READY = b"v1 ready\n"
VETO_CHANGING = b"v1 changing\n"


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


def _lock_ready(stack, authority, *, exclusive=False):
    access = os.O_RDWR if exclusive else os.O_RDONLY
    flags = access | os.O_NOFOLLOW | os.O_NONBLOCK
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
    flock(fd, (LOCK_EX if exclusive else LOCK_SH) | LOCK_NB)
    if os.read(fd, len(VETO_READY) + 1) != VETO_READY:
        raise ValueError("veto transition is incomplete")
    try:
        os.stat(VETO_PENDING, dir_fd=authority, follow_symlinks=False)
    except FileNotFoundError:
        return fd, info
    raise ValueError("veto transition is incomplete")


def _check_lock(authority, original):
    current = os.stat(VETO_LOCK, dir_fd=authority, follow_symlinks=False)
    if not os.path.samestat(original, current) or current.st_nlink != 1:
        raise PermissionError("bastion veto lock changed during operation")


def _authority_directories(stack, home):
    home = Path(home)
    if not home.is_absolute():
        raise ValueError("bastion home must be an absolute path")
    root = _owned_directory(stack, home)
    local = _owned_directory(stack, ".local", root)
    state = _owned_directory(stack, "state", local)
    return root, state, _owned_directory(stack, "agent-wake", state)


def _config_directory(stack, root):
    config = _owned_directory(stack, ".config", root)
    return _owned_directory(stack, "agent-wake", config)


def read_bastion_entries(home, *, writer_protocol_verified=False):
    """Read all three entries under one shared lock once the writers qualify.

    Every writer uses this stable lock inode exclusively. A pending entry
    makes the observation incomplete even when the lock record reads ready.
    """
    if writer_protocol_verified is not True:
        raise PermissionError("bastion veto writer protocol is unqualified")
    with ExitStack() as stack:
        root, state, state_wake = _authority_directories(stack, home)
        _, original_lock = _lock_ready(stack, state_wake)
        config_wake = _config_directory(stack, root)
        maintenance = _owned_directory(stack, "maintenance", state)
        entries = {
            "disabled": _present(config_wake, "DISABLE"),
            "sleep_intended": _sleep_marker(state_wake),
            "lock_present": _present(maintenance, "lock.json"),
        }
        _check_lock(state_wake, original_lock)
        return entries


def _valid_marker(record):
    return (
        type(record) is dict
        and set(record) == {"generation", "at"}
        and type(record["generation"]) is str
        and bool(record["generation"])
        and type(record["at"]) is int
        and record["at"] >= 0
    )


def _sync_lock_state(fd, state):
    if os.pwrite(fd, state, 0) != len(state):
        raise OSError("short bastion veto lock write")
    os.ftruncate(fd, len(state))
    os.fsync(fd)


def _write_entry(parent, name, payload):
    temporary = f".{name}.{token_hex(8)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    fd = os.open(temporary, flags, 0o600, dir_fd=parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, name, src_dir_fd=parent, dst_dir_fd=parent)
    except OSError:
        os.unlink(temporary, dir_fd=parent)
        raise
    os.fsync(parent)


def _clear_entry(parent, name, *, missing_ok=False):
    try:
        os.unlink(name, dir_fd=parent)
    except FileNotFoundError:
        if not missing_ok:
            raise
    os.fsync(parent)


def write_bastion_veto(home, *, disabled=None, sleep_intended=None, clear_generation=None):
    """Durably update DISABLE and/or the intentional-sleep marker as one transition.

    The caller provides the qualified bastion home with a seeded ready lock.
    Changes of either entry are optional. A clear requires the exact marker
    generation. Pending stays in place until the entries and the ready record
    are durable. An incomplete transition needs operator recovery before reuse.
    """
    if disabled is not None and type(disabled) is not bool:
        raise ValueError("disabled must be a boolean")
    if disabled is None and sleep_intended is None and clear_generation is None:
        raise ValueError("no bastion veto change requested")
    if clear_generation is not None and (
        sleep_intended is not None or type(clear_generation) is not str or not clear_generation
    ):
        raise ValueError("clear requires one expected marker generation")
    payload = None
    if sleep_intended is not None:
        marker = sleep_intended.copy() if type(sleep_intended) is dict else None
        if not _valid_marker(marker):
            raise ValueError("invalid intentional-sleep marker")
        payload = (json.dumps(marker, separators=(",", ":")) + "\n").encode("ascii")
        if len(payload) > WAKE_RECORD_BYTES:
            raise ValueError("intentional-sleep marker exceeds size limit")

    with ExitStack() as stack:
        root, _, authority = _authority_directories(stack, home)
        lock_fd, original_lock = _lock_ready(stack, authority, exclusive=True)
        config = _config_directory(stack, root) if disabled is not None else None
        if clear_generation is not None:
            current_marker = _sleep_marker(authority)
            if not _valid_marker(current_marker) or current_marker["generation"] != clear_generation:
                raise ValueError("intentional-sleep marker generation mismatch")
        _check_lock(authority, original_lock)
        _write_entry(authority, VETO_PENDING, b"")
        _sync_lock_state(lock_fd, VETO_CHANGING)

        if disabled is True:
            _write_entry(config, "DISABLE", b"")
        if payload is not None:
            _write_entry(authority, "sleep-intended", payload)
        if clear_generation is not None:
            _clear_entry(authority, "sleep-intended")
        if disabled is False:
            _clear_entry(config, "DISABLE", missing_ok=True)

        _check_lock(authority, original_lock)
        _sync_lock_state(lock_fd, VETO_READY)
        _clear_entry(authority, VETO_PENDING)
