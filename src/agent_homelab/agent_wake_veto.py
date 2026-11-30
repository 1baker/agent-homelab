"""Coordinate fixed veto entries locally under the qualified bastion owner."""

import json
import os
import stat
from contextlib import ExitStack
from fcntl import LOCK_EX, LOCK_NB, LOCK_SH, flock
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from secrets import token_hex

from .agent_wake import WAKE_RECORD_BYTES, read_wake_record

VETO_LOCK = "veto.lock"
VETO_PENDING = "veto.pending"
VETO_READY = b"v1 ready\n"
VETO_CHANGING = b"v1 changing\n"
JOURNAL_SCHEMA = "agent-wake-veto-journal.v1"
JOURNAL_BYTES = 8 * WAKE_RECORD_BYTES + 2048
VETO_ENTRIES = {"DISABLE", "sleep-intended"}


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


def _acquire_lock(stack, authority, *, exclusive):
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
    return fd, info


def _lock_ready(stack, authority, *, exclusive=False):
    fd, info = _acquire_lock(stack, authority, exclusive=exclusive)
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


def _check_authority_identity(authority, expected_authority):
    if expected_authority is None:
        return
    info = os.fstat(authority)
    if (info.st_dev, info.st_ino) != expected_authority:
        raise PermissionError("bastion veto authority directory changed")


def read_bastion_entries(home, *, writer_protocol_verified=False, expected_authority=None):
    """Read all three entries under one shared lock once the writers qualify.

    Every writer uses this stable lock inode exclusively. A pending entry
    makes the observation incomplete even when the lock record reads ready.
    A supplied (device, inode) must match the opened authority directory.
    """
    if writer_protocol_verified is not True:
        raise PermissionError("bastion veto writer protocol is unqualified")
    with ExitStack() as stack:
        root, state, state_wake = _authority_directories(stack, home)
        _check_authority_identity(state_wake, expected_authority)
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


def _write_entry(parent, name, payload, *, mode=0o600, replace=True):
    temporary = f".{name}.{token_hex(8)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    fd = os.open(temporary, flags, 0o600, dir_fd=parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), mode)
            if callable(payload):
                payload = payload(_inode(os.fstat(stream.fileno())))
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        if replace:
            os.replace(temporary, name, src_dir_fd=parent, dst_dir_fd=parent)
        else:
            os.link(temporary, name, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
            os.unlink(temporary, dir_fd=parent)
    except OSError:
        try:
            os.unlink(temporary, dir_fd=parent)
        except FileNotFoundError:
            pass
        raise
    os.fsync(parent)


def _clear_entry(parent, name, *, missing_ok=False):
    try:
        os.unlink(name, dir_fd=parent)
    except FileNotFoundError:
        if not missing_ok:
            raise
    os.fsync(parent)


def _inode(info):
    return [info.st_dev, info.st_ino]


def _read_entry(parent, name, *, limit=WAKE_RECORD_BYTES, sync=False):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        fd = os.open(name, flags, dir_fd=parent)
    except FileNotFoundError:
        return None, None
    with os.fdopen(fd, "rb") as stream:
        original = os.fstat(fd)
        mode = stat.S_IMODE(original.st_mode)
        if (
            not stat.S_ISREG(original.st_mode)
            or original.st_uid != os.geteuid()
            or original.st_nlink != 1
            or mode > 0o777
            or mode & 0o022
            or original.st_size > limit
        ):
            raise PermissionError("untrusted veto journal or entry")
        payload = stream.read(limit + 1)
        if sync:
            os.fsync(fd)
        current = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if (
            len(payload) != original.st_size
            or not os.path.samestat(original, current)
            or current.st_ctime_ns != original.st_ctime_ns
        ):
            raise PermissionError("veto journal or entry changed while reading")
        return payload, original


def _snapshot(targets, *, sync=False):
    images = {}
    for name, parent in targets.items():
        data, info = _read_entry(parent, name, sync=sync)
        images[name] = None if data is None else [stat.S_IMODE(info.st_mode), data.hex()]
        if sync:
            os.fsync(parent)
    return images


def _canonical(record):
    return (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def _digest(images):
    return sha256(_canonical(images)).hexdigest()


def _validate_images(images, names):
    if type(images) is not dict or set(images) != names:
        raise ValueError("invalid veto journal images")
    for name, image in images.items():
        if image is None:
            continue
        if not isinstance(image, list) or len(image) != 2:
            raise ValueError("invalid veto journal file image")
        mode, encoded = image
        if (
            type(mode) is not int
            or not 0 <= mode <= 0o777
            or mode & 0o022
            or not isinstance(encoded, str)
            or len(encoded) > 2 * WAKE_RECORD_BYTES
        ):
            raise ValueError("invalid veto journal file image")
        payload = bytes.fromhex(encoded)
        if payload.hex() != encoded:
            raise ValueError("noncanonical veto journal file image")
        if name == "sleep-intended" and not _valid_marker(read_wake_record(BytesIO(payload))):
            raise ValueError("invalid intentional-sleep image")


def _check_pending(authority, original):
    current = os.stat(VETO_PENDING, dir_fd=authority, follow_symlinks=False)
    if not os.path.samestat(original, current) or current.st_ctime_ns != original.st_ctime_ns or current.st_nlink != 1:
        raise PermissionError("veto journal instance changed")


def _apply_image(parent, name, image):
    if image is None:
        _clear_entry(parent, name, missing_ok=name == "DISABLE")
    else:
        mode, encoded = image
        if mode == 0o600:
            _write_entry(parent, name, bytes.fromhex(encoded))
        else:
            _write_entry(parent, name, bytes.fromhex(encoded), mode=mode)


def write_bastion_veto(home, *, disabled=None, sleep_intended=None, clear_generation=None, expected_authority=None):
    """Durably update DISABLE and/or the intentional-sleep marker as one transition.

    The caller provides the qualified bastion home with a seeded ready lock.
    Changes of either entry are optional. A clear requires the exact marker
    generation. Pending stays in place until the entries and the ready record
    are durable. An incomplete transition needs operator recovery before reuse.
    A supplied (device, inode) must match the opened authority directory.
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
        _check_authority_identity(authority, expected_authority)
        lock_fd, original_lock = _lock_ready(stack, authority, exclusive=True)
        config = _config_directory(stack, root) if disabled is not None else None
        if clear_generation is not None:
            current_marker = _sleep_marker(authority)
            if not _valid_marker(current_marker) or current_marker["generation"] != clear_generation:
                raise ValueError("intentional-sleep marker generation mismatch")

        after = {}
        if disabled is True:
            after["DISABLE"] = [0o600, ""]
        if payload is not None:
            after["sleep-intended"] = [0o600, payload.hex()]
        if clear_generation is not None:
            after["sleep-intended"] = None
        if disabled is False:
            after["DISABLE"] = None
        targets = {name: config if name == "DISABLE" else authority for name in after}
        before = _snapshot(targets)
        _validate_images(before, set(after))
        receipt = None

        def journal_bytes(identity):
            nonlocal receipt
            payload = _canonical(
                {
                    "schema": JOURNAL_SCHEMA,
                    "lock": _inode(original_lock),
                    "pending": identity,
                    "before": before,
                    "after": after,
                    "before_sha256": _digest(before),
                    "after_sha256": _digest(after),
                }
            )
            receipt = (payload, identity)
            return payload

        _check_lock(authority, original_lock)
        _write_entry(authority, VETO_PENDING, journal_bytes)
        journal_payload, pending = _read_entry(authority, VETO_PENDING, limit=JOURNAL_BYTES)
        if pending is None or receipt != (journal_payload, _inode(pending)):
            raise PermissionError("veto journal changed before mutation")
        if _snapshot(targets) != before:
            raise ValueError("veto preimage changed before mutation")
        _check_lock(authority, original_lock)
        _check_pending(authority, pending)
        _sync_lock_state(lock_fd, VETO_CHANGING)
        for name, parent in targets.items():
            _apply_image(parent, name, after[name])
        if _snapshot(targets) != after:
            raise ValueError("veto transition did not match the intended image")

        _check_lock(authority, original_lock)
        _check_pending(authority, pending)
        _sync_lock_state(lock_fd, VETO_READY)
        _check_lock(authority, original_lock)
        _check_pending(authority, pending)
        _clear_entry(authority, VETO_PENDING)


def _read_journal(authority, lock):
    payload, info = _read_entry(authority, VETO_PENDING, limit=JOURNAL_BYTES)
    if payload is None or stat.S_IMODE(info.st_mode) != 0o600:
        raise ValueError("missing or untrusted veto journal")
    try:
        record = json.loads(payload)
    except RecursionError as error:
        raise ValueError("invalid veto journal nesting") from error
    fields = {"schema", "lock", "pending", "before", "after", "before_sha256", "after_sha256"}
    if (
        type(record) is not dict
        or set(record) != fields
        or record["schema"] != JOURNAL_SCHEMA
        or _canonical(record["lock"]) != _canonical(_inode(lock))
        or _canonical(record["pending"]) != _canonical(_inode(info))
        or _canonical(record) != payload
    ):
        raise ValueError("invalid or foreign veto journal")
    before, after = record["before"], record["after"]
    if type(before) is not dict or not before or not set(before) <= VETO_ENTRIES:
        raise ValueError("invalid veto journal targets")
    names = set(before)
    _validate_images(before, names)
    _validate_images(after, names)
    if record["before_sha256"] != _digest(before) or record["after_sha256"] != _digest(after):
        raise ValueError("veto journal image digest mismatch")
    return before, after, info


def recover_bastion_veto(home):
    """Finalize an exact postimage or restore a recognized partial preimage.

    The caller supplies the qualified owner home. A legacy or incomplete
    journal, replaced lock, or unrecognized entry stays pending.
    """
    with ExitStack() as stack:
        root, _, authority = _authority_directories(stack, home)
        lock_fd, original_lock = _acquire_lock(stack, authority, exclusive=True)
        if os.read(lock_fd, len(VETO_CHANGING) + 1) not in {VETO_READY, VETO_CHANGING}:
            raise ValueError("unrecognized veto lock state")
        _check_lock(authority, original_lock)
        before, after, pending = _read_journal(authority, original_lock)
        config = _config_directory(stack, root) if "DISABLE" in before else None
        targets = {name: config if name == "DISABLE" else authority for name in before}
        current = _snapshot(targets)
        if current == after:
            selected, outcome = after, "postimage"
        elif all(current[name] in (before[name], after[name]) for name in targets):
            selected, outcome = before, "preimage"
        else:
            raise ValueError("unrecognized veto state during recovery")

        _check_lock(authority, original_lock)
        _check_pending(authority, pending)
        if current != selected:
            _sync_lock_state(lock_fd, VETO_CHANGING)
            for name, parent in targets.items():
                if current[name] != selected[name]:
                    _apply_image(parent, name, selected[name])
        if _snapshot(targets, sync=True) != selected:
            raise ValueError("veto recovery state did not match selected image")
        _check_lock(authority, original_lock)
        _check_pending(authority, pending)
        _sync_lock_state(lock_fd, VETO_READY)
        _check_lock(authority, original_lock)
        _check_pending(authority, pending)
        _clear_entry(authority, VETO_PENDING)
        return outcome
