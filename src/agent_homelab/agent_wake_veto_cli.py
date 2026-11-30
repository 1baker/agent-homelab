"""Fixed bastion veto operations for the separately qualified host packet."""

import json
import os
import re
import stat
import sys
from contextlib import ExitStack, contextmanager
from fcntl import LOCK_EX, LOCK_NB, flock
from select import select
from time import monotonic, time_ns
from uuid import uuid4

from .agent_wake import FRESH_SECONDS, WAKE_RECORD_BYTES
from .agent_wake_bastion_reader import _qualified_home
from .agent_wake_veto import (
    VETO_LOCK,
    VETO_PENDING,
    VETO_READY,
    _authority_directories,
    _check_lock,
    _clear_entry,
    _lock_ready,
    _owned_directory,
    _sync_lock_state,
    _valid_marker,
    _write_entry,
    write_bastion_veto,
)

ROLES = frozenset({"provision", "sleep-publish", "disable", "sleep-clear", "recover"})
PUBLICATION_RECEIPT = "sleep-publication.json"
NEXT_INPUT_RECEIPT = "sleep-next-input.json"
PROOF_INPUT_SECONDS = 2
TERMINAL_PROOF_LIMIT = 4096
TERMINAL_PROOF_WARN = TERMINAL_PROOF_LIMIT - TERMINAL_PROOF_LIMIT // 5
TERMINAL_PROOF_PATTERN = re.compile(r"sleep-cleared-[0-9a-f]{32}\.json")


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


@contextmanager
def _receipt_authority(home):
    with ExitStack() as stack:
        _, state, authority = _authority_directories(stack, home)
        original = os.fstat(authority)
        if stat.S_IMODE(original.st_mode) != 0o700:
            raise PermissionError("untrusted sleep receipt directory")
        # The directory lock serializes the receipt protocol. The writer
        # continues to own its separate veto.lock transaction.
        flock(authority, LOCK_EX | LOCK_NB)

        def check():
            current = os.stat("agent-wake", dir_fd=state, follow_symlinks=False)
            if (
                not os.path.samestat(original, current)
                or current.st_uid != os.geteuid()
                or stat.S_IMODE(current.st_mode) != 0o700
            ):
                raise PermissionError("sleep receipt directory changed")

        check()
        yield authority, (original.st_dev, original.st_ino), check
        check()


def _check_receipt(authority, name, expected):
    try:
        current = os.stat(name, dir_fd=authority, follow_symlinks=False)
    except FileNotFoundError:
        if expected is None:
            return
        raise
    if expected is None or not os.path.samestat(expected, current) or expected.st_ctime_ns != current.st_ctime_ns:
        raise PermissionError("sleep receipt instance changed")


def _receipt_bytes(record):
    return (json.dumps(record, separators=(",", ":")) + "\n").encode("ascii")


def _decode_receipt(payload):
    try:
        receipt = json.loads(payload)
    except RecursionError as error:
        raise ValueError("invalid sleep receipt nesting") from error
    if type(receipt) is not dict or _receipt_bytes(receipt) != payload:
        raise ValueError("invalid or changed sleep receipt")
    return receipt


def _read_proof_input():
    """Read one complete, bounded proof. A partial stream never reaches the writer."""
    fd = sys.stdin.fileno()
    deadline = monotonic() + PROOF_INPUT_SECONDS
    payload = bytearray()
    while True:
        remaining = deadline - monotonic()
        if remaining <= 0 or not select([fd], [], [], remaining)[0]:
            raise TimeoutError("Windows input proof timed out")
        chunk = os.read(fd, WAKE_RECORD_BYTES + 1 - len(payload))
        if not chunk:
            if monotonic() >= deadline:
                raise TimeoutError("Windows input proof timed out")
            return bytes(payload)
        payload.extend(chunk)
        if len(payload) > WAKE_RECORD_BYTES:
            raise ValueError("Windows input proof exceeds size limit")


def _read_receipt(authority, name, *, missing_ok=False):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        fd = os.open(name, flags, dir_fd=authority)
    except FileNotFoundError:
        if missing_ok:
            return None, None
        raise
    with os.fdopen(fd, "rb") as stream:
        original = os.fstat(fd)
        if (
            not stat.S_ISREG(original.st_mode)
            or original.st_uid != os.geteuid()
            or original.st_nlink != 1
            or stat.S_IMODE(original.st_mode) != 0o600
            or original.st_size > WAKE_RECORD_BYTES
        ):
            raise PermissionError("untrusted sleep receipt")
        payload = stream.read(WAKE_RECORD_BYTES + 1)
        if len(payload) != original.st_size:
            raise ValueError("sleep receipt changed while reading")
        receipt = _decode_receipt(payload)
        _check_receipt(authority, name, original)
        return receipt, original


def _valid_publication(receipt):
    return _valid_marker(receipt) and re.fullmatch(r"[0-9a-f]{32}", receipt["generation"]) is not None


def _valid_capture(receipt):
    return (
        type(receipt) is dict
        and set(receipt) == {"publication", "captured_at"}
        and _valid_publication(receipt["publication"])
        and type(receipt["captured_at"]) is int
        and receipt["captured_at"] >= receipt["publication"]["at"]
    )


def _fresh_capture(receipt, now):
    return _valid_capture(receipt) and 0 <= now - receipt["captured_at"] <= FRESH_SECONDS


def _check_terminal_capacity(authority):
    retained = 0
    with os.scandir(authority) as entries:
        for entry in entries:
            if TERMINAL_PROOF_PATTERN.fullmatch(entry.name):
                retained += 1
                if retained >= TERMINAL_PROOF_LIMIT:
                    raise ValueError("terminal proof retention ceiling reached")
    if retained + 1 >= TERMINAL_PROOF_WARN:
        print("veto terminal proof retention requires review", file=sys.stderr, flush=True)


def _receipt_operation(home, role, *, proof=None):
    with _receipt_authority(home) as (authority, identity, check_directory):
        now = time_ns() // 1_000_000_000
        if role == "sleep-publish":
            prior, prior_identity = _read_receipt(authority, PUBLICATION_RECEIPT, missing_ok=True)
            if prior is not None and not _valid_publication(prior):
                raise ValueError("invalid prior sleep publication receipt")
            publication = {"generation": uuid4().hex, "at": now}
            check_directory()
            write_bastion_veto(home, sleep_intended=publication, expected_authority=identity)
            check_directory()
            _check_receipt(authority, PUBLICATION_RECEIPT, prior_identity)
            receipt = _receipt_bytes(publication)
            _write_entry(authority, PUBLICATION_RECEIPT, receipt)
            return receipt.decode("ascii").rstrip("\n")

        publication, publication_identity = _read_receipt(authority, PUBLICATION_RECEIPT)
        if not _valid_publication(publication) or publication["at"] > now:
            raise ValueError("invalid sleep publication receipt")
        terminal = f"sleep-cleared-{publication['generation']}.json"
        _check_receipt(authority, terminal, None)
        _check_terminal_capacity(authority)

        if proof is not None:
            supplied = _decode_receipt(proof)
            if not _fresh_capture(supplied, now) or supplied["publication"] != publication:
                raise ValueError("submitted input proof does not qualify for clearance")
            check_directory()
            _check_receipt(authority, PUBLICATION_RECEIPT, publication_identity)
            _require_no_pending(authority)
            # An existing proof is evidence of an earlier attempt, even if its bytes match.
            _write_entry(authority, NEXT_INPUT_RECEIPT, proof, replace=False)

        capture, capture_identity = _read_receipt(authority, NEXT_INPUT_RECEIPT)
        if proof is not None and capture != supplied:
            raise ValueError("staged input proof changed")
        check_directory()
        _check_receipt(authority, PUBLICATION_RECEIPT, publication_identity)
        _check_receipt(authority, NEXT_INPUT_RECEIPT, capture_identity)
        if not _fresh_capture(capture, time_ns() // 1_000_000_000) or capture["publication"] != publication:
            raise ValueError("input capture does not qualify for clearance")
        write_bastion_veto(home, clear_generation=publication["generation"], expected_authority=identity)
        check_directory()
        _check_receipt(authority, PUBLICATION_RECEIPT, publication_identity)
        _check_receipt(authority, NEXT_INPUT_RECEIPT, capture_identity)
        _write_entry(authority, terminal, _receipt_bytes(capture), replace=False)
        recorded, terminal_identity = _read_receipt(authority, terminal)
        if recorded != capture:
            raise ValueError("terminal proof changed")
        _check_receipt(authority, PUBLICATION_RECEIPT, publication_identity)
        _clear_entry(authority, PUBLICATION_RECEIPT)
        _check_receipt(authority, NEXT_INPUT_RECEIPT, capture_identity)
        _check_receipt(authority, terminal, terminal_identity)
        _clear_entry(authority, NEXT_INPUT_RECEIPT)
        _check_receipt(authority, terminal, terminal_identity)
        return "cleared"


def main():
    args = sys.argv[1:]
    if len(args) != 1 or args[0] not in ROLES:
        print("invalid veto role", file=sys.stderr)
        return 2
    role = args[0]
    if role == "recover":
        print("veto role held", file=sys.stderr)
        return 1

    try:
        home = _qualified_home()
        if role == "provision":
            _provision(home)
            receipt = "provisioned"
        elif role == "disable":
            write_bastion_veto(home, disabled=True)
            receipt = "disabled"
        elif role == "sleep-clear":
            receipt = _receipt_operation(home, role, proof=_read_proof_input())
        else:
            receipt = _receipt_operation(home, role)
        print(receipt, flush=True)
    except (OSError, ValueError):
        print("veto operation unconfirmed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
