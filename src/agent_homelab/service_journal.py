"""Descriptor-relative attempt journal from the parked #1836 Source review."""

from __future__ import annotations

import os
import re
import stat
from contextlib import contextmanager
from pathlib import Path
from secrets import compare_digest, token_hex
from uuid import uuid4

from .service_policy import CandidateError, parse_private_json
from .tailscale_policy import MAX_BODY, PolicyError, _directory, _json, _sha

_ETAG = re.compile(r"[a-f0-9]{64}")
_TOKEN = re.compile(r"[A-Za-z0-9._:-]{1,128}")


def _valid_version(etag: str, generation: str) -> bool:
    return (
        isinstance(etag, str) and _ETAG.fullmatch(etag) is not None
        and isinstance(generation, str) and _TOKEN.fullmatch(generation) is not None
        and generation != etag
    )


def _directory_identity(value: Path) -> dict:
    path = _directory(value)
    info = path.stat()
    return {"path": str(path), "device": info.st_dev, "inode": info.st_ino}


class _AttemptStore:
    """Keep journal operations on the descriptor for the approved directory."""

    def __init__(self, descriptor: int, identity: dict, digest: str):
        self.fd = descriptor
        self.identity = identity
        self.digest = digest

    def verify(self) -> None:
        try:
            if _directory_identity(Path(self.identity["path"])) != self.identity:
                raise PolicyError("SERVICE_ATTEMPT_DIRECTORY_DRIFT")
        except (OSError, PolicyError):
            raise PolicyError("SERVICE_ATTEMPT_DIRECTORY_DRIFT") from None

    def _name(self, action: str, kind: str) -> str:
        return f"{self.digest}.{action}.{kind}.json"

    def started(self, action: str) -> bool:
        try:
            os.stat(self._name(action, "attempt"), dir_fd=self.fd, follow_symlinks=False)
        except FileNotFoundError:
            return False
        return True

    def write(self, action: str, kind: str, data: dict) -> None:
        self.verify()
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        descriptor = os.open(self._name(action, kind), flags, 0o600, dir_fd=self.fd)
        with os.fdopen(descriptor, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(_json(data))
            stream.flush()
            os.fsync(stream.fileno())
        os.fsync(self.fd)
        self.verify()

    def confirmed(self, action: str, supplied: dict | None) -> dict:
        try:
            self.verify()
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            descriptor = os.open(self._name(action, "receipt"), flags, dir_fd=self.fd)
            with os.fdopen(descriptor, "rb") as stream:
                info = os.fstat(stream.fileno())
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                        or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
                    raise PolicyError("SERVICE_ATTEMPT_HELD")
                payload = stream.read(MAX_BODY + 1)
            if len(payload) > MAX_BODY:
                raise PolicyError("SERVICE_ATTEMPT_HELD")
            record = parse_private_json(payload)
            stored_key_hash = record.pop("receipt_key_sha256")
            if (
                not isinstance(supplied, dict) or not isinstance(supplied.get("receipt_key"), str)
                or not compare_digest(stored_key_hash, _sha(supplied["receipt_key"].encode()))
                or {**record, "receipt_key": supplied["receipt_key"]} != supplied
                or record.get("plan_sha256") != self.digest or not self.started(action)
                or not _valid_version(record.get("applied_etag"), record.get("applied_generation"))
            ):
                raise PolicyError("SERVICE_ATTEMPT_HELD")
            self.verify()
            return supplied
        except (CandidateError, KeyError, OSError, PolicyError, TypeError):
            raise PolicyError("SERVICE_ATTEMPT_HELD") from None


@contextmanager
def _attempt_store(plan: dict, digest: str):
    identity = plan["transaction_directory"]
    path = Path(identity["path"])
    try:
        fd = os.open(_directory(path), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        raise PolicyError("SERVICE_ATTEMPT_DIRECTORY_DRIFT") from None
    try:
        info = os.fstat(fd)
        if (
            info.st_dev != identity["device"] or info.st_ino != identity["inode"]
            or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700
        ):
            raise PolicyError("SERVICE_ATTEMPT_DIRECTORY_DRIFT")
        store = _AttemptStore(fd, identity, digest)
        store.verify()
        yield store
    finally:
        os.close(fd)


def journal_write(store: _AttemptStore, action: str, claim: dict, apply):
    """Record entry before the effect and return a capability only after receipt fsync."""
    operation_id = uuid4().hex
    record = {**claim, "plan_sha256": store.digest, "operation_id": operation_id}
    try:
        store.write(action, "attempt", record)
    except OSError:
        raise PolicyError("SERVICE_ATTEMPT_HELD") from None
    try:
        receipt = {**record, **apply(operation_id)}
        key = token_hex(32)
        store.write(action, "receipt", {**receipt, "receipt_key_sha256": _sha(key.encode())})
        return {**receipt, "receipt_key": key}
    except (OSError, PolicyError):
        raise PolicyError("SERVICE_WRITE_UNCERTAIN") from None
