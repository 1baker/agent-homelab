"""Read one qualified bastion veto response through a fixed deployment binding."""

import json
import os
import re
import stat
import sys
from hashlib import sha256
from pathlib import Path

from .agent_wake import read_wake_record
from .agent_wake_veto_wire import encode_bastion_veto_response

BINDING_PATH = Path("/etc/agent-homelab/agent-wake-veto.json")
# The separately reviewed deployment pins the exact manifest digest here.
REVIEWED_BINDING_SHA256: str | None = None
SHA256 = re.compile(r"[0-9a-f]{64}")
WRITER_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
AUTHORITY_SUFFIX = (".local", "state", "agent-wake")


def _read_binding():
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(BINDING_PATH, flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise PermissionError("untrusted bastion veto binding")
        return read_wake_record(stream)


def _qualified_home():
    expected = REVIEWED_BINDING_SHA256
    if not isinstance(expected, str) or not SHA256.fullmatch(expected):
        raise ValueError("bastion veto binding is unconfigured")

    binding = _read_binding()
    if type(binding) is not dict or set(binding) != {"authority_dir", "writers", "sha256"}:
        raise ValueError("invalid bastion veto binding")
    authority_dir = binding["authority_dir"]
    if type(authority_dir) is not str or any(ord(char) < 32 or ord(char) == 127 for char in authority_dir):
        raise ValueError("invalid bastion authority directory")
    authority = Path(authority_dir)
    if (
        authority.anchor != "/"
        or str(authority) != authority_dir
        or ".." in authority.parts
        or len(authority.parts) <= 4
        or authority.parts[-3:] != AUTHORITY_SUFFIX
    ):
        raise ValueError("invalid bastion authority directory")

    writers = binding["writers"]
    if (
        type(writers) is not dict
        or not writers
        or any(
            not WRITER_NAME.fullmatch(name) or type(digest) is not str or not SHA256.fullmatch(digest)
            for name, digest in writers.items()
        )
    ):
        raise ValueError("invalid coordinated-writer inventory")

    claims = {"authority_dir": authority_dir, "writers": writers}
    canonical = json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("ascii")
    if binding["sha256"] != expected or sha256(canonical).hexdigest() != expected:
        raise ValueError("bastion veto binding does not match the reviewed digest")
    return authority.parents[2]


def main():
    """Write one response to stdout on success, or return a nonzero status."""
    if len(sys.argv) != 1:
        return 2
    try:
        home = _qualified_home()
        response = encode_bastion_veto_response(home, writer_protocol_verified=True)
        if sys.stdout.buffer.write(response) != len(response):
            return 1
        sys.stdout.buffer.flush()
    except (OSError, ValueError):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
