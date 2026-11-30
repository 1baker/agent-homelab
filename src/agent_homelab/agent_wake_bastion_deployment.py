"""Render the fixed bastion binding for an offline deployment review."""

import json
from dataclasses import dataclass
from hashlib import sha256
from pathlib import PurePosixPath

from .agent_wake import WAKE_RECORD_BYTES
from .agent_wake_bastion_reader import AUTHORITY_SUFFIX, BINDING_PATH, SHA256, WRITER_NAME
from .agent_wake_veto import VETO_READY

REQUIRED_WRITERS = frozenset({"sleep-publish", "sleep-clear", "disable", "provision", "recovery"})
_UNCONFIGURED_PIN = b"\nREVIEWED_BINDING_SHA256: str | None = None\n"


@dataclass(frozen=True)
class BastionDeployment:
    manifest_path: PurePosixPath
    manifest: bytes
    reader_source: bytes
    state_directory: PurePosixPath
    config_directory: PurePosixPath
    maintenance_directory: PurePosixPath
    lock_bytes: bytes
    lock_mode: int


def render_bastion_deployment(
    *, home: str, writers: dict[str, str], reader_source: bytes, reviewed_reader_sha256: str
) -> BastionDeployment:
    """Render bytes and placement from explicitly reviewed writer and reader inputs.

    Each required operation names its qualified writer digest. A shared writer
    can cover multiple operations and may have the same digest in those roles.
    Any additional coordinated writers must appear in the supplied inventory.
    The operational reviewer still verifies the inventory against actual writers.
    Installers must retain one stable lock inode and never enable a reader over
    incomplete or pending authority state.
    """
    if type(home) is not str or any(ord(char) < 32 or ord(char) == 127 for char in home):
        raise ValueError("invalid bastion authority home")
    root = PurePosixPath(home)
    if root.anchor != "/" or str(root) != home or len(root.parts) < 2 or ".." in root.parts:
        raise ValueError("invalid bastion authority home")

    if type(writers) is not dict or not REQUIRED_WRITERS <= writers.keys():
        raise ValueError("incomplete coordinated writer inventory")
    inventory = writers.copy()
    if any(
        type(name) is not str
        or not WRITER_NAME.fullmatch(name)
        or type(digest) is not str
        or not SHA256.fullmatch(digest)
        for name, digest in inventory.items()
    ):
        raise ValueError("invalid coordinated writer digest or name")

    if (
        type(reader_source) is not bytes
        or type(reviewed_reader_sha256) is not str
        or sha256(reader_source).hexdigest() != reviewed_reader_sha256
    ):
        raise ValueError("source does not match the reviewed reader")
    if reader_source.count(_UNCONFIGURED_PIN) != 1:
        raise ValueError("expected one unconfigured reader pin declaration")

    authority = root.joinpath(*AUTHORITY_SUFFIX)
    claims = {"authority_dir": str(authority), "writers": inventory}
    canonical = json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("ascii")
    digest = sha256(canonical).hexdigest()
    manifest = (json.dumps({**claims, "sha256": digest}, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
    if len(manifest) > WAKE_RECORD_BYTES:
        raise ValueError("bastion binding exceeds the reader's size limit")

    pin = f'\nREVIEWED_BINDING_SHA256: str | None = "{digest}"\n'.encode("ascii")
    return BastionDeployment(
        manifest_path=PurePosixPath(BINDING_PATH),
        manifest=manifest,
        reader_source=reader_source.replace(_UNCONFIGURED_PIN, pin, 1),
        state_directory=authority,
        config_directory=root / ".config" / "agent-wake",
        maintenance_directory=authority.parent / "maintenance",
        lock_bytes=VETO_READY,
        lock_mode=0o600,
    )
