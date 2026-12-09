"""Build owner-only Traefik middleware overlays from local file references."""

from __future__ import annotations

import json
import os
import re
import stat
import tempfile
from collections.abc import Mapping
from pathlib import Path

from .deploy_tree import PRIVATE_PREFIX, PRIVATE_SUFFIX

HEADER_NAME = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]+")
RESERVED_HEADERS = {"host", "origin", "authorization", "cookie", "connection", "upgrade",
                    "content-length", "transfer-encoding", "te", "trailer", "keep-alive"}
MAX_HEADER_BYTES = 4096


class PrivateHeaderError(ValueError):
    """A private overlay could not be written safely."""


def allowed_private_header(name: str) -> bool:
    return bool(HEADER_NAME.fullmatch(name)) and not (
        name.lower() in RESERVED_HEADERS or name.lower().startswith(("x-forwarded-", "proxy-"))
    )


def private_header_middleware(service: str) -> str:
    return f"private-headers-{service}"


def _read_header(secret_path: str | Path) -> str:
    try:
        fd = os.open(secret_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as source:
            details = os.fstat(source.fileno())
            if (
                not stat.S_ISREG(details.st_mode) or details.st_uid != os.geteuid()
                or stat.S_IMODE(details.st_mode) & 0o077
            ):
                raise PrivateHeaderError("Private header input must be an owner-only regular file")
            raw = source.read(MAX_HEADER_BYTES + 1)
    except OSError:
        raise PrivateHeaderError("Private header input is unavailable") from None
    # Accept an optional final newline from a file written by a secret manager.
    value = raw.removesuffix(b"\r\n").removesuffix(b"\n")
    if (
        len(raw) > MAX_HEADER_BYTES or not value or b"{{" in value
        or any(byte < 33 or byte > 126 for byte in value)
    ):
        raise PrivateHeaderError("Invalid private header value")
    return value.decode("ascii")


def write_private_header_overlay(
    secret_path: str | Path | Mapping[str, str | Path],
    out_path: str | Path,
    *,
    header_name: str = "X-Remote-View-Proxy-Secret",
) -> None:
    """Write one service overlay as the Traefik UID, without emitting the value elsewhere."""
    output = Path(out_path)
    match = re.fullmatch(rf"{PRIVATE_PREFIX}([a-z0-9][a-z0-9-]*){re.escape(PRIVATE_SUFFIX)}", output.name)
    if not match:
        raise PrivateHeaderError("Private overlay filename must match zz-private-<service>.yml")
    references = secret_path if isinstance(secret_path, Mapping) else {header_name: secret_path}
    if (
        not references or any(not allowed_private_header(name) for name in references)
        or len({name.lower() for name in references}) != len(references)
    ):
        raise PrivateHeaderError("Invalid private header names")
    if output.is_symlink() or output.resolve() in {Path(path).resolve() for path in references.values()}:
        raise PrivateHeaderError("Unsafe private overlay destination")

    headers = {name: _read_header(path) for name, path in references.items()}
    middleware = private_header_middleware(match[1])
    overlay = {"http": {"middlewares": {middleware: {"headers": {"customRequestHeaders": headers}}}}}
    # JSON is valid YAML. The input check disallows Go template delimiters.
    encoded = json.dumps(overlay, indent=2)
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile("w", dir=output.parent, suffix=".tmp", delete=False) as handle:
            temporary = Path(handle.name)
            os.fchmod(handle.fileno(), 0o600)
            handle.write(encoded + "\n")
        temporary.replace(output)
    except OSError:
        raise PrivateHeaderError("Could not write private header overlay") from None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
