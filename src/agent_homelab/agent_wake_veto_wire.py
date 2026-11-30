"""Encode a qualified bastion veto response for the Windows observation callback."""

import json
from io import BytesIO

from .agent_wake import WAKE_RECORD_BYTES, read_wake_record


def _validate_entries(entries):
    if (
        type(entries) is not dict
        or set(entries) != {"disabled", "sleep_intended", "lock_present"}
        or type(entries["disabled"]) is not bool
        or type(entries["lock_present"]) is not bool
    ):
        raise ValueError("invalid bastion veto entries")

    marker = entries["sleep_intended"]
    if marker is not None and (
        type(marker) is not dict
        or set(marker) != {"generation", "at"}
        or type(marker["generation"]) is not str
        or not marker["generation"]
        or type(marker["at"]) is not int
        or marker["at"] < 0
    ):
        raise ValueError("invalid intentional-sleep marker")


def encode_bastion_veto_response(home, *, writer_protocol_verified=False):
    """Return one LF-terminated response made from a single qualified read."""
    # Only the producer uses the POSIX lock reader. The decoder runs on Windows.
    from .agent_wake_veto import read_bastion_entries

    entries = read_bastion_entries(home, writer_protocol_verified=writer_protocol_verified)
    _validate_entries(entries)
    response = (json.dumps(entries, separators=(",", ":")) + "\n").encode("ascii")
    if len(response) > WAKE_RECORD_BYTES:
        raise ValueError("bastion veto response exceeds size limit")
    return response


def decode_bastion_veto_response(response):
    """Decode a complete response already received from the qualified transport.

    The Windows observation applies the local clock. Parsing errors propagate
    to that observation as UNKNOWN.
    """
    if type(response) is not bytes or len(response) > WAKE_RECORD_BYTES:
        raise ValueError("invalid bastion veto response size or type")
    if not response.endswith(b"\n") or b"\n" in response[:-1]:
        raise ValueError("bastion veto response must be exactly one complete line")

    entries = read_wake_record(BytesIO(response))
    _validate_entries(entries)
    return entries
