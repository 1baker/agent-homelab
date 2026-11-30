"""Preserve one Windows return proof and its attempt across worker restarts."""

import json
import re
from io import BytesIO

from .agent_wake import FRESH_SECONDS, WAKE_RECORD_BYTES, read_wake_record
from .agent_wake_windows_input import MAX_EPOCH_SECONDS, _epoch_seconds
from .agent_wake_wsl_transport import ClearConfirmation

SCHEMA = 1
_FIELDS = {"schema", "publication", "action", "published_boot_at", "state", "proof"}


def _encode(record):
    return (json.dumps(record, separators=(",", ":")) + "\n").encode("ascii")


def _decode(payload):
    if type(payload) is not bytes or not 0 < len(payload) <= WAKE_RECORD_BYTES:
        raise ValueError("invalid Windows proof record size or type")
    record = read_wake_record(BytesIO(payload))
    if type(record) is not dict or _encode(record) != payload:
        raise ValueError("invalid canonical Windows proof record")
    return record


def _valid_publication(publication):
    return (
        type(publication) is dict
        and set(publication) == {"generation", "at"}
        and type(publication["generation"]) is str
        and re.fullmatch(r"[0-9a-f]{32}", publication["generation"]) is not None
        and type(publication["at"]) is int
        and 0 < publication["at"] <= MAX_EPOCH_SECONDS
    )


def _valid_proof(proof, publication):
    return (
        type(proof) is dict
        and set(proof) == {"publication", "captured_at"}
        and _valid_publication(proof["publication"])
        and proof["publication"] == publication
        and type(proof["captured_at"]) is int
        and publication["at"] <= proof["captured_at"] <= MAX_EPOCH_SECONDS
    )


def _validate_record(record):
    if (
        set(record) != _FIELDS
        or type(record["schema"]) is not int
        or record["schema"] != SCHEMA
        or not _valid_publication(record["publication"])
        or type(record["action"]) is not str
        or record["action"] not in ("sleep", "shutdown")
        or type(record["published_boot_at"]) is not int
        or not 0 < record["published_boot_at"] <= record["publication"]["at"]
        or record["state"] not in ("armed", "captured", "attempted", "confirmed")
    ):
        raise ValueError("invalid Windows proof journal")
    proof = record["proof"]
    if record["state"] in ("armed", "confirmed"):
        if proof is not None:
            raise ValueError("unexpected proof in Windows proof journal")
    elif not _valid_proof(proof, record["publication"]):
        raise ValueError("invalid proof in Windows proof journal")


class WindowsProofJournal:
    """Use a prequalified private store for one publication's local state.

    The store loads exact bytes or positive initial absence and provides atomic
    compare-and-replace. Its replace method returns True only when the new bytes
    are durable. Path, owner and ACL qualification belong to the native store.
    An attempted record is held for recovery regardless of process lifetime.
    """

    def __init__(self, store, *, read_clock=_epoch_seconds):
        self._store = store
        self._clock = read_clock

    def _load(self):
        payload = self._store.load()
        if payload is None:
            return None, None
        record = _decode(payload)
        _validate_record(record)
        return payload, record

    def snapshot(self):
        """Return the decoded private state for the owning worker."""
        return self._load()[1]

    def _persist(self, previous, record):
        _validate_record(record)
        payload = _encode(record)
        if self._store.replace(previous, payload) is not True:
            raise OSError("durable Windows proof journal transition unconfirmed")
        return payload

    def arm(self, publication, *, action, published_boot_at):
        """Bind an already confirmed publication after the previous one.

        Publication timestamps have whole-second resolution. A tie provides no
        ordering evidence and must leave the confirmed record in place.
        """
        previous, current = self._load()
        if not _valid_publication(publication):
            raise ValueError("invalid confirmed Windows sleep publication")
        if current is not None:
            if current["state"] != "confirmed":
                raise ValueError("Windows proof journal has an unresolved publication")
            old = current["publication"]
            if publication["generation"] == old["generation"] or publication["at"] <= old["at"]:
                raise ValueError("Windows sleep publication already recorded or stale")
        self._persist(
            previous,
            {
                "schema": SCHEMA,
                "publication": dict(publication),
                "action": action,
                "published_boot_at": published_boot_at,
                "state": "armed",
                "proof": None,
            },
        )

    def capture(self, payload):
        """Preserve the byte-exact proof already captured by the armed observer."""
        previous, current = self._load()
        if current is None or current["state"] != "armed":
            raise ValueError("Windows proof capture requires an armed publication")
        proof = _decode(payload)
        self._persist(previous, {**current, "state": "captured", "proof": proof})

    def deliver(self, send):
        """Persist the one attempt, then call the fixed sender with the proof."""
        previous, current = self._load()
        if current is None or current["state"] != "captured":
            raise ValueError("Windows proof delivery requires a captured, unattempted proof")
        proof = current["proof"]
        now = self._clock()
        if type(now) is not int or not 0 <= now - proof["captured_at"] <= FRESH_SECONDS:
            raise ValueError("Windows return proof is not fresh")
        attempted = self._persist(previous, {**current, "state": "attempted"})
        result = send(_encode(proof))
        if type(result) is not ClearConfirmation or type(result.retention_warning) is not bool:
            raise ValueError("Windows proof delivery lacks exact clearance confirmation")
        self._persist(attempted, {**current, "state": "confirmed", "proof": None})
        return result
