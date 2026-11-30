"""Capture a generation-bound proof from a qualified Windows return event."""

import json
import re
from threading import Lock
from time import time_ns

from .agent_wake import FRESH_SECONDS
from .agent_wake_windows_identity import verify_windows_owner

PBT_APMSUSPEND = 0x0004
PBT_APMRESUMESUSPEND = 0x0007
PBT_APMRESUMEAUTOMATIC = 0x0012
MAX_EPOCH_SECONDS = 2**63 - 1


def _epoch_seconds():
    return time_ns() // 1_000_000_000


class WindowsReturnObserver:
    """Bind one confirmed publication for the lifetime of its return observer.

    The Windows adapter must bind callbacks to this instance before a sleep
    transition and timestamp them when observed. For shutdown it must recover
    the original local publication and qualify a new local console logon and
    boot. The observer emits only the private bastion receipt bytes.
    """

    def __init__(self, publication, *, action, published_boot_at, expected_sid, read_clock=_epoch_seconds):
        if (
            type(publication) is not dict
            or set(publication) != {"generation", "at"}
            or type(publication["generation"]) is not str
            or re.fullmatch(r"[0-9a-f]{32}", publication["generation"]) is None
            or type(publication["at"]) is not int
            or type(published_boot_at) is not int
            or not 0 < published_boot_at <= publication["at"] <= MAX_EPOCH_SECONDS
        ):
            raise ValueError("invalid confirmed sleep publication")
        if (
            type(action) is not str
            or action not in ("sleep", "shutdown")
            or type(expected_sid) is not str
            or not expected_sid
        ):
            raise ValueError("invalid Windows return observer binding")
        self._generation = publication["generation"]
        self._published_at = publication["at"]
        self._action = action
        self._sid = expected_sid
        self._clock = read_clock
        self._suspended_at = None
        self._emitted = False
        self._lock = Lock()

    def _qualified_observation(self, observed_at):
        if not verify_windows_owner(self._sid):
            return False
        try:
            now = self._clock()
        except (OSError, ValueError):
            return False
        return (
            type(observed_at) is int
            and type(now) is int
            and self._published_at <= observed_at <= now <= MAX_EPOCH_SECONDS
            and 0 <= now - observed_at <= FRESH_SECONDS
        )

    def _capture(self, observed_at):
        proof = {
            "publication": {"generation": self._generation, "at": self._published_at},
            "captured_at": observed_at,
        }
        encoded = (json.dumps(proof, separators=(",", ":")) + "\n").encode("ascii")
        self._emitted = True
        return encoded

    def power_event(self, code, observed_at):
        """Observe a trusted OS notification for this already bound publication."""
        with self._lock:
            if self._action != "sleep" or self._emitted or type(code) is not int:
                return None
            if code == PBT_APMSUSPEND:
                self._suspended_at = observed_at if self._qualified_observation(observed_at) else None
                return None
            if code != PBT_APMRESUMESUSPEND or self._suspended_at is None:
                return None
            suspended_at, self._suspended_at = self._suspended_at, None
            if type(observed_at) is not int or observed_at < suspended_at:
                return None
            if self._qualified_observation(observed_at):
                return self._capture(observed_at)
            return None

    def console_login(self, *, boot_at, logon_at, authenticated_console):
        """Observe a qualified new local console logon after shutdown."""
        with self._lock:
            if (
                self._action != "shutdown"
                or self._emitted
                or authenticated_console is not True
                or type(boot_at) is not int
                or type(logon_at) is not int
                or not self._published_at < boot_at <= logon_at
            ):
                return None
            if self._qualified_observation(logon_at):
                return self._capture(logon_at)
            return None
