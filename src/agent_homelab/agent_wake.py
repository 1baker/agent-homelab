"""Content-free #364 busy, ordinary-wake and Windows system-awake policies.

Times are integer seconds on a qualified continuous clock. Readers supply a
complete observation or unknown. No timer, network transport or wake sender.
"""

import json
from concurrent.futures import Future, wait
from queue import SimpleQueue
from threading import Thread
from time import monotonic
from typing import NamedTuple

REASONS = ("turn", "handoff", "pro", "helper", "waiter")
FRESH_SECONDS = 300
WAKE_RECORD_BYTES = 4096
ES_CONTINUOUS = 0x80000000
ES_SYSTEM_REQUIRED = 1
BUSY_INPUT_FIELDS = {
    "at",
    "seq",
    "turns",
    "live_handoff_age",
    "pro_pending",
    "helpers_active",
    "claude_unclaimed",
    "claude_running",
}


class BastionVeto(NamedTuple):
    flags: tuple[bool | None, bool | None, bool | None]
    stale_sleep_marker: bool


UNKNOWN_VETO = BastionVeto((None, None, None), False)


def _nonnegative(value):
    return type(value) is int and value >= 0


def busy_state(*, now, seq, turns, live_handoff_age, pro_pending, helpers_active, claude_unclaimed, claude_running):
    """Input turns are (age, disposition); an empty collection means no turns.

    The observer counts only unclaimed handoffs for live recipients. A known
    empty handoff set can be represented by an age of 3600 or greater. The
    Claude inputs cover both sessions and waiters; being armed is irrelevant.
    """
    if (
        not all(map(_nonnegative, (now, seq, live_handoff_age, pro_pending, helpers_active, claude_unclaimed)))
        or type(claude_running) is not bool
    ):
        return None
    if not isinstance(turns, (tuple, list)):
        return None
    recent_work = False
    for turn in turns:
        if (
            not isinstance(turn, (tuple, list))
            or len(turn) != 2
            or not _nonnegative(turn[0])
            or turn[1] not in ("work", "nudge_no_work", "nudge_blocked")
        ):
            return None
        if turn[1] == "work" and turn[0] < 600:
            recent_work = True
    active = (
        recent_work,
        live_handoff_age < 3600,
        pro_pending > 0,
        helpers_active > 0,
        claude_unclaimed > 0 or claude_running,
    )
    reasons = [reason for reason, present in zip(REASONS, active, strict=True) if present]
    return dict(at=now, seq=seq, reasons=reasons, busy=bool(reasons))


def collect_busy_snapshot(*, now, read_inputs):
    """Serialize a qualified metadata view at its original observation time.

    The caller binds the reader and supplies its continuous-clock comparison
    time. Reader I/O and decode failures and unencodable states yield None
    (UNKNOWN), which must never be published as idle.
    """
    if not _nonnegative(now):
        return None
    try:
        inputs = read_inputs()
    except (OSError, ValueError):
        return None
    if type(inputs) is not dict or set(inputs) != BUSY_INPUT_FIELDS:
        return None
    fields = inputs.copy()
    at = fields.pop("at")
    if not _nonnegative(at) or not 0 <= now - at <= FRESH_SECONDS:
        return None
    state = busy_state(now=at, **fields)
    if state is None:
        return None
    try:
        return (json.dumps(state, separators=(",", ":"), allow_nan=False) + "\n").encode("ascii")
    except ValueError:
        return None


def _valid(state):
    if type(state) is not dict or set(state) != {"at", "seq", "busy", "reasons"}:
        return False
    reasons = state["reasons"]
    return (
        _nonnegative(state["at"])
        and _nonnegative(state["seq"])
        and type(reasons) is list
        and all(reason in REASONS for reason in reasons)
        and len(set(reasons)) == len(reasons)
        and state["busy"] is bool(reasons)
    )


def fresh_snapshot(now, state):
    """Check the shared C1 schema and inclusive freshness boundary."""
    return _nonnegative(now) and _valid(state) and 0 <= now - state["at"] <= FRESH_SECONDS


def _unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate wake record fields")
    return fields


def read_wake_record(stream):
    """Decode one bounded JSON record from an already-open binary stream."""
    payload = stream.read(WAKE_RECORD_BYTES + 1)
    if len(payload) > WAKE_RECORD_BYTES:
        raise ValueError("wake record exceeds size limit")
    try:
        return json.loads(payload.decode("utf-8"), object_pairs_hook=_unique_fields)
    except RecursionError as exc:
        raise ValueError("wake record nesting exceeds the parser limit") from exc


def inspect_bastion_veto(*, now, read_entries, pc_reachable=False, pc_state=None):
    """Read all authoritative veto entries for this decision.

    A qualified reader returns disabled/lock_present booleans and the
    sleep_intended marker record or explicit None for confirmed absence.
    Reader I/O and decode failures yield UNKNOWN.
    """
    if not _nonnegative(now):
        return UNKNOWN_VETO
    try:
        entries = read_entries()
    except (OSError, ValueError):
        return UNKNOWN_VETO
    if type(entries) is not dict or set(entries) != {"disabled", "sleep_intended", "lock_present"}:
        return UNKNOWN_VETO
    disabled = entries["disabled"]
    lock_present = entries["lock_present"]
    if type(disabled) is not bool or type(lock_present) is not bool:
        return UNKNOWN_VETO
    marker = entries["sleep_intended"]
    if marker is None:
        return BastionVeto((disabled, False, lock_present), False)
    if (
        type(marker) is not dict
        or set(marker) != {"generation", "at"}
        or type(marker["generation"]) is not str
        or not marker["generation"]
        or not _nonnegative(marker["at"])
        or marker["at"] > now
    ):
        return UNKNOWN_VETO
    stale = (
        pc_reachable is True
        and now - marker["at"] > 12 * 3600
        and fresh_snapshot(now, pc_state)
    )
    return BastionVeto((disabled, True, lock_present), stale)


def _read_observations(observations, requests):
    """Perform one pull per request. This thread never owns a Windows hold."""
    iterator = None
    while (reply := requests.get()) is not None:
        try:
            if iterator is None:
                iterator = iter(observations)
            reply.set_result(next(iterator))
        except BaseException as error:
            reply.set_exception(error)
            return


def keep_awake(observations, set_thread_execution_state):
    """Keep all power-state calls on this thread, independently of a blocked read.

    Signal ages are integer seconds, inclusive through FRESH_SECONDS. Anchor
    that remaining window to a monotonic clock *before* requesting the read.
    Repeated observations of a signal cannot renew its original deadline.
    """
    requests = SimpleQueue()
    reader = Thread(target=_read_observations, args=(observations, requests), daemon=True)
    reader.start()
    held = False
    signal_at = None
    deadline = 0.0
    try:
        while True:
            reply = Future()
            started = monotonic()
            requests.put(reply)
            if held:
                wait([reply], timeout=max(0.0, deadline - started))
                if monotonic() >= deadline:
                    if not set_thread_execution_state(ES_CONTINUOUS):
                        raise OSError("execution state release failed")
                    held = False
            try:
                now, state, marker = reply.result()
            except StopIteration:
                return
            want = marker is False and fresh_snapshot(now, state) and state["busy"]
            if want:
                expires = started + (FRESH_SECONDS + 1 - (now - state["at"]))
                if signal_at is None or state["at"] > signal_at:
                    signal_at, deadline = state["at"], expires
                elif state["at"] == signal_at:
                    deadline = min(deadline, expires)
                want = state["at"] == signal_at and monotonic() < deadline
            if held != want:
                flags = ES_CONTINUOUS | ES_SYSTEM_REQUIRED if want else ES_CONTINUOUS
                if not set_thread_execution_state(flags):
                    raise OSError("execution state change failed")
                held = want
    finally:
        requests.put(None)
        if held and not set_thread_execution_state(ES_CONTINUOUS):
            raise OSError("execution state release failed")


def windows_keep_awake(observations):
    """Run on a dedicated Windows thread with an independently qualified signal reader."""
    import ctypes
    from ctypes import wintypes

    setter = ctypes.WinDLL("kernel32", use_last_error=True).SetThreadExecutionState
    setter.argtypes = (wintypes.DWORD,)
    setter.restype = wintypes.DWORD
    keep_awake(observations, setter)


def dry_run(*, now, last_good, pulled_at, polls, attempts, read_veto):
    """Ordinary wake only. Polls start at the first miss following the last pull.

    The complete attempt history uses the existing conservative rolling day cap.
    A fresh bastion reader returns (disabled, marker_present, lock_present).
    This policy neither reserves nor sends. A future sender must qualify the
    read at the effect boundary; a dry-run result never authorizes a packet.
    """
    if not _nonnegative(now) or not _nonnegative(pulled_at) or not _valid(last_good):
        return "unknown_state"
    if not 0 <= pulled_at - last_good["at"] <= FRESH_SECONDS or not 0 <= now - last_good["at"] <= 7200:
        return "stale_state"
    if not last_good["busy"]:
        return "idle"
    if type(polls) is not tuple or len(polls) < 3:
        return "unqualified_polls"
    times = []
    for poll in polls:
        if type(poll) is not tuple or len(poll) != 2:
            return "unqualified_polls"
        at, outcome = poll
        if not _nonnegative(at) or outcome != "unreachable":
            return "unqualified_polls"
        times.append(at)
    if not 0 < times[0] - pulled_at <= 480 or times[-1] != now:
        return "unqualified_polls"
    if any(not 120 <= later - earlier <= 180 for earlier, later in zip(times, times[1:], strict=False)):
        return "unqualified_polls"
    if type(attempts) is not tuple or any(not _nonnegative(t) or t > now for t in attempts):
        return "unknown_attempts"
    if any(later <= earlier for earlier, later in zip(attempts, attempts[1:], strict=False)):
        return "unknown_attempts"
    if attempts and now - attempts[-1] < 1200:
        return "cooldown"
    if sum(now - t < 86400 for t in attempts) >= 6:
        return "attempt_limit"
    try:
        veto = read_veto()
    except OSError:
        return "veto_or_unknown"
    if type(veto) is not tuple or len(veto) != 3 or any(flag is not False for flag in veto):
        return "veto_or_unknown"
    return "would_wake"
