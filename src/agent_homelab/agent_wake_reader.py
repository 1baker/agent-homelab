"""Observe the qualified Windows view of the C1 snapshot without host discovery."""

from pathlib import Path

from .agent_wake import fresh_snapshot, inspect_bastion_veto, read_wake_record, windows_keep_awake


def observe_windows_snapshot(wsl_snapshot, *, read_clock, read_bastion_entries):
    """Return an owner observation using a fresh bastion read for known busy.

    The supplied path is the qualified Windows view of WSL's state.json.
    read_bastion_entries must make one fresh, coordinated read on the
    authoritative bastion under the qualified veto writer protocol.
    """
    try:
        with Path(wsl_snapshot).open("rb") as stream:
            state = read_wake_record(stream)
        now = read_clock()
        if not fresh_snapshot(now, state):
            return now, None, None
        if not state["busy"]:
            return now, state, None
        entries = read_bastion_entries()
        now = read_clock()
    except Exception:
        # Input and clock adapters can fail independently. No positive result
        # survives an unqualified read.
        return None, None, None
    if not fresh_snapshot(now, state):
        return now, None, None
    flags = inspect_bastion_veto(now=now, read_entries=lambda: entries).flags
    blocked = None if None in flags else any(flags)
    return now, state, blocked


def run_windows_snapshot_owner(wsl_snapshot, *, verify_limited_user, read_clock, read_bastion_entries, polls):
    """Run the existing Windows owner on this thread with qualified bindings.

    The caller provides the token check, clock, authenticated bastion reader
    and poll iterator. None of those bindings is discovered here.
    """
    if verify_limited_user() is not True:
        raise PermissionError("Windows agent wake requires a qualified limited user")
    observations = (
        observe_windows_snapshot(wsl_snapshot, read_clock=read_clock, read_bastion_entries=read_bastion_entries)
        for _ in polls
    )
    windows_keep_awake(observations)
