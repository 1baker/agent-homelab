"""Compose the busy-only hold for a qualified Windows task."""

from .agent_wake_reader import run_windows_snapshot_owner
from .agent_wake_windows_identity import verify_windows_owner
from .agent_wake_wsl_transport import bind_bastion_veto_reader


def run_windows_busy_worker(
    wsl_snapshot,
    *,
    expected_sid,
    wsl_executable,
    distribution,
    linux_user,
    bastion_alias,
    remote_reader,
    verify_limited_route,
    read_clock,
    polls,
):
    """Run the Windows hold on the calling thread using the task's pinned inputs.

    The task supplies the canonical UNC path, a clock returning integer seconds,
    and the polling schedule. Its independent verifier qualifies the executable,
    WSL owner and bastion route. Check the console owner at startup and on both
    sides of route qualification before each busy veto read.
    """

    def verify_owner():
        return verify_windows_owner(expected_sid)

    def verify_route():
        return verify_owner() is True and verify_limited_route() is True and verify_owner() is True

    read_bastion_entries = bind_bastion_veto_reader(
        wsl_executable=wsl_executable,
        distribution=distribution,
        linux_user=linux_user,
        bastion_alias=bastion_alias,
        remote_reader=remote_reader,
        verify_limited_route=verify_route,
    )
    run_windows_snapshot_owner(
        wsl_snapshot,
        verify_limited_user=verify_owner,
        read_clock=read_clock,
        read_bastion_entries=read_bastion_entries,
        polls=polls,
    )
