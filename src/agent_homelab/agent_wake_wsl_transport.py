"""Bound the qualified Windows-to-WSL bastion veto call."""

import re
from concurrent.futures import Future
from pathlib import PureWindowsPath
from subprocess import DEVNULL, PIPE, Popen, TimeoutExpired
from threading import Lock, Thread
from time import monotonic

from .agent_wake import WAKE_RECORD_BYTES
from .agent_wake_veto_wire import decode_bastion_veto_response

OUTER_TIMEOUT = 8
KILL_TIMEOUT = 1


class _UnconfirmedCleanup(OSError):
    """The last launch may still own its process or output pipe."""


def _capture_response(stream, result):
    try:
        response = bytearray()
        with stream:
            while chunk := stream.read(WAKE_RECORD_BYTES + 1 - len(response)):
                response.extend(chunk)
                if len(response) > WAKE_RECORD_BYTES:
                    raise ValueError("WSL veto response exceeds size limit")
        result.set_result(bytes(response))
    except Exception as exc:
        result.set_exception(exc)


def _launch_once(argv):
    captured = Future()
    deadline = monotonic() + OUTER_TIMEOUT
    process = Popen(argv, executable=argv[0], shell=False, stdin=DEVNULL, stdout=PIPE, stderr=DEVNULL, bufsize=0)
    reader = None
    try:
        reader = Thread(target=_capture_response, args=(process.stdout, captured), daemon=True)
        reader.start()
        response = captured.result(timeout=max(0, deadline - monotonic()))
        if process.wait(timeout=max(0, deadline - monotonic())) != 0:
            raise OSError("WSL veto operation exited unsuccessfully")
        if monotonic() >= deadline:
            raise TimeoutError("late WSL veto response")
        return response
    except (TimeoutError, TimeoutExpired) as exc:
        raise TimeoutError("WSL veto operation exceeded its deadline") from exc
    finally:
        try:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=KILL_TIMEOUT)
        except (OSError, TimeoutExpired) as exc:
            raise _UnconfirmedCleanup("WSL veto process exit could not be confirmed") from exc
        finally:
            try:
                if reader is None or reader.ident is None:
                    process.stdout.close()
                else:
                    reader.join(timeout=KILL_TIMEOUT)
            except (OSError, RuntimeError) as exc:
                raise _UnconfirmedCleanup("WSL veto output cleanup failed") from exc
            if not process.stdout.closed or (reader is not None and reader.is_alive()):
                raise _UnconfirmedCleanup("WSL veto output cleanup could not be confirmed")


def bind_bastion_veto_reader(
    *, wsl_executable, distribution, linux_user, bastion_alias, remote_reader, verify_limited_route
):
    """Bind operator-pinned inputs to the Windows owner's zero-argument callback.

    The verifier must prove the actual limited Windows token, executable, live
    WSL owner and existing bastion route. No request can supply an operand.
    The Windows owner still checks freshness after this callback returns.
    """
    path = PureWindowsPath(wsl_executable)
    if (
        not path.is_absolute()
        or not re.fullmatch(r"[A-Za-z]:", path.drive)
        or path.name.casefold() != "wsl.exe"
        or any(not re.fullmatch(r"[A-Za-z0-9_. -]+", part) or part != part.rstrip(". ") for part in path.parts[1:])
    ):
        raise ValueError("an absolute pinned wsl.exe is required")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", distribution):
        raise ValueError("invalid WSL distribution")
    if not re.fullmatch(r"[a-z_][a-z0-9_-]*", linux_user):
        raise ValueError("invalid WSL owner")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", bastion_alias):
        raise ValueError("invalid fixed bastion alias")
    if not re.fullmatch(r"/[A-Za-z0-9_./-]+", remote_reader) or any(
        part in {"", ".", ".."} for part in remote_reader.split("/")[1:]
    ):
        raise ValueError("an absolute fixed bastion reader is required")

    argv = (
        str(path),
        "--distribution",
        distribution,
        "--user",
        linux_user,
        "--exec",
        "/usr/bin/timeout",
        "--kill-after=1s",
        "5s",
        "/usr/bin/ssh",
        "-T",
        "-a",
        "-x",
        "-oBatchMode=yes",
        "-oStrictHostKeyChecking=yes",
        "-oClearAllForwardings=yes",
        "-oConnectTimeout=3",
        bastion_alias,
        remote_reader,
    )
    active = Lock()
    clean = True

    def read_entries():
        nonlocal clean
        if not active.acquire(blocking=False):
            raise OSError("a WSL veto operation is still active")
        try:
            if not clean or verify_limited_route() is not True:
                raise PermissionError("WSL veto route is unqualified")
            try:
                return decode_bastion_veto_response(_launch_once(argv))
            except _UnconfirmedCleanup:
                clean = False
                raise
        finally:
            active.release()

    return read_entries
