"""Bound the qualified Windows-to-WSL bastion veto call."""

import re
from concurrent.futures import Future
from dataclasses import dataclass
from pathlib import PureWindowsPath
from subprocess import DEVNULL, PIPE, Popen, TimeoutExpired
from threading import Lock, Thread
from time import monotonic

from .agent_wake import WAKE_RECORD_BYTES
from .agent_wake_veto_wire import decode_bastion_veto_response

OUTER_TIMEOUT = 8
KILL_TIMEOUT = 1
RETENTION_WARNING = b"veto terminal proof retention requires review\n"


class _UnconfirmedCleanup(OSError):
    """The last launch may still own its process or a pipe."""


@dataclass(frozen=True)
class ClearConfirmation:
    """The bound clear completed and all subprocess pipes closed."""

    retention_warning: bool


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


def _send_proof(stream, result, proof):
    try:
        with stream:
            if stream.write(proof) != len(proof):
                raise OSError("WSL proof input was incomplete")
        result.set_result(None)
    except Exception as exc:
        result.set_exception(exc)


def _close_pipes(process, work, threads):
    failure = None
    for index, (pipe_name, _, _) in enumerate(work):
        thread = threads[index] if index < len(threads) else None
        try:
            stream = getattr(process, pipe_name)
            if thread is None or thread.ident is None:
                stream.close()
            else:
                thread.join(timeout=KILL_TIMEOUT)
            if not stream.closed or (thread is not None and thread.is_alive()):
                raise OSError("WSL veto pipe closure could not be confirmed")
        except (AttributeError, OSError, RuntimeError) as exc:
            failure = exc
    if failure is not None:
        raise _UnconfirmedCleanup("WSL veto pipe cleanup failed") from failure


def _launch_once(argv, *, proof=None):
    captured = Future()
    writing = proof is not None
    work = [("stdout", _capture_response, (captured,))]
    if writing:
        sent = Future()
        diagnostics = Future()
        work.extend([("stderr", _capture_response, (diagnostics,)), ("stdin", _send_proof, (sent, proof))])
    threads = []
    deadline = monotonic() + OUTER_TIMEOUT
    process = Popen(
        argv,
        executable=argv[0],
        shell=False,
        stdin=PIPE if writing else DEVNULL,
        stdout=PIPE,
        stderr=PIPE if writing else DEVNULL,
        bufsize=0,
    )
    try:
        for pipe_name, target, args in work:
            stream = getattr(process, pipe_name)
            worker = Thread(target=target, args=(stream, *args), daemon=True)
            threads.append(worker)
            worker.start()
        if writing:
            sent.result(timeout=max(0, deadline - monotonic()))
        response = captured.result(timeout=max(0, deadline - monotonic()))
        diagnostic = diagnostics.result(timeout=max(0, deadline - monotonic())) if writing else None
        if process.wait(timeout=max(0, deadline - monotonic())) != 0:
            raise OSError("WSL veto operation exited unsuccessfully")
        if monotonic() >= deadline:
            raise TimeoutError("late WSL veto response")
        return (response, diagnostic) if writing else response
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
            _close_pipes(process, work, threads)


def _fixed_veto_argv(wsl_executable, distribution, linux_user, bastion_alias, remote_command):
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
    if not re.fullmatch(r"/[A-Za-z0-9_./-]+", remote_command) or any(
        part in {"", ".", ".."} for part in remote_command.split("/")[1:]
    ):
        raise ValueError("an absolute fixed bastion command is required")

    return (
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
        remote_command,
    )


def bind_bastion_veto_reader(
    *, wsl_executable, distribution, linux_user, bastion_alias, remote_reader, verify_limited_route
):
    """Bind operator-pinned inputs to the Windows owner's zero-argument callback.

    The verifier must prove the actual limited Windows token, executable, live
    WSL owner and existing bastion route. No request can supply an operand.
    The Windows owner still checks freshness after this callback returns.
    """
    argv = _fixed_veto_argv(wsl_executable, distribution, linux_user, bastion_alias, remote_reader)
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


def bind_bastion_sleep_clear(
    *, wsl_executable, distribution, linux_user, bastion_alias, remote_writer, verify_limited_route, proof
):
    """Bind one immutable proof to the fixed qualified writer's one launch.

    The owner persists the proof and its attempt disposition outside this
    binding, including across restarts. Only an exact confirmation permits
    local retirement. No receipt bytes or launch arguments are returned.
    """
    if type(proof) is not bytes or not 0 < len(proof) <= WAKE_RECORD_BYTES or not proof.endswith(b"\n"):
        raise ValueError("a bounded, complete Windows return proof is required")
    argv = _fixed_veto_argv(wsl_executable, distribution, linux_user, bastion_alias, remote_writer)
    active = Lock()
    attempted = False

    def clear():
        nonlocal attempted
        if not active.acquire(blocking=False):
            raise OSError("a WSL proof delivery is still active")
        try:
            if attempted:
                raise OSError("WSL proof delivery already attempted")
            if verify_limited_route() is not True:
                raise PermissionError("WSL veto writer route is unqualified")
            attempted = True
            response, diagnostic = _launch_once(argv, proof=proof)
            if response != b"cleared\n" or diagnostic not in (b"", RETENTION_WARNING):
                raise ValueError("WSL veto writer did not confirm clearance")
            return ClearConfirmation(retention_warning=diagnostic == RETENTION_WARNING)
        finally:
            active.release()

    return clear
