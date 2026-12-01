"""Bind the Windows busy-only worker to one limited Task Scheduler principal."""

import argparse
import hashlib
import json
import re
import sys
from dataclasses import dataclass
from os import getpid
from pathlib import Path, PureWindowsPath
from subprocess import list2cmdline
from time import sleep, time
from xml.etree.ElementTree import Element, SubElement, tostring

from . import agent_wake_wsl_transport as transport
from .agent_wake import FRESH_SECONDS, _unique_fields, fresh_snapshot, inspect_bastion_veto, read_wake_record
from .agent_wake_windows_entry import run_windows_busy_worker
from .agent_wake_windows_identity import verify_windows_owner

TASK_URI = r"\AgentHomelab\AgentWake364"
TASK_NAMESPACE = "http://schemas.microsoft.com/windows/2004/02/mit/task"
MODULE = "agent_homelab.agent_wake_windows_task"
SNAPSHOT_SUFFIX = (".local", "state", "agent-wake", "state.json")


def _task_path(value):
    if type(value) is not str or any(ord(char) < 32 or char in '"%*?<>|' for char in value):
        raise ValueError("task paths must be literal Windows paths")
    path = PureWindowsPath(value)
    if not path.is_absolute() or str(path) != value:
        raise ValueError("task paths must be absolute and canonical")
    if any(part in {".", ".."} or part.endswith((" ", ".")) or ":" in part for part in path.parts[1:]):
        raise ValueError("invalid task path component")
    return path


def _local_path(value):
    path = _task_path(value)
    if not re.fullmatch(r"[A-Za-z]:", path.drive) or len(value) > 260:
        raise ValueError("a local drive path is required")
    return path


def _digest(value):
    if type(value) is not str or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ValueError("a lowercase SHA-256 is required")
    return value


@dataclass(frozen=True)
class WindowsWakeTaskBinding:
    expected_sid: str
    python_executable: str
    python_sha256: str
    working_directory: str
    wsl_executable: str
    wsl_sha256: str
    distribution: str
    linux_user: str
    linux_uid: int
    wsl_snapshot: str
    bastion_alias: str
    remote_reader: str
    poll_seconds: int

    def __post_init__(self):
        if type(self.expected_sid) is not str or not re.fullmatch(r"S-1-\d+(?:-\d+){1,15}", self.expected_sid):
            raise ValueError("a pinned Windows owner SID is required")
        if _local_path(self.python_executable).name.casefold() != "python.exe":
            raise ValueError("a pinned python.exe is required")
        _local_path(self.working_directory)
        _local_path(self.wsl_executable)
        _digest(self.python_sha256)
        _digest(self.wsl_sha256)
        if type(self.linux_uid) is not int or not 0 < self.linux_uid < 2**32 - 1:
            raise ValueError("a non-root WSL owner UID is required")
        if type(self.poll_seconds) is not int or not 0 < self.poll_seconds < FRESH_SECONDS:
            raise ValueError("the poll interval must be positive and shorter than snapshot freshness")
        transport._fixed_veto_argv(
            self.wsl_executable, self.distribution, self.linux_user, self.bastion_alias, self.remote_reader
        )
        snapshot = _task_path(self.wsl_snapshot)
        if snapshot.drive.casefold() != rf"\\wsl$\{self.distribution}".casefold() or (
            len(snapshot.parts) <= len(SNAPSHOT_SUFFIX) + 1 or snapshot.parts[-4:] != SNAPSHOT_SUFFIX
        ):
            raise ValueError("the snapshot must be the canonical state path on the pinned WSL distribution")


def windows_task_arguments(binding_path, binding_sha256, *, mode):
    """Return the same pinned action arguments for the worker or its read-only probe."""
    _local_path(binding_path)
    _digest(binding_sha256)
    if mode not in {"run", "attest"}:
        raise ValueError("unknown Windows task mode")
    return ("-I", "-B", "-m", MODULE, mode, "--binding", binding_path, "--sha256", binding_sha256)


def render_windows_task_xml(binding, *, binding_path, binding_sha256, mode="run"):
    """Render disabled registration bytes. The reviewed host packet controls enabling."""
    arguments = windows_task_arguments(binding_path, binding_sha256, mode=mode)
    task = Element("Task", {"version": "1.3", "xmlns": TASK_NAMESPACE})
    SubElement(SubElement(task, "RegistrationInfo"), "URI").text = TASK_URI
    trigger = SubElement(SubElement(task, "Triggers"), "LogonTrigger")
    SubElement(trigger, "UserId").text = binding.expected_sid
    principal = SubElement(SubElement(task, "Principals"), "Principal", {"id": "Owner"})
    SubElement(principal, "UserId").text = binding.expected_sid
    SubElement(principal, "LogonType").text = "InteractiveToken"
    SubElement(principal, "RunLevel").text = "LeastPrivilege"
    settings = SubElement(task, "Settings")
    SubElement(settings, "MultipleInstancesPolicy").text = "IgnoreNew"
    SubElement(settings, "StartWhenAvailable").text = "false"
    SubElement(settings, "WakeToRun").text = "false"
    SubElement(settings, "Enabled").text = "false"
    SubElement(settings, "ExecutionTimeLimit").text = "PT30S" if mode == "attest" else "PT0S"
    action = SubElement(SubElement(task, "Actions", {"Context": "Owner"}), "Exec")
    SubElement(action, "Command").text = binding.python_executable
    SubElement(action, "Arguments").text = list2cmdline(arguments)
    SubElement(action, "WorkingDirectory").text = binding.working_directory
    return tostring(task, encoding="utf-16", xml_declaration=True)


def read_windows_task_binding(path, expected_sha256):
    """Load the exact reviewed binding without discovering or changing host state."""
    _digest(expected_sha256)
    limit = 8192
    with Path(path).open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit or hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise ValueError("Windows task binding digest mismatch")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_fields)
        return WindowsWakeTaskBinding(**value)
    except (TypeError, ValueError, RecursionError) as error:
        raise ValueError("invalid Windows task binding") from error


def _file_digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _require_task_identity(binding):
    if verify_windows_owner(binding.expected_sid) is not True:
        raise PermissionError("Windows task requires the pinned limited interactive console owner")
    if PureWindowsPath(sys.executable) != PureWindowsPath(binding.python_executable) or (
        _file_digest(binding.python_executable) != binding.python_sha256
    ):
        raise PermissionError("Windows task interpreter identity does not match")


def _seconds():
    return int(time())


def _route_verifier(binding):
    """Check the pinned WSL executable and owner before the fixed veto transport."""
    clean = True

    def operands_current():
        return (
            verify_windows_owner(binding.expected_sid) is True
            and _file_digest(binding.wsl_executable) == binding.wsl_sha256
            and verify_windows_owner(binding.expected_sid) is True
        )

    def verify():
        nonlocal clean
        if not clean or not operands_current():
            return False
        try:
            listed = transport._launch_once((binding.wsl_executable, "--list", "--running", "--quiet"))
            if listed.startswith((b"\xff\xfe", b"\xfe\xff")):
                names = listed.decode("utf-16")
            elif b"\x00" in listed:
                names = listed.decode("utf-16-le")
            else:
                names = listed.decode("utf-8-sig")
            if binding.distribution not in names.splitlines() or not operands_current():
                return False
            argv = (
                binding.wsl_executable,
                "--distribution",
                binding.distribution,
                "--user",
                binding.linux_user,
                "--exec",
                "/usr/bin/id",
                "-u",
            )
            uid = transport._launch_once(argv).strip()
            return uid == str(binding.linux_uid).encode("ascii") and operands_current()
        except transport._UnconfirmedCleanup:
            clean = False
            raise

    return verify


def attest_windows_wake_task(binding, *, clock=_seconds):
    """Read one fresh snapshot and veto from the same limited Windows process."""
    _require_task_identity(binding)
    with Path(binding.wsl_snapshot).open("rb") as stream:
        snapshot = read_wake_record(stream)
    if not fresh_snapshot(clock(), snapshot):
        raise ValueError("Windows task snapshot is missing, invalid or stale")

    verify_route = _route_verifier(binding)

    def verify():
        return (
            verify_windows_owner(binding.expected_sid) is True
            and verify_route() is True
            and verify_windows_owner(binding.expected_sid) is True
        )

    reader = transport.bind_bastion_veto_reader(
        wsl_executable=binding.wsl_executable,
        distribution=binding.distribution,
        linux_user=binding.linux_user,
        bastion_alias=binding.bastion_alias,
        remote_reader=binding.remote_reader,
        verify_limited_route=verify,
    )
    entries = reader()
    now = clock()
    if verify_windows_owner(binding.expected_sid) is not True or not fresh_snapshot(now, snapshot):
        raise PermissionError("Windows task owner or snapshot changed during attestation")
    flags = inspect_bastion_veto(now=now, read_entries=lambda: entries).flags
    if None in flags:
        raise ValueError("Windows task veto observation is incomplete")
    return {
        "pid": getpid(),
        "at": now,
        "interactive_owner": True,
        "snapshot_fresh": True,
        "route_verified": True,
        "busy": snapshot["busy"],
        "veto_clear": not any(flags),
    }


def _polls(seconds):
    while True:
        yield
        sleep(seconds)


def run_windows_wake_task(binding):
    """Use the same route pins for the scheduled busy-only hold."""
    _require_task_identity(binding)
    run_windows_busy_worker(
        binding.wsl_snapshot,
        expected_sid=binding.expected_sid,
        wsl_executable=binding.wsl_executable,
        distribution=binding.distribution,
        linux_user=binding.linux_user,
        bastion_alias=binding.bastion_alias,
        remote_reader=binding.remote_reader,
        verify_limited_route=_route_verifier(binding),
        read_clock=_seconds,
        polls=_polls(binding.poll_seconds),
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("run", "attest"))
    parser.add_argument("--binding", required=True)
    parser.add_argument("--sha256", required=True)
    args = parser.parse_args(argv)
    try:
        _local_path(args.binding)
        binding = read_windows_task_binding(args.binding, args.sha256)
        if args.mode == "attest":
            report = attest_windows_wake_task(binding)
            print(json.dumps({"binding_sha256": args.sha256, **report}, sort_keys=True))
        else:
            run_windows_wake_task(binding)
    except (OSError, ValueError):
        print("Windows Agent Wake task refused or failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
