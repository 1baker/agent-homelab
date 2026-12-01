"""Source-only tests of the scheduled task and limited Windows attestation."""

import hashlib
import json
from contextlib import nullcontext
from types import SimpleNamespace
from xml.etree import ElementTree

import pytest

from agent_homelab import agent_wake, agent_wake_reader, agent_wake_windows_entry
from agent_homelab import agent_wake_windows_task as task
from agent_homelab.agent_wake_windows_identity import verify_windows_owner

VALUES = {
    "expected_sid": "S-1-5-21-1-2-3-1001",
    "python_executable": r"C:\Agent Wake\python.exe",
    "python_sha256": "a" * 64,
    "working_directory": r"C:\Agent Wake",
    "wsl_executable": r"C:\Windows\System32\wsl.exe",
    "wsl_sha256": "b" * 64,
    "distribution": "Fixture",
    "linux_user": "fixture_user",
    "linux_uid": 1000,
    "wsl_snapshot": r"\\wsl$\Fixture\home\fixture_user\.local\state\agent-wake\state.json",
    "bastion_alias": "fixture.invalid",
    "remote_reader": "/opt/example/read-veto",
    "poll_seconds": 30,
}
BINDING_PATH = r"C:\Agent Wake\task.json"
BINDING_SHA = "c" * 64
TASK_NS = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}


def test_rendered_task_is_disabled_limited_interactive_and_owner_logon_only():
    binding = task.WindowsWakeTaskBinding(**VALUES)
    raw = task.render_windows_task_xml(binding, binding_path=BINDING_PATH, binding_sha256=BINDING_SHA)
    root = ElementTree.fromstring(raw)  # noqa: S314 - XML was generated from the test fixture.
    assert root.attrib["version"] == "1.3"
    assert root.findtext("t:RegistrationInfo/t:URI", namespaces=TASK_NS) == r"\AgentHomelab\AgentWake364"
    assert len(root.findall("t:Triggers/*", TASK_NS)) == 1
    assert root.findtext("t:Triggers/t:LogonTrigger/t:UserId", namespaces=TASK_NS) == VALUES["expected_sid"]
    assert root.findtext("t:Principals/t:Principal/t:UserId", namespaces=TASK_NS) == VALUES["expected_sid"]
    assert root.findtext("t:Principals/t:Principal/t:LogonType", namespaces=TASK_NS) == "InteractiveToken"
    assert root.findtext("t:Principals/t:Principal/t:RunLevel", namespaces=TASK_NS) == "LeastPrivilege"
    assert root.findtext("t:Settings/t:Enabled", namespaces=TASK_NS) == "false"
    assert root.findtext("t:Settings/t:WakeToRun", namespaces=TASK_NS) == "false"
    assert root.findtext("t:Settings/t:MultipleInstancesPolicy", namespaces=TASK_NS) == "IgnoreNew"
    assert len(root.findall("t:Actions/*", TASK_NS)) == 1
    assert root.findtext("t:Actions/t:Exec/t:Command", namespaces=TASK_NS) == VALUES["python_executable"]
    assert root.findtext("t:Actions/t:Exec/t:WorkingDirectory", namespaces=TASK_NS) == VALUES["working_directory"]
    assert root.findtext("t:Actions/t:Exec/t:Arguments", namespaces=TASK_NS) == (
        '-I -B -m agent_homelab.agent_wake_windows_task run --binding "C:\\Agent Wake\\task.json" --sha256 '
        + BINDING_SHA
    )


@pytest.fixture
def fake_session(monkeypatch, tmp_path):
    snapshot = tmp_path / "state.json"
    snapshot.write_bytes(b'{"at":1000,"seq":1,"reasons":[],"busy":false}\n')
    calls = []
    binding = task.WindowsWakeTaskBinding(**VALUES)

    def file_path(path):
        assert path == binding.wsl_snapshot
        return snapshot

    def sha256(path):
        return {
            binding.python_executable: binding.python_sha256,
            binding.wsl_executable: binding.wsl_sha256,
        }[path]

    def launch(argv):
        calls.append(argv)
        if argv == (binding.wsl_executable, "--list", "--running", "--quiet"):
            return "Fixture\r\n".encode("utf-16")
        if argv[-2:] == ("/usr/bin/id", "-u"):
            assert argv[1:6] == ("--distribution", "Fixture", "--user", "fixture_user", "--exec")
            return b"1000\n"
        assert argv[-2:] == ("fixture.invalid", "/opt/example/read-veto")
        assert "-oStrictHostKeyChecking=yes" in argv
        return b'{"disabled":false,"sleep_intended":null,"lock_present":false}\n'

    def forbid_power(*args, **kwargs):
        pytest.fail("attestation attempted to run the busy hold")

    monkeypatch.setattr(task.sys, "executable", binding.python_executable)
    monkeypatch.setattr(task, "verify_windows_owner", lambda sid: sid == binding.expected_sid)
    monkeypatch.setattr(task, "_file_digest", sha256)
    monkeypatch.setattr(task, "Path", file_path)
    monkeypatch.setattr(task.transport, "_launch_once", launch)
    monkeypatch.setattr(task, "run_windows_busy_worker", forbid_power)
    return binding, snapshot, calls


def test_attestation_uses_limited_task_identity_and_reads_idle_snapshot_and_veto(fake_session):
    binding, _, calls = fake_session
    result = task.attest_windows_wake_task(binding, clock=lambda: 1001)

    assert result["interactive_owner"] is True
    assert result["snapshot_fresh"] is True
    assert result["route_verified"] is True
    assert result["busy"] is False
    assert result["veto_clear"] is True
    assert len(calls) == 3


def test_attestation_task_is_also_disabled_and_only_runs_read_only_action():
    xml = task.render_windows_task_xml(
        task.WindowsWakeTaskBinding(**VALUES),
        binding_path=BINDING_PATH,
        binding_sha256=BINDING_SHA,
        mode="attest",
    )
    root = ElementTree.fromstring(xml)  # noqa: S314 - XML was generated from the test fixture.
    assert root.findtext("t:Settings/t:ExecutionTimeLimit", namespaces=TASK_NS) == "PT30S"
    assert root.findtext("t:Settings/t:Enabled", namespaces=TASK_NS) == "false"
    arguments = root.findtext("t:Actions/t:Exec/t:Arguments", namespaces=TASK_NS)
    assert " attest --binding " in arguments


@pytest.mark.parametrize(("session", "elevated"), [(0, False), (1, True)])
def test_task_attestation_rejects_session_zero_and_elevation(fake_session, monkeypatch, session, elevated):
    binding, snapshot, calls = fake_session
    api = SimpleNamespace(
        active_console_session=lambda: 1,
        current_process_token=lambda: nullcontext(object()),
        token_sid=lambda _: binding.expected_sid,
        token_is_elevated=lambda _: elevated,
        token_elevation_type=lambda _: 3,
        token_session=lambda _: session,
        current_process_session=lambda: session,
    )
    monkeypatch.setattr(task, "verify_windows_owner", lambda sid: verify_windows_owner(sid, api=api))
    snapshot.unlink()
    with pytest.raises(PermissionError, match="limited interactive"):
        task.attest_windows_wake_task(binding, clock=lambda: 1001)
    assert not calls


def test_task_attestation_refuses_stale_snapshot_before_route(fake_session):
    binding, _, calls = fake_session
    with pytest.raises(ValueError, match="stale"):
        task.attest_windows_wake_task(binding, clock=lambda: 1301)
    assert not calls


def test_task_attestation_refuses_changed_wsl_executable_without_launch(fake_session, monkeypatch):
    binding, _, calls = fake_session
    monkeypatch.setattr(task, "_file_digest", lambda _: binding.python_sha256)
    with pytest.raises(PermissionError, match="route is unqualified"):
        task.attest_windows_wake_task(binding, clock=lambda: 1001)
    assert not calls


@pytest.mark.parametrize(
    ("running", "uid", "count"), [(b"Different\r\n", b"1000\n", 1), (b"Fixture\r\n", b"1001\n", 2)]
)
def test_task_attestation_stops_before_bastion_when_wsl_owner_or_distribution_differs(
    fake_session, monkeypatch, running, uid, count
):
    binding, _, calls = fake_session

    def launch(argv):
        calls.append(argv)
        return running if argv[1] == "--list" else uid

    monkeypatch.setattr(task.transport, "_launch_once", launch)
    with pytest.raises(PermissionError, match="route is unqualified"):
        task.attest_windows_wake_task(binding, clock=lambda: 1001)
    assert len(calls) == count
    assert all(argv[-1] != binding.remote_reader for argv in calls)


def test_task_attestation_refuses_when_console_changes_during_route(fake_session, monkeypatch):
    binding, _, calls = fake_session
    launch = task.transport._launch_once
    owner_current = True

    def change_owner(argv):
        nonlocal owner_current
        reply = launch(argv)
        if argv[-2:] == ("/usr/bin/id", "-u"):
            owner_current = False
        return reply

    monkeypatch.setattr(task, "verify_windows_owner", lambda _: owner_current)
    monkeypatch.setattr(task.transport, "_launch_once", change_owner)
    with pytest.raises(PermissionError, match="route is unqualified"):
        task.attest_windows_wake_task(binding, clock=lambda: 1001)
    assert len(calls) == 2


def test_binding_is_digest_pinned_and_has_closed_fields(tmp_path):
    path = tmp_path / "binding.json"
    raw = json.dumps(VALUES).encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    path.write_bytes(raw)
    assert task.read_windows_task_binding(path, digest) == task.WindowsWakeTaskBinding(**VALUES)
    path.write_bytes(raw + b"\n")
    with pytest.raises(ValueError, match="digest mismatch"):
        task.read_windows_task_binding(path, digest)
    duplicate = raw[:-1] + b', "poll_seconds": 60}'
    path.write_bytes(duplicate)
    with pytest.raises(ValueError, match="invalid Windows task binding"):
        task.read_windows_task_binding(path, hashlib.sha256(duplicate).hexdigest())


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("python_executable", r"C:\%APPDATA%\python.exe"),
        ("wsl_snapshot", r"\\wsl$\Other\home\fixture_user\.local\state\agent-wake\state.json"),
        ("wsl_snapshot", r"\\wsl.localhost\Fixture\home\fixture_user\.local\state\agent-wake\state.json"),
        ("remote_reader", "/opt/example/read-veto; other"),
        ("linux_uid", 0),
        ("poll_seconds", True),
    ],
)
def test_task_binding_rejects_unqualified_operands(field, value):
    with pytest.raises(ValueError):
        task.WindowsWakeTaskBinding(**(VALUES | {field: value}))


def test_scheduled_worker_drives_existing_busy_hold_on_the_same_fixed_route(fake_session, monkeypatch):
    binding, snapshot, calls = fake_session
    snapshot.write_bytes(b'{"at":1000,"seq":1,"reasons":["turn"],"busy":true}\n')
    power = []
    monkeypatch.setattr(task, "run_windows_busy_worker", agent_wake_windows_entry.run_windows_busy_worker)
    monkeypatch.setattr(agent_wake_windows_entry, "verify_windows_owner", task.verify_windows_owner)
    monkeypatch.setattr(agent_wake_reader, "Path", lambda _: snapshot)
    monkeypatch.setattr(agent_wake_reader, "windows_keep_awake", lambda events: agent_wake.keep_awake(events, setter))
    monkeypatch.setattr(task, "_polls", lambda seconds: iter([None]))
    monkeypatch.setattr(task, "_seconds", lambda: 1001)

    def setter(flags):
        power.append(flags)
        return 1

    task.run_windows_wake_task(binding)
    assert len(calls) == 3
    assert power == [0x80000001, 0x80000000]


def test_task_stops_before_using_wsl_again_when_console_changes_after_distro_list(fake_session, monkeypatch):
    binding, _, calls = fake_session
    launch = task.transport._launch_once
    owner_current = True

    def change_owner(argv):
        nonlocal owner_current
        reply = launch(argv)
        if argv[1] == "--list":
            owner_current = False
        return reply

    monkeypatch.setattr(task, "verify_windows_owner", lambda _: owner_current)
    monkeypatch.setattr(task.transport, "_launch_once", change_owner)
    with pytest.raises(PermissionError, match="route is unqualified"):
        task.attest_windows_wake_task(binding, clock=lambda: 1001)
    assert len(calls) == 1


def test_task_attestation_command_reports_the_binding_and_refuses_hash_drift(
    fake_session, monkeypatch, tmp_path, capsys
):
    binding, snapshot, calls = fake_session
    manifest = tmp_path / "task.json"
    raw = json.dumps(VALUES).encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    manifest.write_bytes(raw)
    monkeypatch.setattr(task, "Path", lambda path: {BINDING_PATH: manifest, binding.wsl_snapshot: snapshot}[path])
    monkeypatch.setattr(task, "time", lambda: 1001)

    assert task.main(["attest", "--binding", BINDING_PATH, "--sha256", BINDING_SHA]) == 1
    captured = capsys.readouterr()
    assert not captured.out
    assert not calls
    assert task.main(["attest", "--binding", BINDING_PATH, "--sha256", digest]) == 0
    output = capsys.readouterr().out
    assert json.loads(output)["binding_sha256"] == digest
    assert binding.expected_sid not in output
    assert binding.bastion_alias not in output
    assert binding.wsl_snapshot not in output
    assert len(calls) == 3


def test_uncertain_wsl_probe_cleanup_holds_further_route_checks(fake_session, monkeypatch):
    binding, _, calls = fake_session

    def launch(argv):
        calls.append(argv)
        raise task.transport._UnconfirmedCleanup("fixture cleanup uncertain")

    def run_worker(snapshot, *, verify_limited_route, **kwargs):
        assert snapshot == binding.wsl_snapshot
        with pytest.raises(task.transport._UnconfirmedCleanup):
            verify_limited_route()
        assert verify_limited_route() is False

    monkeypatch.setattr(task.transport, "_launch_once", launch)
    monkeypatch.setattr(task, "run_windows_busy_worker", run_worker)
    task.run_windows_wake_task(binding)
    assert calls == [(binding.wsl_executable, "--list", "--running", "--quiet")]
