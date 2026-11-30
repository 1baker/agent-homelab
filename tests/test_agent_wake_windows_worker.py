"""Compose the Windows worker against fake APIs and a disposable bastion receiver."""

import json
from unittest.mock import Mock

import pytest
from test_agent_wake_veto_cli import bound_cli as bound_cli
from test_agent_wake_windows_ntfs import OWNER_SID, FakeWindows

from agent_homelab import agent_wake_veto_cli, agent_wake_windows_input, agent_wake_wsl_transport
from agent_homelab.agent_wake_windows_input import PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND, PBT_APMSUSPEND
from agent_homelab.agent_wake_windows_proof_journal import WindowsProofJournal
from agent_homelab.agent_wake_windows_worker import WindowsSleepClearRoute, WindowsSleepReturnWorker
from agent_homelab.agent_wake_wsl_transport import ClearConfirmation


class FakePower:
    def __init__(self, windows):
        self.windows = windows
        self.receive = None
        self.cancel = Mock()
        self.registrations = 0

    def register(self, receive):
        armed = saved_state(self.windows)
        assert armed["state"] == "armed"
        self.registrations += 1
        self.receive = receive
        return self.cancel


def saved_state(windows):
    return WindowsProofJournal(FakeWindows(windows.durable).open()).snapshot()


def worker_for(windows, power, clock, verify_route):
    route = WindowsSleepClearRoute(
        wsl_executable=r"C:\Windows\System32\wsl.exe",
        distribution="Fixture",
        linux_user="fixture_user",
        bastion_alias="fixture.invalid",
        remote_writer="/opt/example/clear-veto",
        verify_limited_route=verify_route,
    )
    return WindowsSleepReturnWorker(
        windows.open(), expected_sid=OWNER_SID, power_api=power, route=route, read_clock=clock
    )


@pytest.fixture
def composed(bound_cli, capsys, monkeypatch):
    invoke, home, _ = bound_cli
    clock = Mock(return_value=110)
    monkeypatch.setattr(agent_wake_veto_cli, "time_ns", lambda: clock() * 1_000_000_000)
    monkeypatch.setattr(agent_wake_windows_input, "verify_windows_owner", lambda sid: sid == OWNER_SID)
    assert invoke("provision") == 0
    assert capsys.readouterr().out == "provisioned\n"
    assert invoke("sleep-publish") == 0
    publication = json.loads(capsys.readouterr().out)
    authority = home / ".local/state/agent-wake"
    windows = FakeWindows()
    power = FakePower(windows)
    verify_route = Mock(return_value=True)
    worker = worker_for(windows, power, clock, verify_route)

    def receive_proof(argv, *, proof):
        assert argv[-2:] == ("fixture.invalid", "/opt/example/clear-veto")
        power.cancel.assert_called_once_with()
        persisted = saved_state(windows)
        assert persisted["state"] == "attempted"
        assert persisted["proof"] == json.loads(proof)
        if invoke("sleep-clear", proof=proof) != 0:
            raise OSError("fixture bastion rejected proof")
        result = capsys.readouterr()
        return result.out.encode("ascii"), result.err.encode("ascii")

    launch = Mock(side_effect=receive_proof)
    monkeypatch.setattr(agent_wake_wsl_transport, "_launch_once", launch)
    return worker, windows, power, clock, verify_route, launch, publication, authority


def emit_explicit_resume(power, clock):
    clock.return_value = 111
    assert power.receive(PBT_APMSUSPEND) == 0
    clock.return_value = 114
    assert power.receive(PBT_APMRESUMESUSPEND) == 0


def test_explicit_resume_clears_exact_bastion_publication_and_retires_local_proof(composed):
    worker, windows, power, clock, verify_route, launch, publication, authority = composed
    worker.start_sleep(publication, published_boot_at=90)
    assert saved_state(windows)["publication"] == publication
    emit_explicit_resume(power, clock)
    assert worker.finish_sleep(timeout=0) == ClearConfirmation(retention_warning=False)
    launch.assert_called_once()
    verify_route.assert_called_once_with()
    proof = launch.call_args.kwargs["proof"]
    assert json.loads(proof) == {"publication": publication, "captured_at": 114}
    assert not (authority / "sleep-intended").exists()
    assert (authority / f"sleep-cleared-{publication['generation']}.json").read_bytes() == proof
    assert saved_state(windows)["state"] == "confirmed"
    assert saved_state(windows)["proof"] is None


def test_automatic_resume_alone_keeps_the_veto_and_does_not_enter_writer(composed):
    worker, windows, power, clock, verify_route, launch, publication, authority = composed
    worker.start_sleep(publication, published_boot_at=90)
    clock.return_value = 111
    assert power.receive(PBT_APMSUSPEND) == 0
    clock.return_value = 114
    assert power.receive(PBT_APMRESUMEAUTOMATIC) == 0
    assert worker.finish_sleep(timeout=0) is None
    power.cancel.assert_called_once_with()
    verify_route.assert_not_called()
    launch.assert_not_called()
    assert saved_state(windows)["state"] == "armed"
    assert (authority / "sleep-intended").exists()


def test_duplicate_events_and_finish_do_not_repeat_the_writer(composed):
    worker, windows, power, clock, _, launch, publication, _ = composed
    worker.start_sleep(publication, published_boot_at=90)
    with pytest.raises(ValueError, match="already active"):
        worker.start_sleep(publication, published_boot_at=90)
    emit_explicit_resume(power, clock)
    assert power.receive(PBT_APMRESUMESUSPEND) == 0
    assert worker.finish_sleep(timeout=0) == ClearConfirmation(retention_warning=False)
    assert power.receive(PBT_APMRESUMESUSPEND) == 0
    with pytest.raises(ValueError, match="no active"):
        worker.finish_sleep(timeout=0)
    assert power.registrations == 1
    launch.assert_called_once()
    assert saved_state(windows)["state"] == "confirmed"


def test_cancellation_failure_does_not_release_captured_callback_proof(composed):
    worker, windows, power, clock, verify_route, launch, publication, authority = composed
    power.cancel.side_effect = OSError("fixture callback cancellation failed")
    worker.start_sleep(publication, published_boot_at=90)
    emit_explicit_resume(power, clock)
    with pytest.raises(OSError, match="cancellation failed"):
        worker.finish_sleep(timeout=0)
    assert saved_state(windows)["state"] == "armed"
    assert saved_state(windows)["proof"] is None
    verify_route.assert_not_called()
    launch.assert_not_called()
    assert (authority / "sleep-intended").exists()


@pytest.mark.parametrize("failure", ["route", "wsl", "confirmation"])
def test_unavailable_or_unconfirmed_transport_preserves_proof_without_replay(composed, failure):
    worker, windows, power, clock, verify_route, launch, publication, authority = composed
    if failure == "route":
        verify_route.return_value = False
        expected = "route is unqualified"
    elif failure == "wsl":
        launch.side_effect = OSError("fixture WSL unavailable")
        expected = "WSL unavailable"
    else:
        launch.side_effect = None
        launch.return_value = (b"unexpected\n", b"")
        expected = "did not confirm"
    worker.start_sleep(publication, published_boot_at=90)
    emit_explicit_resume(power, clock)
    with pytest.raises((OSError, ValueError), match=expected):
        worker.finish_sleep(timeout=0)
    assert saved_state(windows)["state"] == "attempted"
    assert saved_state(windows)["proof"] == {"publication": publication, "captured_at": 114}
    with pytest.raises(ValueError, match="no active"):
        worker.finish_sleep(timeout=0)
    assert launch.call_count == (0 if failure == "route" else 1)
    assert (authority / "sleep-intended").exists()


def test_torn_tail_after_arm_blocks_capture_and_never_launches(composed):
    worker, windows, power, clock, verify_route, launch, publication, authority = composed
    worker.start_sleep(publication, published_boot_at=90)
    armed = windows.durable
    windows.image += b"torn frame"
    emit_explicit_resume(power, clock)
    with pytest.raises(OSError, match="tail alignment"):
        worker.finish_sleep(timeout=0)
    power.cancel.assert_called_once_with()
    launch.assert_not_called()
    verify_route.assert_not_called()
    assert windows.durable == armed
    assert windows.image == armed + b"torn frame"
    assert (authority / "sleep-intended").exists()


def test_restart_holds_attempt_when_bastion_cleared_and_reply_was_lost(composed):
    worker, windows, power, clock, verify_route, launch, publication, authority = composed
    receive_proof = launch.side_effect

    def lose_reply(argv, *, proof):
        assert receive_proof(argv, proof=proof) == (b"cleared\n", b"")
        raise OSError("confirmation lost after bastion clear")

    launch.side_effect = lose_reply
    worker.start_sleep(publication, published_boot_at=90)
    emit_explicit_resume(power, clock)
    with pytest.raises(OSError, match="confirmation lost"):
        worker.finish_sleep(timeout=0)
    assert not (authority / "sleep-intended").exists()
    reopened = FakeWindows(windows.durable)
    new_power = FakePower(reopened)
    restarted = worker_for(reopened, new_power, clock, verify_route)
    with pytest.raises(ValueError, match="unresolved publication"):
        restarted.start_sleep(publication, published_boot_at=90)
    with pytest.raises(ValueError, match="no active"):
        restarted.finish_sleep(timeout=0)
    assert new_power.registrations == 0
    assert saved_state(reopened)["state"] == "attempted"
    assert saved_state(reopened)["proof"] == {"publication": publication, "captured_at": 114}
    launch.assert_called_once()
