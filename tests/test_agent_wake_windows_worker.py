"""Compose the Windows worker against fake APIs and a disposable bastion receiver."""

import json
from dataclasses import replace
from functools import partial
from unittest.mock import Mock

import pytest
from test_agent_wake_veto_cli import bound_cli as bound_cli
from test_agent_wake_windows_ntfs import OWNER_SID, FakeWindows

from agent_homelab import agent_wake_veto_cli, agent_wake_windows_input, agent_wake_wsl_transport
from agent_homelab.agent_wake_windows_input import PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND, PBT_APMSUSPEND
from agent_homelab.agent_wake_windows_proof_journal import WindowsProofJournal
from agent_homelab.agent_wake_windows_worker import (
    WindowsShutdownIntent,
    WindowsShutdownReturnEvidence,
    WindowsShutdownReturnWorker,
    WindowsSleepClearRoute,
    WindowsSleepReturnWorker,
)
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


def route_for(verify_route):
    return WindowsSleepClearRoute(
        wsl_executable=r"C:\Windows\System32\wsl.exe",
        distribution="Fixture",
        linux_user="fixture_user",
        bastion_alias="fixture.invalid",
        remote_writer="/opt/example/clear-veto",
        verify_limited_route=verify_route,
    )


def worker_for(windows, power, clock, verify_route):
    return WindowsSleepReturnWorker(
        windows.open(), expected_sid=OWNER_SID, power_api=power, route=route_for(verify_route), read_clock=clock
    )


def shutdown_worker_for(windows, clock, verify_route):
    return WindowsShutdownReturnWorker(
        windows.open(), expected_sid=OWNER_SID, route=route_for(verify_route), read_clock=clock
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

    def receive_proof(argv, *, proof, source=windows):
        assert argv[-2:] == ("fixture.invalid", "/opt/example/clear-veto")
        persisted = saved_state(source)
        if persisted["action"] == "sleep":
            power.cancel.assert_called_once_with()
        else:
            assert power.registrations == 0
            power.cancel.assert_not_called()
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


FULL_SHUTDOWN = WindowsShutdownIntent(deliberate_shortcut=True, shutdown_kind="full")
CONSOLE_RETURN = WindowsShutdownReturnEvidence(
    boot_at=120,
    logon_at=123,
    boot_kind="full",
    owner_sid=OWNER_SID,
    session_kind="physical-console",
    sign_in_kind="explicit-authenticated",
    session_is_current=True,
    arso_excluded=True,
    autologon_excluded=True,
)


@pytest.fixture
def armed_shutdown(composed):
    _, windows, power, clock, verify_route, launch, publication, authority = composed
    worker = shutdown_worker_for(windows, clock, verify_route)
    worker.arm_shutdown(publication, published_boot_at=90, intent=FULL_SHUTDOWN)
    clock.return_value = 125
    return worker, windows, power, clock, verify_route, launch, publication, authority


def test_full_shutdown_reopens_the_exact_publication_and_clears_after_console_logon(armed_shutdown):
    _, windows, power, clock, verify_route, launch, publication, authority = armed_shutdown
    initial = saved_state(windows)
    assert initial["action"] == "shutdown"
    assert initial["publication"] == publication
    assert initial["published_boot_at"] == 90
    reopened = FakeWindows(windows.durable)
    worker = shutdown_worker_for(reopened, clock, verify_route)

    launch.side_effect = partial(launch.side_effect, source=reopened)
    assert worker.finish_shutdown(CONSOLE_RETURN) == ClearConfirmation(retention_warning=False)
    launch.assert_called_once()
    verify_route.assert_called_once_with()
    proof = launch.call_args.kwargs["proof"]
    assert json.loads(proof) == {"publication": publication, "captured_at": 123}
    assert (authority / f"sleep-cleared-{publication['generation']}.json").read_bytes() == proof
    assert not (authority / "sleep-intended").exists()
    assert saved_state(reopened)["state"] == "confirmed"
    assert saved_state(reopened)["proof"] is None
    assert power.registrations == 0
    with pytest.raises(ValueError, match="armed, unattempted"):
        worker.finish_shutdown(CONSOLE_RETURN)
    launch.assert_called_once()


@pytest.mark.parametrize(
    "intent",
    [
        None,
        WindowsShutdownIntent(False, "full"),
        WindowsShutdownIntent(True, "hybrid"),
        WindowsShutdownIntent(True, "restart"),
    ],
    ids=["missing", "not-shortcut", "hybrid", "restart"],
)
def test_unqualified_shutdown_intent_cannot_arm_or_clear(composed, intent):
    _, windows, _, clock, verify_route, launch, publication, authority = composed
    worker = shutdown_worker_for(windows, clock, verify_route)
    with pytest.raises(ValueError, match="full-shutdown shortcut"):
        worker.arm_shutdown(publication, published_boot_at=90, intent=intent)
    assert saved_state(windows) is None
    verify_route.assert_not_called()
    launch.assert_not_called()
    assert (authority / "sleep-intended").exists()


@pytest.mark.parametrize(
    "changes",
    [
        {"boot_kind": "fast-startup"},
        {"boot_kind": "hybrid"},
        {"boot_kind": None},
        {"boot_at": 110},
        {"boot_at": 124},
        {"session_kind": "remote"},
        {"session_kind": None},
        {"sign_in_kind": "launch-only"},
        {"sign_in_kind": "restart-sign-in"},
        {"sign_in_kind": "arso"},
        {"sign_in_kind": "autologon"},
        {"session_is_current": False},
        {"session_is_current": None},
        {"arso_excluded": False},
        {"autologon_excluded": None},
        {"owner_sid": "S-1-5-21-100-200-300-9999"},
    ],
    ids=[
        "fast-startup",
        "hybrid",
        "unknown-boot-kind",
        "unchanged-boot",
        "logon-before-boot",
        "remote",
        "unknown-session",
        "launch-only",
        "restart-sign-in",
        "arso",
        "autologon",
        "stale-session",
        "unknown-currentness",
        "arso-not-excluded",
        "autologon-not-excluded",
        "wrong-owner",
    ],
)
def test_unqualified_shutdown_return_preserves_journal_and_bastion_veto(armed_shutdown, changes):
    worker, windows, _, _, verify_route, launch, _, authority = armed_shutdown
    armed = windows.durable
    assert worker.finish_shutdown(replace(CONSOLE_RETURN, **changes)) is None
    assert windows.durable == armed
    assert saved_state(windows)["state"] == "armed"
    verify_route.assert_not_called()
    launch.assert_not_called()
    assert (authority / "sleep-intended").exists()


def test_shutdown_evidence_does_not_replace_current_limited_owner_verification(armed_shutdown, monkeypatch):
    worker, windows, _, _, verify_route, launch, _, authority = armed_shutdown
    owner_check = Mock(return_value=False)
    monkeypatch.setattr(agent_wake_windows_input, "verify_windows_owner", owner_check)
    assert worker.finish_shutdown(CONSOLE_RETURN) is None
    owner_check.assert_called_once_with(OWNER_SID)
    assert saved_state(windows)["state"] == "armed"
    verify_route.assert_not_called()
    launch.assert_not_called()
    assert (authority / "sleep-intended").exists()


def test_shutdown_return_refuses_a_sleep_publication(composed):
    sleeper, windows, _, clock, verify_route, launch, publication, authority = composed
    sleeper.start_sleep(publication, published_boot_at=90)
    worker = shutdown_worker_for(windows, clock, verify_route)
    with pytest.raises(ValueError, match="armed, unattempted"):
        worker.finish_shutdown(CONSOLE_RETURN)
    assert sleeper.finish_sleep(timeout=0) is None
    assert saved_state(windows)["action"] == "sleep"
    verify_route.assert_not_called()
    launch.assert_not_called()
    assert (authority / "sleep-intended").exists()


def test_lost_shutdown_confirmation_keeps_durable_attempt_across_restart(armed_shutdown):
    worker, windows, _, clock, verify_route, launch, publication, authority = armed_shutdown
    receive_proof = launch.side_effect

    def lose_reply(argv, *, proof):
        assert receive_proof(argv, proof=proof) == (b"cleared\n", b"")
        raise OSError("confirmation lost after shutdown return")

    launch.side_effect = lose_reply
    with pytest.raises(OSError, match="confirmation lost"):
        worker.finish_shutdown(CONSOLE_RETURN)
    assert not (authority / "sleep-intended").exists()
    reopened = FakeWindows(windows.durable)
    worker = shutdown_worker_for(reopened, clock, verify_route)
    with pytest.raises(ValueError, match="armed, unattempted"):
        worker.finish_shutdown(CONSOLE_RETURN)
    assert saved_state(reopened)["state"] == "attempted"
    assert saved_state(reopened)["proof"] == {"publication": publication, "captured_at": 123}
    launch.assert_called_once()
