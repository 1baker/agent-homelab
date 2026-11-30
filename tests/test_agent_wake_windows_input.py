import json
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest

from agent_homelab import agent_wake_windows_input as windows_input

EXPECTED_SID = "fixture-owner"
GENERATION = "1" * 32
PUBLICATION = {"generation": GENERATION, "at": 110}


@pytest.fixture
def console(monkeypatch):
    console = SimpleNamespace(verified=True, now=115, checks=[])

    def verify_owner(sid):
        console.checks.append(sid)
        return console.verified

    monkeypatch.setattr(windows_input, "verify_windows_owner", verify_owner)
    return console


def observer(console, *, action="sleep", publication=None):
    return windows_input.WindowsReturnObserver(
        PUBLICATION if publication is None else publication,
        action=action,
        published_boot_at=100,
        expected_sid=EXPECTED_SID,
        read_clock=lambda: console.now,
    )


def test_qualified_physical_return_captures_the_original_publication_once(console):
    publication = PUBLICATION.copy()
    worker = observer(console, publication=publication)

    assert worker.power_event(windows_input.PBT_APMRESUMESUSPEND, 111) is None
    assert worker.power_event(windows_input.PBT_APMSUSPEND, 112) is None
    assert worker.power_event(windows_input.PBT_APMRESUMEAUTOMATIC, 113) is None
    publication["generation"] = "2" * 32
    assert worker.power_event(windows_input.PBT_APMRESUMESUSPEND, 114) == (
        b'{"publication":{"generation":"' + GENERATION.encode() + b'","at":110},"captured_at":114}\n'
    )
    assert console.checks == [EXPECTED_SID, EXPECTED_SID]
    assert worker.power_event(windows_input.PBT_APMRESUMESUSPEND, 115) is None
    assert worker.power_event(windows_input.PBT_APMSUSPEND, 115) is None


def test_worker_restart_and_automatic_resume_do_not_recreate_prior_suspend(console):
    first = observer(console)
    assert first.power_event(windows_input.PBT_APMSUSPEND, 111) is None
    assert first.power_event(windows_input.PBT_APMRESUMEAUTOMATIC, 112) is None

    new_worker = observer(console)
    assert new_worker.power_event(windows_input.PBT_APMRESUMEAUTOMATIC, 113) is None
    assert new_worker.power_event(windows_input.PBT_APMRESUMESUSPEND, 114) is None


def test_concurrent_duplicate_returns_emit_only_one_proof(console):
    worker = observer(console)
    assert worker.power_event(windows_input.PBT_APMSUSPEND, 112) is None
    event = windows_input.PBT_APMRESUMESUSPEND
    with ThreadPoolExecutor(max_workers=2) as callbacks:
        attempts = [callbacks.submit(worker.power_event, event, 114) for _ in range(2)]
        proofs = [attempt.result() for attempt in attempts]
    assert proofs.count(None) == 1
    assert json.loads(next(proof for proof in proofs if proof is not None))["captured_at"] == 114


@pytest.mark.parametrize("captured_at", [109, 111, 116, True, None])
def test_invalid_or_out_of_order_return_does_not_create_proof(console, captured_at):
    worker = observer(console)
    assert worker.power_event(windows_input.PBT_APMSUSPEND, 112) is None
    assert worker.power_event(windows_input.PBT_APMRESUMESUSPEND, captured_at) is None


def test_late_physical_return_is_not_refreshed_at_delivery(console):
    worker = observer(console)
    assert worker.power_event(windows_input.PBT_APMSUSPEND, 112) is None
    console.now = 415
    assert worker.power_event(windows_input.PBT_APMRESUMESUSPEND, 114) is None


def test_unverified_or_failed_owner_cannot_capture_console_return(console):
    worker = observer(console)
    assert worker.power_event(windows_input.PBT_APMSUSPEND, 111) is None
    console.verified = False
    assert worker.power_event(windows_input.PBT_APMRESUMESUSPEND, 112) is None
    console.verified = True
    assert worker.power_event(windows_input.PBT_APMRESUMESUSPEND, 112) is None


def test_later_boot_and_authenticated_local_login_capture_original_generation(console):
    console.now = 130
    worker = observer(console, action="shutdown")

    assert worker.power_event(windows_input.PBT_APMSUSPEND, 114) is None
    assert worker.power_event(windows_input.PBT_APMRESUMESUSPEND, 115) is None
    proof = worker.console_login(boot_at=120, logon_at=125, authenticated_console=True)
    assert json.loads(proof) == {"publication": PUBLICATION, "captured_at": 125}
    assert worker.console_login(boot_at=120, logon_at=126, authenticated_console=True) is None


@pytest.mark.parametrize(
    ("boot_at", "logon_at", "local"),
    [(100, 125, True), (120, 119, True), (120, 131, True), (120, 125, False), (120, 125, 1)],
)
def test_wrong_boot_preexisting_future_or_remote_login_cannot_clear(console, boot_at, logon_at, local):
    console.now = 130
    worker = observer(console, action="shutdown")
    assert worker.console_login(boot_at=boot_at, logon_at=logon_at, authenticated_console=local) is None


def test_existing_login_and_bad_owner_cannot_supply_shutdown_proof(console):
    worker = observer(console)
    assert worker.console_login(boot_at=112, logon_at=113, authenticated_console=True) is None
    shutdown = observer(console, action="shutdown")
    console.verified = False
    assert shutdown.console_login(boot_at=112, logon_at=113, authenticated_console=True) is None


@pytest.mark.parametrize(
    "publication",
    [{}, {"generation": "not-a-generation", "at": 110}, {"generation": GENERATION, "at": 2**63}],
)
def test_observer_requires_a_confirmed_publication_shape(console, publication):
    with pytest.raises(ValueError, match="publication"):
        observer(console, publication=publication)


def test_generated_proof_round_trips_through_bastion_consumer(console, monkeypatch, tmp_path):
    pytest.importorskip("fcntl")
    from agent_homelab import agent_wake_veto_cli

    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    monkeypatch.setattr(agent_wake_veto_cli, "time_ns", lambda: console.now * 1_000_000_000)
    agent_wake_veto_cli._provision(home)
    publication = json.loads(agent_wake_veto_cli._receipt_operation(home, "sleep-publish"))
    worker = observer(console, publication=publication)
    assert worker.power_event(windows_input.PBT_APMSUSPEND, 115) is None
    console.now = 120
    physical_proof = worker.power_event(windows_input.PBT_APMRESUMESUSPEND, 119)
    state = home / ".local/state/agent-wake"
    receipt = state / "sleep-next-input.json"
    receipt.write_bytes(physical_proof)
    receipt.chmod(0o600)
    assert agent_wake_veto_cli._receipt_operation(home, "sleep-clear") == "cleared"
    assert not receipt.exists()
    assert not (state / "sleep-intended").exists()
