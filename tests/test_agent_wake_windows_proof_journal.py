"""Exercise the Windows proof state with a disposable persistent fixture store."""

import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from io import BytesIO
from threading import Barrier
from unittest.mock import Mock

import pytest

from agent_homelab import agent_wake_wsl_transport as transport
from agent_homelab.agent_wake_windows_proof_journal import WindowsProofJournal
from agent_homelab.agent_wake_wsl_transport import ClearConfirmation

PUBLICATION = {"generation": "1" * 32, "at": 110}
PROOF = b'{"publication":{"generation":"' + b"1" * 32 + b'","at":110},"captured_at":114}\n'


class FixtureStore:
    def __init__(self, path):
        self.path = path
        with closing(sqlite3.connect(path)) as connection:
            connection.execute("CREATE TABLE IF NOT EXISTS journal (id INTEGER PRIMARY KEY, record BLOB)")

    def load(self):
        with closing(sqlite3.connect(self.path)) as connection:
            row = connection.execute("SELECT record FROM journal WHERE id = 1").fetchone()
            return None if row is None else row[0]

    def replace(self, expected, new):
        with closing(sqlite3.connect(self.path)) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute("SELECT record FROM journal WHERE id = 1").fetchone()
            if (None if row is None else row[0]) != expected:
                return False
            connection.execute("INSERT OR REPLACE INTO journal VALUES (1, ?)", (new,))
        return True


@pytest.fixture
def store(tmp_path):
    return FixtureStore(tmp_path / "fixture.sqlite")


def opened(store, now=120):
    return WindowsProofJournal(store, read_clock=lambda: now)


def capture(store):
    journal = opened(store)
    journal.arm(PUBLICATION, action="shutdown", published_boot_at=90)
    journal.capture(PROOF)
    return journal


def test_positive_clear_retires_proof_only_after_durable_attempt_and_confirmation(store):
    journal = capture(store)

    def send(proof):
        opened_after_attempt = opened(FixtureStore(store.path))
        assert opened_after_attempt.snapshot()["state"] == "attempted"
        assert proof == PROOF
        assert opened_after_attempt.snapshot()["proof"] == json.loads(PROOF)
        return ClearConfirmation(retention_warning=True)

    assert journal.deliver(send).retention_warning is True
    recovered = opened(FixtureStore(store.path))
    assert recovered.snapshot() == {
        "schema": 1,
        "publication": PUBLICATION,
        "action": "shutdown",
        "published_boot_at": 90,
        "state": "confirmed",
        "proof": None,
    }
    with pytest.raises(ValueError, match="already recorded"):
        recovered.arm(PUBLICATION, action="shutdown", published_boot_at=90)
    newer = {"generation": "2" * 32, "at": 121}
    recovered.arm(newer, action="sleep", published_boot_at=100)
    assert recovered.snapshot()["publication"] == newer


def test_restart_refuses_unordered_publication_and_keeps_writer_spent(store):
    send = Mock(return_value=ClearConfirmation(retention_warning=False))
    capture(store).deliver(send)
    recovered = opened(FixtureStore(store.path))
    previous = recovered.snapshot()
    same_second = {"generation": "2" * 32, "at": PUBLICATION["at"]}

    with pytest.raises(ValueError, match="stale"):
        recovered.arm(same_second, action="sleep", published_boot_at=90)
    assert recovered.snapshot() == previous
    with pytest.raises(ValueError, match="captured"):
        recovered.deliver(send)
    send.assert_called_once_with(PROOF)

    later = {"generation": "3" * 32, "at": PUBLICATION["at"] + 1}
    later_proof = PROOF.replace(b"1" * 32, b"3" * 32).replace(b'"at":110', b'"at":111')
    recovered.arm(later, action="sleep", published_boot_at=90)
    recovered.capture(later_proof)
    recovered.deliver(send)

    restarted = opened(FixtureStore(store.path))
    for delayed in (PUBLICATION, same_second):
        with pytest.raises(ValueError, match="stale"):
            restarted.arm(delayed, action="sleep", published_boot_at=90)
    assert restarted.snapshot()["publication"] == later
    assert [call.args for call in send.call_args_list] == [(PROOF,), (later_proof,)]


def test_journal_joins_fixed_writer_with_identical_proof_bytes(store, monkeypatch):
    journal = capture(store)
    sent = []

    class ProofPipe(BytesIO):
        def write(self, payload):
            assert opened(FixtureStore(store.path)).snapshot()["state"] == "attempted"
            sent.append(payload)
            return super().write(payload)

    child = Mock(stdin=ProofPipe(), stdout=BytesIO(b"cleared\n"), stderr=BytesIO(transport.RETENTION_WARNING))
    child.wait.return_value = child.poll.return_value = 0
    launch = Mock(return_value=child)
    monkeypatch.setattr(transport, "Popen", launch)

    def fixed_route(payload):
        return transport.bind_bastion_sleep_clear(
            wsl_executable=r"C:\Windows\System32\wsl.exe",
            distribution="Fixture",
            linux_user="fixture_user",
            bastion_alias="fixture.invalid",
            remote_writer="/opt/example/clear-veto",
            verify_limited_route=lambda: True,
            proof=payload,
        )()

    assert journal.deliver(fixed_route) == ClearConfirmation(retention_warning=True)
    assert sent == [PROOF]
    launch.assert_called_once()
    assert journal.snapshot()["state"] == "confirmed"
    assert journal.snapshot()["proof"] is None


@pytest.mark.parametrize("returned", [None, True, ClearConfirmation(retention_warning=1)])
def test_wrong_confirmation_keeps_exact_attempt_after_restart(store, returned):
    journal = capture(store)
    with pytest.raises(ValueError, match="confirmation"):
        journal.deliver(lambda proof: returned)
    recovered = opened(FixtureStore(store.path))
    assert recovered.snapshot()["state"] == "attempted"
    assert recovered.snapshot()["proof"] == json.loads(PROOF)
    with pytest.raises(ValueError, match="captured"):
        recovered.deliver(lambda proof: pytest.fail("an uncertain attempt was replayed"))


def test_transport_exception_never_frees_a_restart_for_retry(store):
    journal = capture(store)

    def broken_writer(proof):
        raise OSError("fixture response lost")

    with pytest.raises(OSError, match="lost"):
        journal.deliver(broken_writer)
    recovered = opened(FixtureStore(store.path))
    with pytest.raises(ValueError, match="unresolved"):
        recovered.arm({"generation": "2" * 32, "at": 121}, action="sleep", published_boot_at=100)
    with pytest.raises(ValueError, match="captured"):
        recovered.deliver(lambda proof: pytest.fail("an uncertain attempt was replayed"))


def test_lost_durable_attempt_ack_fences_effect_and_restart(store, monkeypatch):
    journal = capture(store)
    atomic_replace = store.replace

    def lose_attempt_ack(previous, new):
        assert atomic_replace(previous, new) is True
        raise OSError("durable attempt acknowledgement lost")

    monkeypatch.setattr(store, "replace", lose_attempt_ack)
    with pytest.raises(OSError, match="acknowledgement lost"):
        journal.deliver(lambda proof: pytest.fail("effect entered without durable acknowledgement"))
    restarted = opened(FixtureStore(store.path))
    assert restarted.snapshot()["state"] == "attempted"
    with pytest.raises(ValueError, match="captured"):
        restarted.deliver(lambda proof: pytest.fail("an uncertain attempt was replayed"))


def test_unconfirmed_local_retirement_keeps_proof_and_attempt(store, monkeypatch):
    journal = capture(store)
    atomic_replace = store.replace

    def fail_only_retirement(previous, new):
        if json.loads(new)["state"] == "confirmed":
            return False
        return atomic_replace(previous, new)

    monkeypatch.setattr(store, "replace", fail_only_retirement)
    attempted = []

    def send(proof):
        attempted.append(proof)
        return ClearConfirmation(retention_warning=False)

    with pytest.raises(OSError, match="durable"):
        journal.deliver(send)
    assert attempted == [PROOF]
    state = opened(FixtureStore(store.path)).snapshot()
    assert state["state"] == "attempted"
    assert state["proof"] == json.loads(PROOF)


def test_competing_workers_enter_writer_once(store):
    capture(store)
    barrier = Barrier(2)

    class RacingStore(FixtureStore):
        def replace(self, previous, new):
            if json.loads(new)["state"] == "attempted":
                barrier.wait(timeout=3)
            return super().replace(previous, new)

    effects = []

    def send(proof):
        effects.append(proof)
        return ClearConfirmation(retention_warning=False)

    def deliver():
        try:
            opened(RacingStore(store.path)).deliver(send)
        except OSError:
            return False
        return True

    with ThreadPoolExecutor(max_workers=2) as workers:
        results = list(workers.map(lambda unused: deliver(), range(2)))
    assert sorted(results) == [False, True]
    assert effects == [PROOF]
    assert opened(store).snapshot()["state"] == "confirmed"


@pytest.mark.parametrize("payload", [PROOF.replace(b"1" * 32, b"2" * 32), PROOF + b"\n", b"x" * 4097])
def test_bad_proof_does_not_replace_armed_publication(store, payload):
    journal = opened(store)
    journal.arm(PUBLICATION, action="sleep", published_boot_at=90)
    with pytest.raises(ValueError):
        journal.capture(payload)
    assert journal.snapshot()["state"] == "armed"


def test_malformed_local_record_and_expired_proof_fail_closed(store):
    journal = capture(store)
    with pytest.raises(ValueError, match="fresh"):
        opened(store, now=415).deliver(lambda proof: pytest.fail("an expired proof was transmitted"))
    assert journal.snapshot()["state"] == "captured"
    assert store.replace(store.load(), b'{"schema":1}\n')
    with pytest.raises(ValueError):
        opened(store).deliver(lambda proof: pytest.fail("malformed state was trusted"))
