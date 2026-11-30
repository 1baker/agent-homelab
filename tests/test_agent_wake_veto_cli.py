import json
import os
import shutil
import sys
from fcntl import LOCK_EX, LOCK_NB, flock
from hashlib import sha256
from pathlib import Path
from stat import S_IMODE
from tempfile import TemporaryFile

import pytest

from agent_homelab import agent_wake_bastion_reader, agent_wake_veto, agent_wake_veto_cli
from agent_homelab.agent_wake_bastion_deployment import render_bastion_deployment


@pytest.fixture
def bound_cli(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    source = Path(agent_wake_bastion_reader.__file__).read_bytes()
    renderer = render_bastion_deployment(
        home=str(home),
        writers={role: "1" * 64 for role in ("sleep-publish", "sleep-clear", "disable", "provision", "recovery")},
        reader_source=source,
        reviewed_reader_sha256=sha256(source).hexdigest(),
    )
    manifest = tmp_path / "fixed-manifest.json"
    manifest.write_bytes(renderer.manifest)
    manifest.chmod(0o600)
    monkeypatch.setattr(agent_wake_bastion_reader, "BINDING_PATH", manifest)
    monkeypatch.setattr(agent_wake_bastion_reader, "REVIEWED_BINDING_SHA256", json.loads(renderer.manifest)["sha256"])

    def invoke(*args, proof=None):
        monkeypatch.setattr(sys, "argv", ["agent-wake-veto", *args])
        if proof is not None:
            with TemporaryFile() as input_file, monkeypatch.context() as patch:
                input_file.write(proof)
                input_file.seek(0)
                patch.setattr(sys, "stdin", input_file)
                return agent_wake_veto_cli.main()
        if args == ("sleep-clear",):
            # Exercise the internal consumer with an already staged fixture.
            with monkeypatch.context() as patch:
                patch.setattr(agent_wake_veto_cli, "_read_proof_input", lambda: None)
                return agent_wake_veto_cli.main()
        return agent_wake_veto_cli.main()

    return invoke, home, manifest


def _record_input_proof(authority, publication=None, observed_at=None):
    if publication is None:
        publication = json.loads((authority / "sleep-publication.json").read_bytes())
    if observed_at is None:
        observed_at = publication["at"]
    proof = {"publication": publication, "captured_at": observed_at}
    path = authority / "sleep-next-input.json"
    path.write_bytes((json.dumps(proof, separators=(",", ":")) + "\n").encode("ascii"))
    path.chmod(0o600)
    return path


@pytest.fixture
def prepared_input(bound_cli, capsys, monkeypatch):
    invoke, home, _ = bound_cli
    monkeypatch.setattr(agent_wake_veto_cli, "time_ns", lambda: 110_000_000_000)
    assert invoke("provision") == 0
    assert invoke("sleep-publish") == 0
    authority = home / ".local/state/agent-wake"
    marker = authority / "sleep-intended"
    publication = json.loads(marker.read_bytes())
    proof = {"publication": publication, "captured_at": 110}
    payload = (json.dumps(proof, separators=(",", ":")) + "\n").encode("ascii")
    capsys.readouterr()
    return invoke, authority, marker, payload


def test_fixed_clear_receives_exact_proof_under_the_authority_lock(prepared_input, capsys, monkeypatch):
    invoke, authority, marker, proof = prepared_input
    receipt = authority / "sleep-next-input.json"
    write = agent_wake_veto_cli.write_bastion_veto

    def confirm_receipt_before_clear(*args, **kwargs):
        assert receipt.read_bytes() == proof
        assert S_IMODE(receipt.stat().st_mode) == 0o600
        fd = os.open(authority, os.O_RDONLY | os.O_DIRECTORY)
        try:
            with pytest.raises(BlockingIOError):
                flock(fd, LOCK_EX | LOCK_NB)
        finally:
            os.close(fd)
        return write(*args, **kwargs)

    monkeypatch.setattr(agent_wake_veto_cli, "write_bastion_veto", confirm_receipt_before_clear)
    assert invoke("sleep-clear", proof=proof) == 0
    assert capsys.readouterr().out == "cleared\n"
    assert not marker.exists()
    assert not receipt.exists()
    assert not (authority / "sleep-publication.json").exists()
    assert invoke("sleep-clear", proof=proof) != 0
    assert not receipt.exists()


@pytest.mark.parametrize("kind", ["empty", "oversize", "extra-line", "old", "other-generation", "future"])
def test_fixed_clear_rejects_invalid_or_noncurrent_input(prepared_input, capsys, kind):
    invoke, authority, marker, proof = prepared_input
    marker_before = marker.read_bytes()
    attempts = {
        "empty": b"",
        "oversize": b"x" * (agent_wake_veto_cli.WAKE_RECORD_BYTES + 1),
        "extra-line": proof + b"\n",
        "old": proof.replace(b'"at":110', b'"at":1').replace(b'"captured_at":110', b'"captured_at":2'),
        "other-generation": proof.replace(json.loads(marker_before)["generation"].encode(), b"0" * 32),
        "future": proof.replace(b'"captured_at":110', b'"captured_at":111'),
    }
    assert invoke("sleep-clear", proof=attempts[kind]) == 1
    assert marker.read_bytes() == marker_before
    assert not (authority / "sleep-next-input.json").exists()
    assert not capsys.readouterr().out


def test_fixed_clear_rejects_expired_proof_of_the_current_generation(prepared_input, capsys, monkeypatch):
    invoke, authority, marker, proof = prepared_input
    monkeypatch.setattr(agent_wake_veto_cli, "time_ns", lambda: 411_000_000_000)

    assert invoke("sleep-clear", proof=proof) == 1
    assert marker.exists()
    assert not (authority / "sleep-next-input.json").exists()
    assert not capsys.readouterr().out


def test_fixed_clear_does_not_stage_input_during_existing_pending_transition(prepared_input, capsys):
    invoke, authority, marker, proof = prepared_input
    pending = authority / "veto.pending"
    pending.write_bytes(b"fixture pending state\n")

    assert invoke("sleep-clear", proof=proof) == 1
    assert pending.read_bytes() == b"fixture pending state\n"
    assert marker.exists()
    assert not (authority / "sleep-next-input.json").exists()
    assert not capsys.readouterr().out


def test_fixed_clear_does_not_replay_durable_proof_after_prejournal_failure(prepared_input, capsys, monkeypatch):
    invoke, authority, marker, proof = prepared_input
    receipt = authority / "sleep-next-input.json"

    def failed_writer(*args, **kwargs):
        raise OSError("fixture interruption before journal creation")

    with monkeypatch.context() as patch:
        patch.setattr(agent_wake_veto_cli, "write_bastion_veto", failed_writer)
        assert invoke("sleep-clear", proof=proof) == 1

    assert receipt.read_bytes() == proof
    stored = receipt.stat()
    assert marker.exists()
    assert not (authority / "veto.pending").exists()
    assert invoke("sleep-clear", proof=proof) == 1
    assert os.path.samestat(stored, receipt.stat())
    assert receipt.read_bytes() == proof
    assert marker.exists()
    assert not capsys.readouterr().out


def test_fixed_clear_never_replaces_proof_that_appears_before_publication(prepared_input, capsys, monkeypatch):
    invoke, authority, marker, proof = prepared_input
    receipt = authority / "sleep-next-input.json"
    existing = b"prior uncertainty\n"
    write = agent_wake_veto_cli._write_entry

    def competing_write(parent, name, payload, **kwargs):
        if name == "sleep-next-input.json":
            with receipt.open("xb") as saved:
                saved.write(existing)
            receipt.chmod(0o600)
        return write(parent, name, payload, **kwargs)

    monkeypatch.setattr(agent_wake_veto_cli, "_write_entry", competing_write)
    assert invoke("sleep-clear", proof=proof) == 1
    assert receipt.read_bytes() == existing
    assert marker.exists()
    assert not capsys.readouterr().out


def _terminal_receipt(authority, proof):
    generation = json.loads(proof)["publication"]["generation"]
    return authority / f"sleep-cleared-{generation}.json"


@pytest.mark.parametrize("interrupted", ["sleep-publication.json", "sleep-next-input.json"])
def test_fixed_clear_retains_terminal_proof_through_retirement(prepared_input, capsys, monkeypatch, interrupted):
    invoke, authority, marker, proof = prepared_input
    terminal = _terminal_receipt(authority, proof)
    discharge = agent_wake_veto_cli._clear_entry

    def interrupted_retirement(parent, name, **kwargs):
        if name == interrupted:
            if name == "sleep-next-input.json":
                os.unlink(name, dir_fd=parent)
            raise OSError("fixture uncertainty during receipt retirement")
        return discharge(parent, name, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(agent_wake_veto_cli, "_clear_entry", interrupted_retirement)
        assert invoke("sleep-clear", proof=proof) == 1
    assert not marker.exists()
    assert terminal.read_bytes() == proof
    assert S_IMODE(terminal.stat().st_mode) == 0o600
    terminal_identity = terminal.stat()
    # Check the terminal fence alone, with the publication possibly still present.
    (authority / "sleep-next-input.json").unlink(missing_ok=True)
    assert invoke("sleep-clear", proof=proof) == 1
    assert not (authority / "sleep-next-input.json").exists()
    assert os.path.samestat(terminal_identity, terminal.stat())
    assert terminal.read_bytes() == proof
    assert not capsys.readouterr().out


def test_newer_clear_preserves_the_earlier_terminal_proof(prepared_input, capsys):
    invoke, authority, marker, first = prepared_input
    assert invoke("sleep-clear", proof=first) == 0
    assert invoke("sleep-publish") == 0
    publication = json.loads(marker.read_bytes())
    second = agent_wake_veto_cli._receipt_bytes({"publication": publication, "captured_at": publication["at"]})
    assert invoke("sleep-clear", proof=second) == 0
    assert second != first
    assert _terminal_receipt(authority, first).read_bytes() == first
    assert _terminal_receipt(authority, second).read_bytes() == second
    assert not capsys.readouterr().err


def test_terminal_proof_retention_warns_and_refuses_at_the_ceiling(prepared_input, capsys, monkeypatch):
    invoke, authority, marker, first = prepared_input
    monkeypatch.setattr(agent_wake_veto_cli, "TERMINAL_PROOF_LIMIT", 2, raising=False)
    monkeypatch.setattr(agent_wake_veto_cli, "TERMINAL_PROOF_WARN", 2, raising=False)
    retained = authority / ("sleep-cleared-" + "a" * 32 + ".json")
    retained.write_bytes(b"fixture previously retained proof")
    retained.chmod(0o600)

    assert invoke("sleep-clear", proof=first) == 0
    output = capsys.readouterr()
    assert output.out == "cleared\n"
    assert "terminal proof retention requires review" in output.err
    assert invoke("sleep-publish") == 0
    capsys.readouterr()
    publication = json.loads(marker.read_bytes())
    second = agent_wake_veto_cli._receipt_bytes({"publication": publication, "captured_at": publication["at"]})
    assert invoke("sleep-clear", proof=second) == 1
    assert marker.exists()
    assert not (authority / "sleep-next-input.json").exists()
    assert not _terminal_receipt(authority, second).exists()
    assert retained.read_bytes() == b"fixture previously retained proof"
    assert _terminal_receipt(authority, first).read_bytes() == first
    assert not capsys.readouterr().out


def test_fixed_clear_refuses_a_stalled_proof_stream(prepared_input, capsys, monkeypatch):
    _, authority, marker, _ = prepared_input
    inbound, producer = os.pipe()
    try:
        with os.fdopen(inbound, "rb") as source:
            monkeypatch.setattr(sys, "stdin", source)
            monkeypatch.setattr(sys, "argv", ["agent-wake-veto", "sleep-clear"])
            monkeypatch.setattr(agent_wake_veto_cli, "PROOF_INPUT_SECONDS", 0.01)
            assert agent_wake_veto_cli.main() == 1
    finally:
        os.close(producer)
    assert marker.exists()
    assert not (authority / "sleep-next-input.json").exists()
    assert not capsys.readouterr().out


@pytest.mark.parametrize("role", ["sleep-publish", "sleep-clear"])
def test_writer_refuses_replaced_receipt_authority(bound_cli, capsys, monkeypatch, role):
    invoke, home, _ = bound_cli
    assert invoke("provision") == 0
    assert invoke("sleep-publish") == 0
    authority = home / ".local/state/agent-wake"
    _record_input_proof(authority)
    retained = authority.with_name("retained-authority")
    original = {entry.name: entry.read_bytes() for entry in authority.iterdir()}
    write = agent_wake_veto_cli.write_bastion_veto

    def write_after_authority_swap(*args, **kwargs):
        authority.rename(retained)
        shutil.copytree(retained, authority)
        write(*args, **kwargs)

    monkeypatch.setattr(agent_wake_veto_cli, "write_bastion_veto", write_after_authority_swap)
    capsys.readouterr()
    assert invoke(role) == 1
    for directory in (authority, retained):
        assert {entry.name: entry.read_bytes() for entry in directory.iterdir()} == original
    assert not capsys.readouterr().out


def test_reader_requires_exact_authority_when_supplied(bound_cli):
    invoke, home, _ = bound_cli
    assert invoke("provision") == 0
    assert invoke("sleep-publish") == 0
    authority = home / ".local/state/agent-wake"
    info = authority.stat()
    identity = (info.st_dev, info.st_ino)
    expected = json.loads((authority / "sleep-intended").read_bytes())
    read = agent_wake_veto.read_bastion_entries
    assert read(home, writer_protocol_verified=True, expected_authority=identity)["sleep_intended"] == expected

    retained = authority.with_name("retained-authority")
    authority.rename(retained)
    shutil.copytree(retained, authority)
    with pytest.raises(PermissionError, match="authority directory changed"):
        read(home, writer_protocol_verified=True, expected_authority=identity)


def test_old_capture_role_cannot_authorize_newer_publication(bound_cli, capsys):
    invoke, home, _ = bound_cli
    assert invoke("provision") == 0
    assert invoke("sleep-publish") == 0
    assert invoke("sleep-publish") == 0
    authority = home / ".local/state/agent-wake"
    capsys.readouterr()
    assert invoke("capture-next-input") == 2
    assert not (authority / "sleep-next-input.json").exists()
    assert invoke("sleep-clear") == 1
    assert (authority / "sleep-intended").exists()
    assert not capsys.readouterr().out


def test_provision_is_idempotent_and_retains_one_stable_lock(bound_cli, capsys):
    invoke, home, _ = bound_cli
    assert invoke("provision") == 0
    state = home / ".local/state/agent-wake"
    lock = state / "veto.lock"
    existing = lock.stat()
    assert lock.read_bytes() == b"v1 ready\n"
    assert S_IMODE(existing.st_mode) == 0o600
    for directory in (state, home / ".config/agent-wake", home / ".local/state/maintenance"):
        assert directory.is_dir()
        assert S_IMODE(directory.stat().st_mode) == 0o700
    manual_disable = home / ".config/agent-wake/DISABLE"
    manual_disable.touch()
    assert invoke("provision") == 0
    assert lock.stat().st_ino == existing.st_ino
    assert manual_disable.exists()
    assert capsys.readouterr().out == "provisioned\nprovisioned\n"


@pytest.mark.parametrize("repeat", [False, True], ids=["first-run", "repeat"])
def test_provision_rejects_lock_replacement_during_final_sync(bound_cli, capsys, monkeypatch, repeat):
    invoke, home, _ = bound_cli
    if repeat:
        assert invoke("provision") == 0
        capsys.readouterr()
    authority = home / ".local/state/agent-wake"
    lock = authority / "veto.lock"
    retained = authority / "retained.lock"
    replacement = b"fixture replacement"
    sync = os.fsync

    def replace_when_syncing_locked_authority(fd):
        sync(fd)
        if retained.exists() or not lock.exists() or not os.path.samestat(os.fstat(fd), authority.stat()):
            return
        with lock.open("r+b") as witness:
            try:
                flock(witness, LOCK_EX | LOCK_NB)
            except BlockingIOError:
                lock.rename(retained)
                lock.write_bytes(replacement)
                lock.chmod(0o600)

    monkeypatch.setattr(os, "fsync", replace_when_syncing_locked_authority)
    assert invoke("provision") == 1
    assert lock.read_bytes() == replacement
    assert retained.read_bytes() == b"v1 ready\n"
    assert not capsys.readouterr().out


def test_sleep_publishes_bounded_generation_receipt_and_disable_sets_veto(bound_cli, capsys):
    invoke, home, _ = bound_cli
    assert invoke("provision") == 0
    capsys.readouterr()
    assert invoke("sleep-publish") == 0
    path = home / ".local/state/agent-wake/sleep-intended"
    first = json.loads(path.read_bytes())
    first_output = capsys.readouterr().out
    assert len(first_output) < 256
    assert json.loads(first_output) == first
    assert type(first["at"]) is int
    assert len(first["generation"]) == 32
    assert invoke("sleep-publish") == 0
    second = json.loads(path.read_bytes())
    assert second["generation"] != first["generation"]
    assert invoke("disable") == 0
    disable = home / ".config/agent-wake/DISABLE"
    assert disable.read_bytes() == b""
    assert json.loads(path.read_bytes()) == second


def test_successful_publication_needs_fresh_input_capture_to_clear(bound_cli, capsys, monkeypatch):
    invoke, home, _ = bound_cli
    clock = [100]
    monkeypatch.setattr(agent_wake_veto_cli, "time_ns", lambda: clock[0] * 1_000_000_000)
    assert invoke("provision") == 0
    assert invoke("sleep-publish") == 0
    authority = home / ".local/state/agent-wake"
    publication = authority / "sleep-publication.json"
    captured = authority / "sleep-next-input.json"
    marker = authority / "sleep-intended"
    assert publication.read_bytes()
    assert json.loads(publication.read_bytes()) == json.loads(marker.read_bytes())
    assert S_IMODE(publication.stat().st_mode) == 0o600
    assert invoke("sleep-clear") == 1
    assert marker.exists()

    clock[0] += 60 * 60 * 14  # The publication can span a long deliberate sleep.
    _record_input_proof(authority, observed_at=clock[0])
    assert json.loads(captured.read_bytes())["publication"] == json.loads(publication.read_bytes())
    assert S_IMODE(captured.stat().st_mode) == 0o600
    consumed_proof = captured.read_bytes()
    capsys.readouterr()
    assert invoke("sleep-clear") == 0
    assert capsys.readouterr().out == "cleared\n"
    assert not marker.exists()
    assert not publication.exists()
    assert not captured.exists()
    captured.write_bytes(consumed_proof)
    captured.chmod(0o600)
    assert invoke("sleep-clear") == 1
    assert captured.read_bytes() == consumed_proof


def test_delayed_first_input_proof_cannot_clear_newer_publication(bound_cli, capsys, monkeypatch):
    invoke, home, _ = bound_cli
    clock = [100]
    monkeypatch.setattr(agent_wake_veto_cli, "time_ns", lambda: clock[0] * 1_000_000_000)
    assert invoke("provision") == 0
    assert invoke("sleep-publish") == 0
    authority = home / ".local/state/agent-wake"
    first_publication = json.loads((authority / "sleep-publication.json").read_bytes())
    observed_at = 110
    clock[0] = 120
    assert invoke("sleep-publish") == 0
    assert not (authority / "sleep-next-input.json").exists()
    captured = _record_input_proof(authority, first_publication, observed_at)
    first_event = captured.read_bytes()
    marker = authority / "sleep-intended"
    newer_publication = marker.read_bytes()
    assert json.loads(first_event)["publication"]["generation"] != json.loads(newer_publication)["generation"]
    capsys.readouterr()
    assert invoke("sleep-clear") == 1
    assert marker.read_bytes() == newer_publication
    assert captured.read_bytes() == first_event
    assert not capsys.readouterr().out
    _record_input_proof(authority, observed_at=clock[0])
    assert invoke("sleep-clear") == 0


@pytest.mark.parametrize("age", [-1, 301])
def test_future_or_expired_capture_refuses_without_refresh(bound_cli, capsys, monkeypatch, age):
    invoke, home, _ = bound_cli
    clock = [100]
    monkeypatch.setattr(agent_wake_veto_cli, "time_ns", lambda: clock[0] * 1_000_000_000)
    assert invoke("provision") == 0
    assert invoke("sleep-publish") == 0
    clock[0] = 110
    authority = home / ".local/state/agent-wake"
    captured = _record_input_proof(authority, observed_at=clock[0])
    original = captured.read_bytes()
    clock[0] += age
    capsys.readouterr()
    assert invoke("sleep-clear") == 1
    assert (authority / "sleep-intended").exists()
    assert captured.read_bytes() == original
    assert not capsys.readouterr().out


def test_corrupt_or_untrusted_receipt_keeps_marker(bound_cli, capsys):
    invoke, home, _ = bound_cli
    assert invoke("provision") == 0
    assert invoke("sleep-publish") == 0
    authority = home / ".local/state/agent-wake"
    captured = _record_input_proof(authority)
    original = captured.read_bytes()
    capsys.readouterr()
    captured.chmod(0o644)
    assert invoke("sleep-clear") == 1
    assert captured.read_bytes() == original
    captured.chmod(0o600)
    captured.write_bytes(b"{")
    assert invoke("sleep-clear") == 1
    assert (authority / "sleep-intended").exists()
    assert captured.read_bytes() == b"{"
    assert not capsys.readouterr().out


def test_existing_writer_cas_refuses_even_when_both_receipts_match(bound_cli, capsys):
    invoke, home, _ = bound_cli
    assert invoke("provision") == 0
    assert invoke("sleep-publish") == 0
    authority = home / ".local/state/agent-wake"
    _record_input_proof(authority)
    newer = {"generation": "fixture-external-writer", "at": 1}
    agent_wake_veto.write_bastion_veto(home, sleep_intended=newer)
    capsys.readouterr()
    assert invoke("sleep-clear") == 1
    assert json.loads((authority / "sleep-intended").read_bytes()) == newer
    assert (authority / "sleep-next-input.json").is_file()
    assert (authority / "sleep-publication.json").is_file()
    assert not capsys.readouterr().out


def test_receipt_operations_refuse_contended_authority(bound_cli, capsys):
    invoke, home, _ = bound_cli
    assert invoke("provision") == 0
    assert invoke("sleep-publish") == 0
    authority = home / ".local/state/agent-wake"
    publication = (authority / "sleep-publication.json").read_bytes()
    marker = (authority / "sleep-intended").read_bytes()
    capsys.readouterr()
    fd = os.open(authority, os.O_RDONLY | os.O_DIRECTORY)
    try:
        flock(fd, LOCK_EX | LOCK_NB)
        for role in ("sleep-publish", "sleep-clear"):
            assert invoke(role) == 1
    finally:
        os.close(fd)
    assert (authority / "sleep-publication.json").read_bytes() == publication
    assert (authority / "sleep-intended").read_bytes() == marker
    assert not (authority / "sleep-next-input.json").exists()
    assert not capsys.readouterr().out


def test_uncertain_clear_keeps_receipts_after_possible_effect(bound_cli, capsys, monkeypatch):
    invoke, home, _ = bound_cli
    assert invoke("provision") == 0
    assert invoke("sleep-publish") == 0
    authority = home / ".local/state/agent-wake"
    publication = authority / "sleep-publication.json"
    capture = _record_input_proof(authority)
    original = publication.read_bytes(), capture.read_bytes()
    write = agent_wake_veto_cli.write_bastion_veto

    def possible_effect(*args, **kwargs):
        write(*args, **kwargs)
        raise OSError("fixture failure after possible effect")

    monkeypatch.setattr(agent_wake_veto_cli, "write_bastion_veto", possible_effect)
    capsys.readouterr()
    assert invoke("sleep-clear") == 1
    assert not (authority / "sleep-intended").exists()
    assert (publication.read_bytes(), capture.read_bytes()) == original
    assert not capsys.readouterr().out


def test_new_publication_refuses_unsafe_existing_receipt_before_veto_write(bound_cli, capsys):
    invoke, home, _ = bound_cli
    assert invoke("provision") == 0
    assert invoke("sleep-publish") == 0
    authority = home / ".local/state/agent-wake"
    publication = authority / "sleep-publication.json"
    previous = publication.read_bytes()
    publication.chmod(0o644)
    marker = (authority / "sleep-intended").read_bytes()
    capsys.readouterr()
    assert invoke("sleep-publish") == 1
    assert (authority / "sleep-intended").read_bytes() == marker
    assert publication.read_bytes() == previous
    assert S_IMODE(publication.stat().st_mode) == 0o644
    assert not capsys.readouterr().out


def test_clear_retains_receipt_replaced_during_writer_effect(bound_cli, capsys, monkeypatch):
    invoke, home, _ = bound_cli
    assert invoke("provision") == 0
    assert invoke("sleep-publish") == 0
    authority = home / ".local/state/agent-wake"
    capture = _record_input_proof(authority)
    publication = authority / "sleep-publication.json"
    replacement = authority / "fixture-replacement"
    replacement.write_bytes(capture.read_bytes())
    replacement.chmod(0o600)
    inode = replacement.stat().st_ino
    write = agent_wake_veto_cli.write_bastion_veto

    def replace_capture(*args, **kwargs):
        write(*args, **kwargs)
        replacement.replace(capture)

    monkeypatch.setattr(agent_wake_veto_cli, "write_bastion_veto", replace_capture)
    capsys.readouterr()
    assert invoke("sleep-clear") == 1
    assert capture.stat().st_ino == inode
    assert publication.exists()
    assert not capsys.readouterr().out


@pytest.mark.parametrize("args", [(), ("unlisted",), ("provision", "--path", "/bad"), ("disable", "false")])
def test_argument_refusal_has_no_side_effects(bound_cli, capsys, args):
    invoke, home, _ = bound_cli
    assert invoke(*args) == 2
    assert not list(home.iterdir())
    assert not capsys.readouterr().out


@pytest.mark.parametrize("role", ["sleep-clear", "recover"])
def test_staged_roles_refuse_without_mutating_existing_veto(bound_cli, capsys, role):
    invoke, home, _ = bound_cli
    assert invoke("provision") == 0
    assert invoke("sleep-publish") == 0
    state = home / ".local/state/agent-wake"
    pending = state / "veto.pending"
    pending.write_bytes(b"pending fixture")
    marker = (state / "sleep-intended").read_bytes()
    capsys.readouterr()
    assert invoke(role) == 1
    assert pending.read_bytes() == b"pending fixture"
    assert (state / "sleep-intended").read_bytes() == marker
    assert not capsys.readouterr().out


def test_untrusted_manifest_or_leaf_refuses_without_replacement(bound_cli, capsys):
    invoke, home, manifest = bound_cli
    original = manifest.read_bytes()
    manifest.write_bytes(b"{}")
    assert invoke("provision") == 1
    assert not list(home.iterdir())
    manifest.write_bytes(original)
    (home / ".config").mkdir()
    outside = home / "outside"
    outside.mkdir()
    leaf = home / ".config/agent-wake"
    leaf.symlink_to(outside, target_is_directory=True)
    assert invoke("provision") == 1
    assert leaf.is_symlink()
    assert not list(outside.iterdir())
    assert not capsys.readouterr().out


def test_wrong_lock_modes_pending_and_contention_refuse(bound_cli, capsys):
    invoke, home, _ = bound_cli
    assert invoke("provision") == 0
    capsys.readouterr()
    state = home / ".local/state/agent-wake"
    lock = state / "veto.lock"
    lock.chmod(0o644)
    assert invoke("provision") == 1
    assert S_IMODE(lock.stat().st_mode) == 0o644
    lock.chmod(0o600)
    with lock.open("r+b") as held:
        flock(held, LOCK_EX | LOCK_NB)
        assert invoke("provision") == 1
        assert invoke("disable") == 1
    pending = state / "veto.pending"
    pending.touch()
    assert invoke("provision") == 1
    assert invoke("sleep-publish") == 1
    assert pending.exists()
    assert lock.read_bytes() == b"v1 ready\n"
    assert not capsys.readouterr().out
