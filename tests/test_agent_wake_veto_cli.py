import json
import os
import sys
from fcntl import LOCK_EX, LOCK_NB, flock
from hashlib import sha256
from pathlib import Path
from stat import S_IMODE

import pytest

from agent_homelab import agent_wake_bastion_reader, agent_wake_veto_cli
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

    def invoke(*args):
        monkeypatch.setattr(sys, "argv", ["agent-wake-veto", *args])
        return agent_wake_veto_cli.main()

    return invoke, home, manifest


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
