import importlib.util
import json
import sys
from hashlib import sha256
from pathlib import Path

import pytest

from agent_homelab import agent_wake_bastion_reader
from agent_homelab.agent_wake_bastion_deployment import render_bastion_deployment


@pytest.fixture
def operands(tmp_path):
    source = Path(agent_wake_bastion_reader.__file__).read_bytes()
    writers = {
        role: sha256(role.encode("ascii")).hexdigest()
        for role in ("sleep-publish", "sleep-clear", "disable", "provision", "recovery")
    }
    return {
        "home": str(tmp_path / "owner"),
        "writers": writers,
        "reader_source": source,
        "reviewed_reader_sha256": sha256(source).hexdigest(),
    }


def test_rendered_binding_and_exact_reader_allow_one_clear_observation(operands, tmp_path, monkeypatch, capsysbinary):
    deployment = render_bastion_deployment(**operands)
    assert render_bastion_deployment(**operands) == deployment
    assert not Path(operands["home"]).exists()
    assert deployment.manifest_path.as_posix() == "/etc/agent-homelab/agent-wake-veto.json"
    assert deployment.lock_bytes == b"v1 ready\n"
    assert deployment.lock_mode == 0o600
    assert json.loads(deployment.manifest)["writers"] == operands["writers"]
    assert deployment.state_directory.as_posix() == operands["home"] + "/.local/state/agent-wake"
    assert deployment.config_directory.as_posix() == operands["home"] + "/.config/agent-wake"
    assert deployment.maintenance_directory.as_posix() == operands["home"] + "/.local/state/maintenance"

    for directory in (deployment.state_directory, deployment.config_directory, deployment.maintenance_directory):
        Path(directory).mkdir(parents=True, mode=0o700)
    manifest = tmp_path / "binding.json"
    manifest.write_bytes(deployment.manifest)
    manifest.chmod(0o600)
    lock = Path(deployment.state_directory) / "veto.lock"
    lock.write_bytes(deployment.lock_bytes)
    lock.chmod(deployment.lock_mode)
    module_path = tmp_path / "qualified_reader.py"
    module_path.write_bytes(deployment.reader_source)
    spec = importlib.util.spec_from_file_location("agent_homelab._qualified_reader_fixture", module_path)
    assert spec is not None and spec.loader is not None
    reader = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reader)
    monkeypatch.setattr(reader, "BINDING_PATH", manifest)
    monkeypatch.setattr(sys, "argv", [str(module_path)])
    assert reader.main() == 0
    assert capsysbinary.readouterr().out == b'{"disabled":false,"sleep_intended":null,"lock_present":false}\n'

    pending = Path(deployment.state_directory) / "veto.pending"
    pending.touch()
    assert reader.main() == 1
    assert capsysbinary.readouterr().out == b""
    pending.unlink()

    changed = json.loads(deployment.manifest)
    changed["writers"]["recovery"] = "0" * 64
    manifest.write_text(json.dumps(changed))
    assert reader.main() == 1
    assert capsysbinary.readouterr().out == b""


@pytest.mark.parametrize(
    "role",
    ("sleep-publish", "sleep-clear", "disable", "provision", "recovery"),
)
def test_each_writer_role_is_required(operands, role):
    operands["writers"].pop(role)
    with pytest.raises(ValueError, match="incomplete"):
        render_bastion_deployment(**operands)


@pytest.mark.parametrize("home", ("/", "//home/owner", "home/owner", "/home//owner", "/home/" + "../owner", "/home/owner\n"))
def test_noncanonical_authority_home_is_rejected(operands, home):
    with pytest.raises(ValueError, match="authority home"):
        render_bastion_deployment(**{**operands, "home": home})


def test_renderer_rejects_unreviewed_source_and_missing_pin(operands):
    source = operands["reader_source"]
    with pytest.raises(ValueError, match="reviewed reader"):
        render_bastion_deployment(**{**operands, "reader_source": source + b"\n"})
    missing_pin = b"# no declaration\n"
    with pytest.raises(ValueError, match="pin declaration"):
        render_bastion_deployment(
            **{**operands, "reader_source": missing_pin, "reviewed_reader_sha256": sha256(missing_pin).hexdigest()}
        )


def test_extra_writers_are_preserved_and_bad_or_oversized_inventory_is_rejected(operands):
    with_extra = {**operands["writers"], "extra-coordinated-writer": "a" * 64}
    rendered = render_bastion_deployment(**{**operands, "writers": with_extra})
    assert json.loads(rendered.manifest)["writers"] == with_extra
    for bad in ({"Not an inventory name": "a" * 64}, {"bad-digest": "unqualified"}):
        with pytest.raises(ValueError, match="writer digest or name"):
            render_bastion_deployment(**{**operands, "writers": {**with_extra, **bad}})
    oversized = {**with_extra, **{f"additional-writer-{index}": "a" * 64 for index in range(100)}}
    with pytest.raises(ValueError, match="size limit"):
        render_bastion_deployment(**{**operands, "writers": oversized})
