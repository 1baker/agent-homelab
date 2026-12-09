from __future__ import annotations

import os
from pathlib import Path

import pytest
import yaml

from agent_homelab.private_headers import PrivateHeaderError, write_private_header_overlay


def test_writer_publishes_only_private_middleware(tmp_path: Path, capsys) -> None:
    source = tmp_path / "fixture-input"
    source.write_text("synthetic-header-fixture\n")
    source.chmod(0o600)
    destination = tmp_path / "zz-private-view.yml"
    assert write_private_header_overlay(source, destination, header_name="X-View-Guard") is None
    assert destination.stat().st_mode & 0o777 == 0o600
    assert destination.stat().st_uid == os.geteuid()
    assert yaml.safe_load(destination.read_text()) == {
        "http": {"middlewares": {"private-headers-view": {
            "headers": {"customRequestHeaders": {"X-View-Guard": "synthetic-header-fixture"}}
        }}}
    }
    assert capsys.readouterr() == ("", "")


def test_missing_private_input_writes_no_overlay(tmp_path: Path) -> None:
    destination = tmp_path / "zz-private-view.yml"
    with pytest.raises(PrivateHeaderError, match="input is unavailable"):
        write_private_header_overlay(tmp_path / "missing", destination)
    assert not destination.exists()


def test_writer_rejects_filename_outside_reserved_pattern(tmp_path: Path) -> None:
    with pytest.raises(PrivateHeaderError, match="filename must match"):
        write_private_header_overlay(tmp_path / "missing", tmp_path / "services.yml")
    assert not list(tmp_path.iterdir())
