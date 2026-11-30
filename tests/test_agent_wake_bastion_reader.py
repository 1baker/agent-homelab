"""Test the no-argument bastion reader with a disposable deployment."""

import json
import os
import tempfile
import unittest
from fcntl import LOCK_EX, LOCK_NB, flock
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from agent_homelab import agent_wake_bastion_reader as reader
from agent_homelab.agent_wake import WAKE_RECORD_BYTES

CLEAR = b'{"disabled":false,"sleep_intended":null,"lock_present":false}\n'


class BastionReaderTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.home = self.root / "owner"
        self.authority = self.home / ".local/state/agent-wake"
        self.config = self.home / ".config/agent-wake"
        self.maintenance = self.home / ".local/state/maintenance"
        for directory in (self.authority, self.config, self.maintenance):
            directory.mkdir(parents=True)
        self.lock = self.authority / "veto.lock"
        self.lock.write_bytes(b"v1 ready\n")
        self.lock.chmod(0o600)

        self.binding = self.root / "deployment.json"
        self.payload = {
            "authority_dir": str(self.authority),
            "writers": {"disable": "a" * 64, "intentional-sleep": "b" * 64},
        }
        self.pin = self.write_binding(self.payload)
        self.enterContext(patch.object(reader, "BINDING_PATH", self.binding))
        self.enterContext(patch.object(reader, "REVIEWED_BINDING_SHA256", self.pin))

    def write_binding(self, payload):
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("ascii")
        pin = sha256(canonical).hexdigest()
        self.binding.write_text(json.dumps({**payload, "sha256": pin}), encoding="ascii")
        self.binding.chmod(0o600)
        return pin

    def run_reader(self, *args):
        stream = BytesIO()
        with (
            patch.object(reader.sys, "argv", ["fixture-reader", *args]),
            patch.object(reader.sys, "stdout", SimpleNamespace(buffer=stream)),
        ):
            status = reader.main()
        return status, stream.getvalue()

    def assert_refused(self, *args):
        status, output = self.run_reader(*args)
        self.assertNotEqual(status, 0)
        self.assertEqual(output, b"")

    def test_no_argument_command_publishes_one_wire_frame(self):
        self.assertEqual(self.run_reader(), (0, CLEAR))
        (self.config / "DISABLE").touch()
        self.assertEqual(self.run_reader(), (0, CLEAR.replace(b'"disabled":false', b'"disabled":true')))

    def test_request_cannot_override_path_or_qualification(self):
        for argument in ("--writer-protocol-verified", str(self.binding), self.pin):
            with self.subTest(argument=argument):
                self.assert_refused(argument)
        with (
            patch.object(reader, "REVIEWED_BINDING_SHA256", None),
            patch.dict(os.environ, {"AGENT_WAKE_BINDING_SHA256": self.pin}),
        ):
            self.assert_refused()

    def test_missing_fixed_path_ignores_environment_override(self):
        self.binding.unlink()
        alternate = self.root / "other.json"
        with patch.object(self, "binding", alternate):
            self.write_binding(self.payload)
        with patch.dict(os.environ, {"AGENT_WAKE_BINDING_PATH": str(alternate)}):
            self.assert_refused()

    def test_untrusted_manifest_file_is_refused(self):
        for mode in (0o620, 0o602):
            with self.subTest(mode=mode):
                self.binding.chmod(mode)
                self.assert_refused()
        self.binding.chmod(0o600)
        with patch.object(reader.os, "geteuid", return_value=self.binding.stat().st_uid + 1):
            self.assert_refused()
        target = self.binding.rename(self.root / "copied.json")
        self.binding.symlink_to(target)
        self.assert_refused()
        self.binding.unlink()
        os.mkfifo(self.binding, 0o600)
        self.assert_refused()
        self.binding.unlink()
        self.assert_refused()

    def test_closed_schema_rejects_invalid_pinned_manifests(self):
        for patch_fields in (
            {"extra": True},
            {"writers": {}},
            {"writers": {"disable": "not-a-digest"}},
            {"writers": {"-disable": "a" * 64}},
            {"authority_dir": "relative/.local/state/agent-wake"},
            {"authority_dir": str(self.authority) + "/../agent-wake"},
            {"authority_dir": str(self.home)},
        ):
            with self.subTest(patch_fields=patch_fields):
                pin = self.write_binding({**self.payload, **patch_fields})
                with patch.object(reader, "REVIEWED_BINDING_SHA256", pin):
                    self.assert_refused()

    def test_rehashed_changes_and_wrong_declared_digest_are_refused(self):
        self.write_binding({**self.payload, "writers": {"disable": "c" * 64}})
        self.assert_refused()
        self.binding.write_text(json.dumps({**self.payload, "sha256": "f" * 64}), encoding="ascii")
        self.assert_refused()

    def test_bad_and_oversized_records_are_refused(self):
        text = self.binding.read_bytes()
        for bad in (b"", b"not json", b'{"sha256":"a",' + text[1:], text + b" " * WAKE_RECORD_BYTES):
            with self.subTest(size=len(bad)):
                self.binding.write_bytes(bad)
                self.assert_refused()

    def test_missing_contended_and_pending_authority_are_refused(self):
        with self.lock.open("rb") as held:
            flock(held, LOCK_EX | LOCK_NB)
            self.assert_refused()
        pending = self.authority / "veto.pending"
        pending.touch(mode=0o600)
        self.assert_refused()
        pending.unlink()
        self.lock.unlink()
        self.assert_refused()

    def test_output_larger_than_wire_limit_is_refused(self):
        marker = {"generation": "a" * (WAKE_RECORD_BYTES - 65), "at": 1}
        (self.authority / "sleep-intended").write_text(json.dumps(marker), encoding="ascii")
        self.assert_refused()

    def test_short_write_or_failed_flush_cannot_exit_successfully(self):
        for operation, behavior in (("write", {"return_value": 1}), ("flush", {"side_effect": OSError})):
            stream = BytesIO()
            with (
                self.subTest(operation=operation),
                patch.object(stream, operation, **behavior),
                patch.object(reader.sys, "argv", ["fixture-reader"]),
                patch.object(reader.sys, "stdout", SimpleNamespace(buffer=stream)),
            ):
                self.assertEqual(reader.main(), 1)
