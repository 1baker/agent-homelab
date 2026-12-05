"""Fixture coverage for digest-bound Windows rollback inputs."""

import hashlib
import json
import runpy
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/wsl-mirrored-recovery-packet.py"
VALIDATE = runpy.run_path(str(SCRIPT))["validate_packet"]


def digest(data):
    return hashlib.sha256(data).hexdigest()


class RecoveryPacketTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.root / "packet.json"
        self.artifacts = {
            "config_backup": b"[wsl2]\r\nnetworkingMode=nat\r\n",
            "config_candidate": b"[wsl2]\r\nnetworkingMode=mirrored\r\n",
            "firewall_baseline": b'{"PersistentStore":{},"ActiveStore":{}}',
            "firewall_candidate": b'{"PersistentStore":{},"ActiveStore":{}}',
            "exposure_matrix": b'{"schema":1,"targets":{"fixture":"private"}}',
        }
        self.binding = {
            "attempt": "fixture-attempt",
            "baseline_boot": "11111111-1111-4111-8111-111111111111",
            "post_switch_boot": "22222222-2222-4222-8222-222222222222",
            "scope_sha256": digest(self.artifacts["exposure_matrix"]),
        }
        refs = {}
        for key, data in self.artifacts.items():
            name = key.replace("_", "-")
            (self.root / name).write_bytes(data)
            refs[key] = {"file": name, "sha256": digest(data)}
        self.packet = {
            "schema": 1, "attempt": self.binding["attempt"],
            "baseline_boot": self.binding["baseline_boot"],
            "scope_sha256": self.binding["scope_sha256"], "artifacts": refs,
        }

    def verify(self, **options):
        data = json.dumps(self.packet).encode()
        self.path.write_bytes(data)
        return VALIDATE(self.path, digest(data), **{**self.binding, **options})

    def test_returns_the_exact_reviewed_bytes(self):
        self.assertEqual(self.verify(), self.artifacts)

    def test_same_reviewed_packet_can_bind_a_new_windows_boot(self):
        self.assertEqual(self.verify(post_switch_boot="33333333-3333-4333-8333-333333333333"), self.artifacts)
        self.packet["post_switch_boot"] = self.binding["post_switch_boot"]
        with self.assertRaisesRegex(ValueError, "unexpected packet fields"):
            self.verify()

    def test_refuses_changed_packet_and_changed_backup(self):
        data = json.dumps(self.packet).encode()
        self.path.write_bytes(data + b" ")
        with self.assertRaisesRegex(ValueError, "differs from the reviewed bytes"):
            VALIDATE(self.path, digest(data), **self.binding)
        (self.root / "config-backup").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "differs from the reviewed bytes"):
            self.verify()

    def test_refuses_stale_boot_and_mismatched_scope(self):
        with self.assertRaisesRegex(ValueError, "must differ"):
            self.verify(post_switch_boot=self.binding["baseline_boot"])
        with self.assertRaisesRegex(ValueError, "packet binding mismatch"):
            self.verify(scope_sha256="f" * 64)

    def test_refuses_artifact_alias_and_path_escape(self):
        ref = self.packet["artifacts"]["firewall_candidate"]
        for name in ("../candidate", "packet.json", "config-backup", "z:other"):
            with self.subTest(name=name):
                ref["file"] = name
                with self.assertRaisesRegex(ValueError, "unexpected artifact name"):
                    self.verify()

    def test_refuses_unexpected_networking_mode_even_with_matching_digest(self):
        candidate = self.artifacts["config_backup"]
        (self.root / "config-candidate").write_bytes(candidate)
        self.packet["artifacts"]["config_candidate"]["sha256"] = digest(candidate)
        with self.assertRaisesRegex(ValueError, "unexpected backup or candidate networking mode"):
            self.verify()
