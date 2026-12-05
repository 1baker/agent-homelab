"""Rehearse the Windows owner launcher using only fixture files and callbacks."""

import hashlib
import json
import runpy
import tempfile
import unittest
from pathlib import Path

MODULE = runpy.run_path(str(Path(__file__).resolve().parents[1] / "scripts/wsl-mirrored-windows-launch.py"))
OLD = "2026-01-01T00:00:00.0000000Z"
NEW = "2026-01-02T00:00:00.0000000Z"
SID = "S-1-5-21-100"
GUEST = "11111111-1111-4111-8111-111111111111"
RECOVERED = "22222222-2222-4222-8222-222222222222"


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


class WindowsLaunchTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.root / "state").mkdir()
        self.profile = self.root / "profile"
        self.profile.mkdir()
        self.identity = {"Sid": SID, "BootUtc": NEW, "Profile": str(self.profile)}
        old_boot, _ = MODULE["_boot_id"](SID, OLD)
        self.post_boot, boot_time = MODULE["_boot_id"](SID, NEW)
        self.now = boot_time + 20
        self.calls = []
        self.proof = True
        firewall = {"PersistentStore": {"Rules": {}}, "ActiveStore": {"Rules": {}}}
        matrix = {"schema": 1, "targets": {"fixture-ui": "tailnet", "relay": "bastion", "origin": "private"}}
        values = {
            "config_backup": b"[wsl2]\nnetworkingMode=nat\n",
            "config_candidate": b"[wsl2]\nnetworkingMode=mirrored\n",
            "firewall_baseline": json.dumps(firewall).encode(),
            "firewall_candidate": json.dumps(firewall).encode(),
            "exposure_matrix": json.dumps(matrix).encode(),
        }
        refs = {}
        for kind, raw in values.items():
            name = kind.replace("_", "-")
            (self.root / name).write_bytes(raw)
            refs[kind] = {"file": name, "sha256": digest(raw)}
        self.scope = refs["exposure_matrix"]["sha256"]
        packet = json.dumps({
            "schema": 1, "attempt": "fixture-attempt", "baseline_boot": old_boot,
            "scope_sha256": self.scope, "artifacts": refs,
        }).encode()
        (self.root / "packet.json").write_bytes(packet)
        raw = json.dumps({
            "schema": 1, "attempt": "fixture-attempt", "owner_sid": SID,
            "baseline_boot_utc": OLD, "packet_sha256": digest(packet), "scope_sha256": self.scope,
            "collection_seconds": 10, "recovery_proof_seconds": 2,
        }).encode()
        self.request = self.root / "owner.json"
        self.request.write_bytes(raw)
        self.request_sha256 = digest(raw)

    def receipt(self, phase, boot):
        return {
            "schema": 1, "attempt": "fixture-attempt", "phase": phase, "boot": boot,
            "windows_boot": self.post_boot, "scope_sha256": self.scope, "observed_at": self.now,
            "network_mode": MODULE["CHECKLIST"]["MODES"][phase],
            "checks": dict.fromkeys(MODULE["CHECKLIST"]["REQUIRED"][phase], "pass"),
        }

    def bridge(self, binding, recovered, *, system_root):
        self.assertEqual(Path(binding["ConfigPath"]), self.profile / ".wslconfig")
        self.assertEqual(Path(binding["BackupPath"]).read_bytes(), b"[wsl2]\nnetworkingMode=nat\n")
        self.assertEqual(binding["PostSwitchBootUtc"], NEW)
        def action(name):
            def run():
                self.calls.append(name)
                if name == "shutdown" and self.proof:
                    (self.root / "recovered-baseline.json").write_text(json.dumps(self.receipt("baseline", RECOVERED)))
                return True
            return run
        return MODULE["RECOVERY"]["ROLLBACK"]["RecoveryOperations"](
            action("config"), action("firewall"), action("verify"), action("shutdown"), recovered,
        )

    def invoke(self, armed=True):
        def pause(seconds):
            self.now += seconds

        return MODULE["launch"](
            self.request, self.request_sha256, armed=armed, system_root=self.root,
            get_owner=lambda _: self.identity, make_bridge=self.bridge, clock=lambda: self.now, pause=pause,
        )

    def test_missing_wsl_boot_uses_windows_identity_and_fresh_recovery_proof(self):
        self.assertEqual(self.invoke()["status"], "rolled_back")
        self.assertEqual(self.invoke()["status"], "rolled_back")
        self.assertEqual(self.calls, ["config", "firewall", "verify", "shutdown"])

    def test_missing_wsl_boot_waits_until_collection_deadline(self):
        self.now -= 12
        started = self.now
        self.assertEqual(self.invoke()["status"], "rolled_back")
        self.assertGreaterEqual(self.now, started + 2)
        self.assertEqual(self.calls.count("shutdown"), 1)

    def test_missing_recovery_proof_keeps_manual_reservation(self):
        self.proof = False
        self.assertEqual(self.invoke()["stage"], "verify_recovered_baseline")
        self.assertEqual(self.invoke()["stage"], "prior_reservation")
        self.assertEqual(self.calls.count("shutdown"), 1)

    def test_wrong_owner_old_boot_and_unarmed_do_not_dispatch(self):
        self.assertEqual(self.invoke(armed=False)["status"], "not_armed")
        self.identity["Sid"] = "S-1-5-21-200"
        self.assertEqual(self.invoke()["stage"], "owner_request_refused")
        self.identity.update(Sid=SID, BootUtc=OLD)
        self.assertEqual(self.invoke()["stage"], "owner_request_refused")
        self.assertEqual(self.calls, [])

    def test_previous_guest_boot_is_not_recovery_proof(self):
        self.proof = False
        incoming = self.receipt("post-switch", GUEST)
        incoming["observed_at"] -= 15
        (self.root / "post-switch.json").write_text(json.dumps(incoming))
        (self.root / "recovered-baseline.json").write_text(json.dumps(self.receipt("baseline", GUEST)))
        self.assertEqual(self.invoke()["stage"], "verify_recovered_baseline")
        self.assertEqual(self.calls.count("shutdown"), 1)
