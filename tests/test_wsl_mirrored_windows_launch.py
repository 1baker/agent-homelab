"""Rehearse the Windows owner launcher using only fixture files and callbacks."""

import hashlib
import json
import os
import runpy
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

MODULE = runpy.run_path(str(Path(__file__).resolve().parents[1] / "scripts/wsl-mirrored-windows-launch.py"))
OLD = "2026-01-01T00:00:00.0000000Z"
NEW = "2026-01-02T00:00:00.0000000Z"
SID = "S-1-5-21-100"
FIXTURE = runpy.run_path(str(Path(__file__).with_name("test_wsl_mirrored_checklist.py")))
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
        self.elapsed = 0
        self.wall_step = 0
        self.collector_delay = 0
        self.shutdown_completed = False
        self.budgets = []
        self.proof = True
        self.stale_proof = False
        self.fail_shutdown = False
        self.expire_recovery = False
        self.witnessed_boot = RECOVERED
        self.uptime = "0.50"
        self.collector = b"# reviewed collector fixture"
        (self.root / "recovery-collector.py").write_bytes(self.collector)
        self.target = self.root / "config" / ".wslconfig"
        firewall = {"PersistentStore": {"Rules": {}}, "ActiveStore": {"Rules": {}}}
        values = {
            "config_backup": b"[wsl2]\nnetworkingMode=nat\n",
            "config_candidate": b"[wsl2]\nnetworkingMode=mirrored\n",
            "firewall_baseline": json.dumps(firewall).encode(),
            "firewall_candidate": json.dumps(firewall).encode(),
            "exposure_matrix": FIXTURE["MATRIX"],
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
            "schema": 2, "attempt": "fixture-attempt", "owner_sid": SID,
            "baseline_boot_utc": OLD, "packet_sha256": digest(packet), "scope_sha256": self.scope,
            "collection_seconds": 10, "recovery_proof_seconds": 4,
            "config_alias": str(self.profile / ".wslconfig"), "config_target": str(self.target),
            "recovery_distro": "FixtureLinux", "recovery_collector_sha256": digest(self.collector),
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

    def bridge(self, binding, *, system_directory):
        self.assertEqual(system_directory, self.root)
        self.assertEqual(Path(binding["ConfigPath"]), self.profile / ".wslconfig")
        self.assertEqual(Path(binding["ConfigTargetPath"]), self.target)
        self.assertEqual(binding["RecoveryDistro"], "FixtureLinux")
        self.assertEqual(Path(binding["BackupPath"]).read_bytes(), b"[wsl2]\nnetworkingMode=nat\n")
        self.assertEqual(binding["PostSwitchBootUtc"], NEW)

        def action(name):
            def run():
                self.calls.append(name)
                return True
            return run

        def shutdown():
            self.calls.append("shutdown")
            self.started_shutdown_at = self.now
            self.now += 6
            self.elapsed += 6
            self.shutdown_completed = not self.fail_shutdown
            return self.shutdown_completed

        def restart(remaining):
            self.budgets.append(("restart", remaining))
            self.calls.append("restart")
            self.now += 1
            self.elapsed += 1
            return json.dumps({"Boot": self.witnessed_boot, "Uptime": self.uptime}).encode()

        return SimpleNamespace(
            preflight=action("preflight"), restore_wsl_config=action("config"),
            restore_firewall=action("firewall"), verify_restored_settings=action("verify"),
            shutdown_wsl=shutdown, restart_wsl=restart,
        )

    def collect_recovery(self, source, challenge_path, timeout):
        self.calls.append("collector")
        self.assertEqual(source, self.collector)
        self.assertGreater(timeout, 0)
        self.budgets.append(("collector", timeout))
        challenge = json.loads(challenge_path.read_text())
        self.assertEqual(challenge["issued_at"], self.now)
        if not self.proof:
            return {}
        result = self.receipt("baseline", self.witnessed_boot)
        for key in ("nonce", "request_sha256", "distro"):
            result[key] = challenge[key]
        if self.stale_proof:
            result["observed_at"] = self.started_shutdown_at
        self.elapsed += self.collector_delay
        return result

    def witness_post_switch(self):
        witness = {
            "attempt": "fixture-attempt", "windows_boot": self.post_boot,
            "request_sha256": self.request_sha256, "distro": "FixtureLinux",
            "observed_at": self.now - 15, "boot": GUEST,
        }
        (self.root / "post-switch-witness.json").write_text(json.dumps(witness))

    def invoke(self, armed=True):
        def pause(seconds):
            self.now += seconds

        def monotonic():
            value = self.elapsed
            if self.shutdown_completed:
                self.shutdown_completed = False
                self.now += self.wall_step
                if self.expire_recovery:
                    self.elapsed += 5
            return value

        return MODULE["launch"](
            self.request, self.request_sha256, armed=armed, system_directory=self.root,
            get_owner=lambda _: self.identity, make_bridge=self.bridge, collect_recovery=self.collect_recovery,
            clock=lambda: self.now, monotonic=monotonic, pause=pause,
        )

    def test_missing_wsl_boot_uses_windows_identity_and_fresh_recovery_proof(self):
        self.assertEqual(self.invoke()["status"], "rolled_back")
        self.assertEqual(self.invoke()["status"], "rolled_back")
        self.assertEqual(self.calls, ["preflight", "config", "firewall", "verify", "shutdown", "restart", "collector"])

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
        self.witness_post_switch()
        self.witnessed_boot = GUEST
        self.assertEqual(self.invoke()["stage"], "verify_recovered_baseline")
        self.assertNotIn("collector", self.calls)

    def test_receipt_observed_during_shutdown_is_refused(self):
        self.stale_proof = True
        self.assertEqual(self.invoke()["stage"], "verify_recovered_baseline")
        self.assertEqual(self.calls[-2:], ["restart", "collector"])
        self.assertEqual(self.invoke()["stage"], "prior_reservation")

    def test_restart_requires_successful_shutdown_and_fresh_guest_without_candidate_receipt(self):
        self.fail_shutdown = True
        self.assertEqual(self.invoke()["stage"], "shutdown_wsl")
        self.assertNotIn("restart", self.calls)

    def test_old_guest_uptime_fails_even_when_no_candidate_boot_is_known(self):
        self.uptime = "20.00"
        self.assertEqual(self.invoke()["stage"], "verify_recovered_baseline")
        self.assertNotIn("collector", self.calls)

    def test_unwitnessed_post_switch_report_cannot_authorize_keep(self):
        report = self.receipt("post-switch", GUEST)
        report.update(request_sha256=self.request_sha256, distro="FixtureLinux", observed_at=self.now - 15,
                      exposure=FIXTURE["fixture_observations"]())
        (self.root / "post-switch.json").write_text(json.dumps(report))
        self.assertEqual(self.invoke()["status"], "rolled_back")

    def test_matching_independent_post_switch_witness_allows_keep_without_effects(self):
        self.witness_post_switch()
        report = self.receipt("post-switch", GUEST)
        report.update(request_sha256=self.request_sha256, distro="FixtureLinux", observed_at=self.now - 15,
                      exposure=FIXTURE["fixture_observations"]())
        (self.root / "post-switch.json").write_text(json.dumps(report))
        self.assertEqual(self.invoke()["status"], "retained")
        self.assertEqual(self.calls, [])

    def test_changed_collector_refuses_owner_request_before_dispatch(self):
        (self.root / "recovery-collector.py").write_bytes(b"unreviewed collector")
        self.assertEqual(self.invoke()["stage"], "owner_request_refused")
        self.assertEqual(self.calls, [])

    def test_expired_recovery_budget_does_not_dispatch_restart(self):
        self.expire_recovery = True
        self.assertEqual(self.invoke()["stage"], "verify_recovered_baseline")
        self.assertNotIn("restart", self.calls)
        self.assertNotIn("collector", self.calls)

    def test_identity_query_uses_only_native_module_environment(self):
        result = subprocess.CompletedProcess([], 0, json.dumps(self.identity).encode())
        run = Mock(return_value=result)
        with patch.dict(os.environ, {"PSModulePath": "untrusted", "SystemRoot": "untrusted"}):
            self.assertEqual(MODULE["read_owner"](self.root, run=run), self.identity)
        argv, options = run.call_args
        self.assertEqual(Path(argv[0][0]), self.root / "WindowsPowerShell/v1.0/powershell.exe")
        self.assertEqual(options["cwd"], self.root)
        self.assertEqual(options["env"]["PSModulePath"], str(self.root / "WindowsPowerShell/v1.0/Modules"))
        self.assertNotIn("untrusted", options["env"].values())

    def test_backward_wall_step_cannot_expand_restart_or_collection_budget(self):
        self.now += 60
        self.wall_step = -60
        self.assertEqual(self.invoke()["status"], "rolled_back")
        self.assertEqual(self.budgets, [("restart", 4), ("collector", 3)])
        self.assertLess(self.now, self.started_shutdown_at)

    def test_valid_proof_after_monotonic_deadline_is_refused(self):
        self.now += 60
        self.wall_step = -60
        self.collector_delay = 4
        self.assertEqual(self.invoke()["stage"], "verify_recovered_baseline")
        self.assertEqual(self.budgets, [("restart", 4), ("collector", 3)])
        self.assertEqual(self.invoke()["stage"], "prior_reservation")
