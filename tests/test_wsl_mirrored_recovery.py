"""End-to-end synthetic cutover evidence and once-only rollback rehearsal."""

import hashlib
import json
import runpy
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/wsl-mirrored-recovery.py"
MODULE = runpy.run_path(str(SCRIPT))
FIRST_BOOT = "11111111-1111-4111-8111-111111111111"
SECOND_BOOT = "22222222-2222-4222-8222-222222222222"
TARGETS = {"phone-ui": "tailnet", "private-control": "private", "existing-relay": "bastion"}


def digest(data):
    return hashlib.sha256(data).hexdigest()


class RecoveryCompositionTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.state = self.root / "receipts"
        self.state.mkdir()
        self.artifacts = {
            "config_backup": b"[wsl2]\nnetworkingMode=nat\n",
            "config_candidate": b"[wsl2]\nnetworkingMode=mirrored\n",
            "firewall_baseline": b"{}",
            "firewall_candidate": b"{}",
            "exposure_matrix": json.dumps({"schema": 1, "targets": TARGETS}).encode(),
        }
        scope = digest(self.artifacts["exposure_matrix"])
        refs = {}
        for kind, raw in self.artifacts.items():
            name = kind.replace("_", "-")
            (self.root / name).write_bytes(raw)
            refs[kind] = {"file": name, "sha256": digest(raw)}
        packet = self.root / "approved.json"
        packet.write_bytes(json.dumps({
            "schema": 1, "attempt": "fixture-attempt", "baseline_boot": FIRST_BOOT,
            "scope_sha256": scope, "artifacts": refs,
        }).encode())
        self.context = MODULE["RecoveryContext"](
            packet, digest(packet.read_bytes()), "fixture-attempt", FIRST_BOOT, SECOND_BOOT,
            scope, "fixture-guest", self.state, 100, 120, 115,
        )
        self.calls = []

    def operations(self, artifacts):
        self.assertEqual(artifacts, self.artifacts)
        stages = ("config", "firewall", "settings", "shutdown", "baseline")
        def action(stage):
            def run():
                self.calls.append(stage)
                return True
            return run

        return MODULE["ROLLBACK"]["RecoveryOperations"](*(action(stage) for stage in stages))

    def evidence(self, *, denied_phone=False):
        observations = {
            source: {target: "allow" if route == lane else "deny" for target, route in TARGETS.items()}
            for source, lane in MODULE["CHECKLIST"]["EXPOSURE_SOURCES"].items()
        }
        if denied_phone:
            observations["approved_tailnet"]["phone-ui"] = "deny"
        return json.dumps({
            "schema": 1, "phase": "post-switch", "attempt": "fixture-attempt",
            "boot": "fixture-guest", "scope_sha256": self.context.scope_sha256,
            "network_mode": "mirrored", "observed_at": 110, "exposure": observations,
            "checks": dict.fromkeys(MODULE["CHECKLIST"]["REQUIRED"]["post-switch"], "pass"),
        }).encode()

    def recover(self, evidence, *, context=None, armed=True):
        return MODULE["recover"](context or self.context, evidence, self.operations, armed_post_switch=armed)

    def test_healthy_cutover_never_builds_or_calls_operations(self):
        result = MODULE["recover"](
            self.context, self.evidence(), lambda _: self.fail("unexpected operations factory"), armed_post_switch=True,
        )
        self.assertEqual(result["status"], "retained")
        for context in (self.context, replace(self.context, now=121)):
            replay = MODULE["recover"](
                context, None, lambda _: self.fail("replay built an operations factory"), armed_post_switch=True,
            )
            self.assertEqual(replay, result)
        self.assertEqual(self.calls, [])

    def test_no_wsl_boot_waits_then_restores_once(self):
        early = replace(self.context, guest_boot=None)
        expired = replace(early, now=121)
        self.assertEqual(self.recover(None, context=early)["status"], "awaiting_evidence")
        self.assertEqual(self.recover(None, context=expired)["status"], "rolled_back")
        self.assertEqual(self.recover(None, context=expired)["status"], "rolled_back")
        self.assertEqual(self.calls, ["config", "firewall", "settings", "shutdown", "baseline"])

    def test_bound_failed_phone_check_rolls_back_immediately(self):
        self.assertEqual(self.recover(self.evidence(denied_phone=True))["status"], "rolled_back")
        self.assertEqual(self.calls.count("shutdown"), 1)

    def test_changed_packet_or_unarmed_attempt_has_no_effect(self):
        self.assertEqual(self.recover(None, armed=False)["status"], "not_armed")
        changed = replace(self.context, packet_sha256="f" * 64, now=121)
        self.assertEqual(self.recover(None, context=changed)["stage"], "packet_refused")
        self.assertEqual(self.calls, [])
