"""Rollback rehearsal with disposable receipts and fake Windows operations."""

import json
import runpy
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/wsl-mirrored-rollback.py"
MODULE = runpy.run_path(str(SCRIPT))
BINDING = {"request_sha256": "a" * 64, "packet_sha256": "b" * 64, "windows_boot": "boot"}
STAGES = [
    "preflight",
    "restore_wsl_config", "restore_firewall", "verify_restored_settings",
    "shutdown_wsl", "verify_recovered_baseline",
]


class RollbackTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.calls = []

    def actions(self, fail=None, *, pause=None):
        def callback(stage):
            def run():
                self.calls.append(stage)
                if stage == fail:
                    raise OSError("synthetic")
                if pause and stage == "restore_wsl_config":
                    pause[0].set()
                    return pause[1].wait(timeout=3)
                return True
            return run
        return MODULE["RecoveryOperations"](*(callback(stage) for stage in STAGES))

    def supervise(self, verdict, *, operations=None, armed=True, attempt="fixture-attempt"):
        return MODULE["supervise_rollback"](
            self.root, attempt, verdict, operations or self.actions(),
            armed_post_switch=armed, binding=BINDING,
        )

    def test_retained_and_unarmed_run_no_operations(self):
        self.assertEqual(self.supervise("retain_mirrored")["status"], "retained")
        self.assertEqual(self.supervise(None, armed=False)["status"], "not_armed")
        self.assertEqual(self.supervise(None, attempt="../outside")["status"], "not_armed")
        self.assertEqual(self.calls, [])
        receipt = self.root / "fixture-attempt/result.json"
        self.assertEqual(json.loads(receipt.read_text()), {
            "binding": BINDING, "result": {"status": "retained", "stage": "post_switch_checks"},
        })
        self.assertEqual(self.supervise("rollback_required")["status"], "retained")
        self.assertEqual(self.calls, [])

    def test_missing_post_switch_evidence_restores_before_shutdown(self):
        report = self.supervise(None)
        self.assertEqual(report, {"status": "rolled_back", "stage": "verify_recovered_baseline"})
        self.assertEqual(self.calls, STAGES)
        self.assertEqual(json.loads((self.root / "fixture-attempt/result.json").read_text()),
                         {"binding": BINDING, "result": report})
        self.assertEqual(self.supervise("retain_mirrored"), report)
        self.assertEqual(self.calls, STAGES)

    def test_unverified_restored_firewall_blocks_shutdown(self):
        report = self.supervise("rollback_required", operations=self.actions("restore_firewall"))
        self.assertEqual(report, {"status": "manual_recovery_required", "stage": "restore_firewall"})
        self.assertEqual(self.calls, STAGES[:3])

    def test_ambiguous_shutdown_is_never_retried(self):
        report = self.supervise("rollback_required", operations=self.actions("shutdown_wsl"))
        self.assertEqual(report, {"status": "manual_recovery_required", "stage": "shutdown_wsl"})
        self.assertEqual(self.supervise("rollback_required")["stage"], "prior_reservation")
        self.assertEqual(self.supervise("retain_mirrored")["stage"], "prior_reservation")
        self.assertEqual(self.calls, STAGES[:5])

    def test_concurrent_dispatch_preserves_the_first_reservation(self):
        entered, release = Event(), Event()
        with ThreadPoolExecutor(max_workers=1) as pool:
            first = pool.submit(self.supervise, None, operations=self.actions(pause=(entered, release)))
            try:
                self.assertTrue(entered.wait(timeout=3))
                self.assertEqual(self.supervise(None)["stage"], "prior_reservation")
            finally:
                release.set()
            self.assertEqual(first.result(timeout=3)["status"], "rolled_back")
        self.assertEqual(self.calls, STAGES)

    def test_failed_firewall_preflight_performs_no_mutation(self):
        self.assertEqual(self.supervise(None, operations=self.actions("preflight"))["stage"], "preflight")
        self.assertEqual(self.calls, ["preflight"])
