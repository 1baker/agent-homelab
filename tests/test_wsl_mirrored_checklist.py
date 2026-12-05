"""Synthetic acceptance evidence for the WSL mirrored decision evaluator."""

import hashlib
import io
import json
import runpy
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/wsl-mirrored-checklist.py"
CHECKLIST = runpy.run_path(str(SCRIPT))
TARGETS = {
    "dashboard-ui": "tailnet",
    "shared-proxy-extra-route": "private",
    "private-mcp": "private",
    "reverse-relay": "bastion",
}
MATRIX = json.dumps({"schema": 1, "targets": TARGETS}).encode()
DIGEST = hashlib.sha256(MATRIX).hexdigest()


class ChecklistTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.matrix = root / "approved-matrix.json"
        self.matrix.write_bytes(MATRIX)

    def evidence(self, phase):
        evidence = {
            "schema": 1,
            "phase": phase,
            "attempt": "fixture-attempt",
            "boot": "fixture-boot",
            "scope_sha256": DIGEST,
            "network_mode": CHECKLIST["MODES"][phase],
            "observed_at": 110,
            "checks": dict.fromkeys(CHECKLIST["REQUIRED"][phase], "pass"),
        }

        if phase == "post-switch":
            evidence["exposure"] = {
                "approved_tailnet": {key: "allow" if lane == "tailnet" else "deny"
                                     for key, lane in TARGETS.items()},
                "bastion": {key: "allow" if lane == "bastion" else "deny"
                            for key, lane in TARGETS.items()},
                "lan": dict.fromkeys(TARGETS, "deny"),
            }
        return evidence

    def evaluate(self, phase, evidence):
        output = io.StringIO()
        data = json.dumps(evidence).encode() if isinstance(evidence, dict) else evidence
        status = CHECKLIST["main"](
            [
                phase, "--attempt", "fixture-attempt", "--boot", "fixture-boot",
                "--scope-sha256", DIGEST, "--not-before", "100", "--now", "120",
                "--exposure-matrix", str(self.matrix),
            ],
            reader=io.BytesIO(data),
            writer=output,
        )
        return status, json.loads(output.getvalue())

    def test_complete_baseline_and_post_switch(self):
        for phase, expected in (("baseline", "baseline_ready"), ("post-switch", "retain_mirrored")):
            with self.subTest(phase=phase):
                self.assertEqual(
                    self.evaluate(phase, self.evidence(phase)),
                    (0, {"verdict": expected, "problems": []}),
                )

    def test_missing_baseline_blocks_switch(self):
        evidence = self.evidence("baseline")
        del evidence["checks"]["rollback_rehearsal"]
        self.assertEqual(
            self.evaluate("baseline", evidence),
            (1, {"verdict": "baseline_blocked", "problems": ["rollback_rehearsal"]}),
        )

    def test_failed_exposure_and_unknown_service_require_rollback(self):
        evidence = self.evidence("post-switch")
        evidence["checks"]["lan_private_denial"] = "fail"
        evidence["checks"]["bastion_reverse_relays"] = "unknown"
        self.assertEqual(
            self.evaluate("post-switch", evidence),
            (1, {"verdict": "rollback_required",
                 "problems": ["bastion_reverse_relays", "lan_private_denial"]}),
        )

    def test_old_wrong_boot_or_wrong_scope_never_passes(self):
        for field, value in (
            ("observed_at", 99), ("observed_at", 121), ("boot", "old-boot"),
            ("scope_sha256", "b" * 64), ("network_mode", "nat"),
        ):
            with self.subTest(field=field, value=value):
                evidence = self.evidence("post-switch")
                evidence[field] = value
                status, result = self.evaluate("post-switch", evidence)
                self.assertEqual((status, result["verdict"]), (1, "rollback_required"))

    def test_invalid_overlarge_and_duplicate_json_require_rollback(self):
        for data in (b"", b'{"schema":1,"schema":1}', b"x" * (CHECKLIST["MAX_EVIDENCE_BYTES"] + 1)):
            with self.subTest(size=len(data)):
                self.assertEqual(
                    self.evaluate("post-switch", data),
                    (1, {"verdict": "rollback_required",
                         "problems": ["evidence_unavailable_or_invalid"]}),
                )


    def test_shared_proxy_extra_route_cannot_appear_as_tailnet_allowed(self):
        evidence = self.evidence("post-switch")
        evidence["exposure"]["approved_tailnet"]["shared-proxy-extra-route"] = "allow"
        self.assertEqual(
            self.evaluate("post-switch", evidence),
            (1, {"verdict": "rollback_required",
                 "problems": ["exposure_mismatch:approved_tailnet:shared-proxy-extra-route"]}),
        )

    def test_missing_target_cannot_be_hidden_by_aggregate_pass(self):
        evidence = self.evidence("post-switch")
        del evidence["exposure"]["bastion"]["private-mcp"]
        self.assertEqual(
            self.evaluate("post-switch", evidence),
            (1, {"verdict": "rollback_required", "problems": ["exposure_target_coverage:bastion"]}),
        )

    def test_matrix_content_must_match_approved_digest(self):
        evidence = self.evidence("post-switch")
        self.matrix.write_bytes(MATRIX + b" ")
        self.assertEqual(
            self.evaluate("post-switch", evidence),
            (1, {"verdict": "rollback_required", "problems": ["exposure_matrix_unavailable_or_invalid"]}),
        )
