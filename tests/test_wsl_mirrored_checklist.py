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
    name: {
        "lane": lane, "transport": transport,
        "endpoint_sha256": hashlib.sha256(name.encode()).hexdigest(),
        "families": {"ipv4": transport != "unix", "ipv6": transport == "https"},
    }
    for name, (lane, transport) in CHECKLIST["REQUIRED_TARGETS"].items()
}
VANTAGES = {name: hashlib.sha256(name.encode()).hexdigest() for name in CHECKLIST["EXPOSURE_SOURCES"]}
MATRIX_OBJECT = {"schema": 2, "targets": TARGETS, "vantages": VANTAGES}
MATRIX = json.dumps(MATRIX_OBJECT).encode()
DIGEST = hashlib.sha256(MATRIX).hexdigest()


def fixture_observations():
    observations = {}
    for source, vantage in VANTAGES.items():
        targets = {}
        for name, target in TARGETS.items():
            lane = target["lane"]
            result = {
                "owner_baseline": "absent" if lane == "absent" else "verified",
                "approved_tailnet": {"authenticated": "authenticated", "retained": "allow"}.get(lane, "deny"),
                "bastion": "allow" if lane == "bastion" else "deny",
                "lan": "deny",
            }[source]
            targets[name] = {
                "endpoint_sha256": target["endpoint_sha256"],
                **{family: result if enabled else "unsupported" for family, enabled in target["families"].items()},
            }
            if source == "owner_baseline" and target["transport"] == "unix":
                targets[name]["local"] = result
        observations[source] = {"vantage_sha256": vantage, "targets": targets}
    return observations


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
            evidence["exposure"] = fixture_observations()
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
        evidence["exposure"]["approved_tailnet"]["targets"]["browser-unrelated-proxy-paths"]["ipv4"] = "allow"
        self.assertEqual(
            self.evaluate("post-switch", evidence),
            (1, {"verdict": "rollback_required",
                 "problems": ["exposure_mismatch:approved_tailnet:browser-unrelated-proxy-paths"]}),
        )

    def test_missing_target_cannot_be_hidden_by_aggregate_pass(self):
        evidence = self.evidence("post-switch")
        del evidence["exposure"]["bastion"]["targets"]["browser-core-windows"]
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

    def test_approved_digest_cannot_bless_a_missing_required_route(self):
        targets = dict(TARGETS)
        del targets["browser-viewer"]
        incomplete = json.dumps({**MATRIX_OBJECT, "targets": targets}).encode()
        with self.assertRaisesRegex(ValueError, "coverage"):
            CHECKLIST["decode_exposure_targets"](incomplete, hashlib.sha256(incomplete).hexdigest())

    def test_wrong_family_endpoint_or_vantage_refuses_retain(self):
        for field, key, value in (
            ("targets", "ipv6", "unsupported"),
            ("targets", "endpoint_sha256", "0" * 64),
            ("vantage", "vantage_sha256", "0" * 64),
        ):
            with self.subTest(key=key):
                evidence = self.evidence("post-switch")
                vantage = evidence["exposure"]["approved_tailnet"]
                proof = vantage["targets"]["browser-viewer"] if field == "targets" else vantage
                proof[key] = value
                self.assertEqual(self.evaluate("post-switch", evidence)[0], 1)

    def test_extra_matched_inventory_role_can_only_be_denied(self):
        role = {**TARGETS["browser-viewer"], "endpoint_sha256": "9" * 64}
        for lane in ("authenticated", "retained", "bastion", "private"):
            with self.subTest(lane=lane):
                targets = {**TARGETS, "additional-inventory": {**role, "lane": lane}}
                matrix = json.dumps({**MATRIX_OBJECT, "targets": targets}).encode()
                digest = hashlib.sha256(matrix).hexdigest()
                if lane == "private":
                    self.assertEqual(CHECKLIST["decode_exposure_targets"](matrix, digest)["targets"], targets)
                else:
                    with self.assertRaisesRegex(ValueError, "invalid reviewed exposure target"):
                        CHECKLIST["decode_exposure_targets"](matrix, digest)
