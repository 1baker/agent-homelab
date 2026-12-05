import hashlib
import json
from ipaddress import IPv4Network
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from agent_homelab import tailscale_policy
from agent_homelab.tailnet_binding_plan import OptionAApproval
from agent_homelab.tailnet_policy_candidate import CandidateError, render_policy_candidate


class TailnetPolicyCandidateTests(TestCase):
    def setUp(self):
        scope = patch("agent_homelab.tailnet_policy_candidate._TAILNET_IPV4", IPv4Network("192.0.2.0/24"))
        self.enterContext(scope)
        self.approval_record = {
            "scope": "option-a", "account": "operator@example.invalid",
            "services": [
                {"service": "browser", "paths": ["/"]},
                {"service": "model", "paths": ["/api"]},
                {"service": "capture", "paths": ["/"]},
            ],
        }
        self.approval_bytes = json.dumps(self.approval_record).encode()
        digest = hashlib.sha256(self.approval_bytes).hexdigest()
        self.approval = OptionAApproval.from_record(self.approval_record, digest)
        self.bindings = {**type(self).bindings, "approval_sha256": digest}

    bindings = {
        "schema_version": 1,
        "account": "operator@example.invalid",
        "bindings": [
            {"address": "192.0.2.10", "port": 10445, "protocol": "tcp", "service": "model", "paths": ["/api"]},
            {"address": "192.0.2.10", "port": 10443, "protocol": "tcp", "service": "browser", "paths": ["/"]},
        ],
    }

    def test_adds_one_account_and_exact_ports_without_changing_existing_bytes(self):
        before = b'{\n  // existing inventory\n  "hosts": {"example": "192.0.2.11"},\n}\n'
        expected_grant = b'{"src":["operator@example.invalid"],"dst":["192.0.2.10/32"],"ip":["tcp:10443","tcp:10445"]}'
        result = render_policy_candidate(before, self.bindings, self.approval)
        self.assertEqual(
            result, before[:-2] + b'\n  "grants": [' + expected_grant + b']\n}\n'
        )
        self.assertEqual(render_policy_candidate(result, self.bindings, self.approval), result)

    def test_preserves_existing_grants_trailing_commas_and_comments(self):
        before = (
            b'{"grants":[\n'
            b'  {"src":["*"],"dst":["192.0.2.11/32"],"ip":["*"]}, // another node\n'
            b'  {"src":["*"],"dst":["192.0.2.10/32"],"ip":["tcp:443"]} /* another port */,\n'
            b'], "tagOwners":{"tag:example":["operator@example.invalid"]}}\n'
        )
        result = render_policy_candidate(before, self.bindings, self.approval)
        prefix, suffix = before.split(b'], "tagOwners"')
        self.assertTrue(result.startswith(prefix))
        self.assertTrue(result.endswith(b'], "tagOwners"' + suffix))
        self.assertEqual(render_policy_candidate(result, self.bindings, self.approval), result)

    def test_refuses_existing_overlap_or_unresolved_access(self):
        for before in (
            b'{"grants":[{"src":["*"],"dst":["192.0.2.0/24"],"ip":["tcp:10440-10445"]}]}',
            b'{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}',
            b'{"grants":[{"src":["*"],"dst":["tag:unresolved"],"ip":["tcp:10445"]}]}',
        ):
            with self.subTest(before=before), self.assertRaisesRegex(CandidateError, "existing_access_unresolved"):
                render_policy_candidate(before, self.bindings, self.approval)

    def test_refuses_duplicate_policy_keys_and_invalid_binding(self):
        for before in (b'{"grants":[],"grants":[]}', b'{"grants":[,]}', b'{"grants":[], ,}', b'{} /* unclosed'):
            with self.subTest(before=before), self.assertRaisesRegex(CandidateError, "policy_invalid"):
                render_policy_candidate(before, self.bindings, self.approval)
        for bindings in (
            {**self.bindings, "account": "*"},
            {**self.bindings, "bindings": [{"address": "198.51.100.10", "port": 80, "protocol": "tcp"}]},
        ):
            with self.subTest(bindings=bindings), self.assertRaisesRegex(CandidateError, "bindings_invalid"):
                render_policy_candidate(b"{}", bindings, self.approval)

    def test_existing_acl_with_disjoint_port_is_preserved(self):
        before = b'{"acls":[{"action":"accept","src":["*"],"dst":["192.0.2.10:443"]}]}'
        result = render_policy_candidate(before, self.bindings, self.approval)
        self.assertTrue(result.startswith(before[:-1]))
        self.assertEqual(json.loads(result)["acls"], json.loads(before)["acls"])

    def test_refuses_rehashed_bindings_for_unapproved_account_service_or_path(self):
        first, second = self.bindings["bindings"]
        for changed in (
            {**self.bindings, "account": "different@example.invalid"},
            {**self.bindings, "bindings": [{**first, "service": "local-only"}, second]},
            {**self.bindings, "bindings": [{**first, "paths": ["/api", "/unrelated"]}, second]},
        ):
            with self.subTest(changed=changed), self.assertRaisesRegex(
                CandidateError, "option_a_binding_scope_unqualified"
            ):
                render_policy_candidate(b"{}", changed, self.approval)
        with self.assertRaisesRegex(CandidateError, "option_a_binding_approval_mismatch"):
            render_policy_candidate(b"{}", {**self.bindings, "approval_sha256": "0" * 64}, self.approval)

    def test_refuses_duplicate_approved_service_at_another_port(self):
        first, second = self.bindings["bindings"]
        repeated = {**self.bindings, "bindings": [first, second, {**second, "port": 10446}]}
        with self.assertRaisesRegex(CandidateError, "bindings_invalid"):
            render_policy_candidate(b"{}", repeated, self.approval)

    def test_snapshot_adapter_checks_binding_pin_and_writes_private_candidate(self):
        with TemporaryDirectory() as scratch:
            root = Path(scratch)
            snapshot = root / "snapshot"
            snapshot.mkdir(mode=0o700)
            baseline = b'{"grants":[]}\n'
            tailscale_policy._private_write(snapshot / "policy.hujson", baseline)
            tailscale_policy._private_write(snapshot / "manifest.json", json.dumps({
                "version": 1, "authority": "console",
                "etag": '"fixture-1"', "sha256": hashlib.sha256(baseline).hexdigest(),
            }).encode())
            bindings = root / "bindings.json"
            raw = json.dumps(self.bindings).encode()
            tailscale_policy._private_write(bindings, raw)
            candidate = root / "candidate.hujson"
            with patch.object(tailscale_policy, "PolicyClient", side_effect=AssertionError("provider access")):
                with self.assertRaisesRegex(tailscale_policy.PolicyError, "BINDINGS_HASH_MISMATCH"):
                    tailscale_policy.prepare_policy_candidate(
                        snapshot, bindings, "0" * 64, candidate, approval=self.approval, expected_bindings=raw,
                    )
                self.assertFalse(candidate.exists())
                result = tailscale_policy.prepare_policy_candidate(
                    snapshot, bindings, hashlib.sha256(raw).hexdigest(), candidate,
                    approval=self.approval, expected_bindings=raw,
                )
            self.assertEqual(result["etag"], '"fixture-1"')
            self.assertEqual(result["candidate_sha256"], hashlib.sha256(candidate.read_bytes()).hexdigest())
            self.assertEqual(
                tailscale_policy._private_read(candidate),
                render_policy_candidate(baseline, self.bindings, self.approval),
            )
            with patch.object(tailscale_policy, "PolicyClient") as client:
                client.return_value.validate.return_value = "VALID"
                planned = tailscale_policy.plan_policy(
                    SimpleNamespace(authority="console"), snapshot, candidate, root / "plan",
                )
                client.return_value.validate.assert_called_once_with(candidate.read_bytes())
            self.assertEqual(planned["baseline_sha256"], result["baseline_sha256"])
            self.assertEqual(planned["candidate_sha256"], result["candidate_sha256"])
            self.assertEqual(planned["etag"], result["etag"])

            malformed = root / "malformed.json"
            raw = b'{"account":"one@example.invalid","account":"two@example.invalid"}'
            tailscale_policy._private_write(malformed, raw)
            with self.assertRaisesRegex(tailscale_policy.PolicyError, "BINDINGS_INVALID"):
                tailscale_policy.prepare_policy_candidate(
                    snapshot, malformed, hashlib.sha256(raw).hexdigest(), root / "refused.hujson",
                    approval=self.approval, expected_bindings=raw,
                )
