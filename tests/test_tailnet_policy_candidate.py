import hashlib
import json
from ipaddress import IPv4Network
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from agent_homelab import tailscale_policy
from agent_homelab.model import Inventory
from agent_homelab.tailnet_binding_plan import BindingPlanError, OptionAApproval, effective_listener_sha256
from agent_homelab.tailnet_policy_candidate import CandidateError, decode_binding_record, render_policy_candidate


class TailnetPolicyCandidateTests(TestCase):
    def setUp(self):
        scope = patch("agent_homelab.tailnet_policy_candidate._TAILNET_IPV4", IPv4Network("192.0.2.0/24"))
        self.enterContext(scope)
        account = "operator@example.invalid"
        rows = []
        for service, port, paths in (("model", 10445, ["/api"]), ("browser", 10443, ["/"])):
            destination = {"address": "192.0.2.10", "port": port, "protocol": "tcp"}
            listener = {"service": service, "destination": {**destination, "publication": "tailnet"}}
            rows.append({**destination, "service": service, "paths": paths, "listener": listener,
                         "listener_sha256": effective_listener_sha256(listener)})
        approval_record = {
            "version": 2, "scope": "option-a", "account": account,
            "services": [
                {key: row[key] for key in ("service", "paths", "listener_sha256")} for row in rows
            ] + [{"service": "capture", "paths": ["/"], "listener_sha256": None}],
        }
        digest = hashlib.sha256(json.dumps(approval_record).encode()).hexdigest()
        self.approval = OptionAApproval.from_record(approval_record, digest)
        self.bindings = {"schema_version": 2, "account": account, "bindings": rows, "approval_sha256": digest}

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

    def test_refuses_matcher_only_approval_and_legacy_artifact(self):
        legacy = {"scope": "option-a", "account": "operator@example.invalid", "services": []}
        with self.assertRaisesRegex(BindingPlanError, "option_a_approval_invalid"):
            OptionAApproval.from_record(legacy, "a" * 64)
        with self.assertRaisesRegex(CandidateError, "bindings_invalid"):
            render_policy_candidate(b"{}", {**self.bindings, "schema_version": 1}, self.approval)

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
            inventory = Mock(spec=Inventory)
            with (
                patch.object(tailscale_policy, "PolicyClient", side_effect=AssertionError("provider access")),
                patch("agent_homelab.render.validate_tailnet_bindings", return_value=raw) as compile_bindings,
            ):
                with self.assertRaisesRegex(tailscale_policy.PolicyError, "BINDINGS_HASH_MISMATCH"):
                    tailscale_policy.prepare_policy_candidate(
                        snapshot, bindings, "0" * 64, candidate, inventory=inventory, approval=self.approval,
                    )
                self.assertFalse(candidate.exists())
                result = tailscale_policy.prepare_policy_candidate(
                    snapshot, bindings, hashlib.sha256(raw).hexdigest(), candidate,
                    inventory=inventory, approval=self.approval,
                )
            compile_bindings.assert_called_once_with(inventory, self.approval)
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

    def test_binding_decoder_rejects_duplicate_keys(self):
        raw = b'{"account":"one@example.invalid","account":"two@example.invalid"}'
        with self.assertRaisesRegex(CandidateError, "bindings_invalid"):
            decode_binding_record(raw)
