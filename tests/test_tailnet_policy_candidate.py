from unittest import TestCase

from agent_homelab.tailnet_policy_candidate import CandidateError, render_policy_candidate


class TailnetPolicyCandidateTests(TestCase):
    bindings = {
        "schema_version": 1,
        "account": "operator@example.net",
        "bindings": [
            {"address": "100.64.1.10", "port": 10445, "protocol": "tcp"},
            {"address": "100.64.1.10", "port": 10443, "protocol": "tcp"},
        ],
    }

    def test_adds_one_account_and_exact_ports_without_changing_existing_bytes(self):
        before = b'{\n  // existing inventory\n  "hosts": {"example": "100.64.1.11"},\n}\n'
        expected_grant = b'{"src":["operator@example.net"],"dst":["100.64.1.10/32"],"ip":["tcp:10443","tcp:10445"]}'
        result = render_policy_candidate(before, self.bindings)
        self.assertEqual(
            result, before[:-2] + b'\n  "grants": [' + expected_grant + b']\n}\n'
        )
        self.assertEqual(render_policy_candidate(result, self.bindings), result)

    def test_preserves_existing_grants_trailing_commas_and_comments(self):
        before = (
            b'{"grants":[\n'
            b'  {"src":["*"],"dst":["100.64.1.11/32"],"ip":["*"]}, // another node\n'
            b'  {"src":["*"],"dst":["100.64.1.10/32"],"ip":["tcp:443"]} /* another port */,\n'
            b'], "tagOwners":{"tag:example":["operator@example.net"]}}\n'
        )
        result = render_policy_candidate(before, self.bindings)
        prefix, suffix = before.split(b'], "tagOwners"')
        self.assertTrue(result.startswith(prefix))
        self.assertTrue(result.endswith(b'], "tagOwners"' + suffix))
        self.assertEqual(render_policy_candidate(result, self.bindings), result)

    def test_refuses_existing_overlap_or_unresolved_access(self):
        for before in (
            b'{"grants":[{"src":["*"],"dst":["100.64.0.0/10"],"ip":["tcp:10440-10445"]}]}',
            b'{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}',
            b'{"grants":[{"src":["*"],"dst":["tag:unresolved"],"ip":["tcp:10445"]}]}',
        ):
            with self.subTest(before=before), self.assertRaisesRegex(CandidateError, "existing_access_unresolved"):
                render_policy_candidate(before, self.bindings)

    def test_refuses_duplicate_policy_keys_and_invalid_binding(self):
        for before in (b'{"grants":[],"grants":[]}', b'{"grants":[,]}', b'{"grants":[], ,}'):
            with self.subTest(before=before), self.assertRaisesRegex(CandidateError, "policy_invalid"):
                render_policy_candidate(before, self.bindings)
        for bindings in (
            {**self.bindings, "account": "*"},
            {**self.bindings, "bindings": [{"address": "192.0.2.10", "port": 80, "protocol": "tcp"}]},
        ):
            with self.subTest(bindings=bindings), self.assertRaisesRegex(CandidateError, "bindings_invalid"):
                render_policy_candidate(b"{}", bindings)
