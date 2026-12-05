import hashlib
import io
import json
import stat
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from ipaddress import IPv4Network
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

import yaml

from agent_homelab.cli import main
from agent_homelab.model import InventoryError, load_inventory
from agent_homelab.render import render_inventory
from agent_homelab.tailnet_binding_plan import (
    ApprovedService,
    BindingPlanError,
    ObservedIngress,
    OccupiedPortOwner,
    OptionAApproval,
    plan_tailnet_bindings,
)


class TailnetBindingPlanTests(TestCase):
    def setUp(self):
        scope = patch("agent_homelab.tailnet_binding_plan._TAILNET_IPV4", IPv4Network("192.0.2.0/24"))
        self.enterContext(scope)
        self.approved = (
            ApprovedService("browser", ("/", "/viewer")),
            ApprovedService("model", ("/api",)),
        )
        self.observations = (
            ObservedIngress("model", "home", "127.0.0.1", 4101, ("/api",)),
            ObservedIngress("browser", "home", "127.0.0.1", 4100, ("/viewer", "/"), 10444),
        )

    def plan(self, *, approved=None, observations=None, **kwargs):
        inputs = {
            "node": "home",
            "address": "192.0.2.10",
            "port_range": (10443, 10446),
            "occupied_ports": (10443, 10444),
            "occupied_port_owners": (OccupiedPortOwner(10444, "browser", 4100),),
            **kwargs,
        }
        return plan_tailnet_bindings(
            self.approved if approved is None else approved,
            self.observations if observations is None else observations,
            **inputs,
        )

    def test_preserves_incumbent_and_allocates_lowest_unreserved_port(self):
        plan = self.plan()
        self.assertEqual(
            [(row.service, row.address, row.port) for row in plan],
            [("browser", "192.0.2.10", 10444), ("model", "192.0.2.10", 10445)],
        )
        self.assertEqual(plan[0].paths, ("/", "/viewer"))
        self.assertEqual(plan[0].origin_port, 4100)
        self.assertEqual(
            plan, self.plan(approved=self.approved[::-1], observations=self.observations[::-1])
        )

    def test_refuses_missing_or_ambiguous_ingress(self):
        for observations in (self.observations[:1], (*self.observations, self.observations[1])):
            with self.subTest(count=len(observations)), self.assertRaisesRegex(
                BindingPlanError, "ingress_missing_or_ambiguous"
            ):
                self.plan(observations=observations)

    def test_refuses_broader_routes_or_an_unqualified_node_or_origin(self):
        model, browser = self.observations
        for observation in (
            replace(browser, paths=("/", "/viewer", "/other")),
            replace(browser, origin_host="0.0.0.0"),  # noqa: S104 - synthetic rejection case
            replace(browser, node="other"),
        ):
            with self.subTest(observation=observation), self.assertRaisesRegex(
                BindingPlanError, "ingress_scope_mismatch"
            ):
                self.plan(observations=(model, observation))

    def test_refuses_unreported_or_colliding_incumbent(self):
        model, browser = self.observations
        with self.assertRaisesRegex(BindingPlanError, "incumbent_port_unqualified"):
            self.plan(occupied_ports=(10443,), reserved_ports=(10444,), occupied_port_owners=())
        with self.assertRaisesRegex(BindingPlanError, "incumbent_port_conflict"):
            self.plan(observations=(replace(model, tailnet_port=10444), browser))

    def test_refuses_duplicate_origin_that_could_serve_unrelated_routes(self):
        model, browser = self.observations
        with self.assertRaisesRegex(BindingPlanError, "ingress_origin_conflict"):
            self.plan(observations=(replace(model, origin_port=browser.origin_port), browser))

    def test_skips_declared_ports_that_are_not_observed_as_occupied(self):
        browser, model = self.plan(reserved_ports=(10445,))
        self.assertEqual((browser.port, model.port), (10444, 10446))

    def test_refuses_incumbent_on_reserved_port_without_owner_join(self):
        with self.assertRaisesRegex(BindingPlanError, "incumbent_port_reserved"):
            self.plan(reserved_ports=(10444,))

    def test_retains_reserved_incumbent_only_when_both_owners_match(self):
        owner = OccupiedPortOwner(10444, "browser", 4100)
        browser, _ = self.plan(reserved_ports=(10444,), reservation_owners=(owner,))
        self.assertEqual(browser.port, 10444)
        for other in (replace(owner, service="model"), replace(owner, origin_port=4101)):
            with self.subTest(owner=other), self.assertRaisesRegex(BindingPlanError, "incumbent_port_reserved"):
                self.plan(reserved_ports=(10444,), reservation_owners=(other,))
        with self.assertRaisesRegex(BindingPlanError, "incumbent_owner_unqualified"):
            self.plan(reserved_ports=(10444,), reservation_owners=(owner,), occupied_port_owners=())

    def test_refuses_unknown_or_wrong_incumbent_port_owner(self):
        for owners in ((), (OccupiedPortOwner(10444, "other", 4100),)):
            with self.subTest(owners=owners), self.assertRaisesRegex(BindingPlanError, "incumbent_owner_unqualified"):
                self.plan(occupied_port_owners=owners)

    def test_refuses_outside_ipv4_tailnet_and_exhausted_ports(self):
        with self.assertRaisesRegex(BindingPlanError, "tailnet_address_invalid"):
            self.plan(address="198.51.100.10")
        with self.assertRaisesRegex(BindingPlanError, "tailnet_port_unavailable"):
            self.plan(occupied_ports=(10443, 10444, 10445, 10446))


class TailnetInventoryRenderTests(TestCase):
    def setUp(self):
        scope = patch("agent_homelab.tailnet_binding_plan._TAILNET_IPV4", IPv4Network("192.0.2.0/24"))
        self.enterContext(scope)
        candidate_scope = patch("agent_homelab.tailnet_policy_candidate._TAILNET_IPV4", IPv4Network("192.0.2.0/24"))
        self.enterContext(candidate_scope)
        self.approval_record = {
            "scope": "option-a", "account": "operator@example.invalid",
            "services": [
                {"service": "browser", "paths": ["/", "/guacamole"]},
                {"service": "model", "paths": ["/api"]},
                {"service": "capture", "paths": ["/"]},
            ],
        }
        self.approval_bytes = json.dumps(self.approval_record).encode()
        digest = hashlib.sha256(self.approval_bytes).hexdigest()
        self.approval = OptionAApproval.from_record(self.approval_record, digest)
        self.example = yaml.safe_load((Path(__file__).parent / "fixtures" / "tunnel.yaml").read_text())
        self.example["tailnet_binding_plan"] = {
            "node": "edge",
            "address": "192.0.2.10",
            "account": "operator@example.invalid",
            "port_range": [10443, 10446],
            "occupied_ports": [10443],
            "approved": [{"service": "browser", "paths": ["/", "/guacamole"]}],
            "observed": [
                {
                    "service": "browser",
                    "node": "edge",
                    "origin_host": "127.0.0.1",
                    "origin_port": 4100,
                    "paths": ["/guacamole", "/"],
                }
            ],
        }

    def test_refuses_local_only_service_without_independent_approval(self):
        config = self.example["tailnet_binding_plan"]
        config["approved"] = [{"service": "local-only", "paths": ["/"]}]
        config["observed"][0].update(service="local-only", paths=["/"])
        upstream = dict(self.example["services"]["browser"]["upstream"])
        del upstream["bridge"]
        self.example["services"]["local-only"] = {"upstream": upstream}
        with TemporaryDirectory() as scratch:
            root = Path(scratch)
            inventory = root / "inventory.yaml"
            inventory.write_text(yaml.safe_dump(self.example))
            with self.assertRaisesRegex(InventoryError, "option_a_approval_required"):
                render_inventory(load_inventory(inventory), root / "rendered")
            with self.assertRaisesRegex(InventoryError, "option_a_service_not_approved"):
                render_inventory(load_inventory(inventory), root / "rendered", approval=self.approval)

    def test_cli_validate_refuses_unsafe_routes_with_independent_approval(self):
        self.example["tailnet_binding_plan"]["observed"][0]["paths"].append("/extra")
        with TemporaryDirectory() as scratch:
            root = Path(scratch)
            inventory = root / "inventory.yaml"
            inventory.write_text(yaml.safe_dump(self.example))
            approval = root / "approval.json"
            approval.write_bytes(self.approval_bytes)
            approval.chmod(0o600)
            with redirect_stderr(io.StringIO()) as errors:
                result = main(["validate", "--inventory", str(inventory), "--tailnet-approval", str(approval),
                               "--tailnet-approval-sha256", self.approval.sha256])
            self.assertEqual(result, 2)
            self.assertIn("ingress_scope_mismatch", errors.getvalue())

    def test_render_refuses_output_inside_git_before_touching_it(self):
        with TemporaryDirectory(dir=Path.cwd()) as scratch:
            root = Path(scratch)
            inventory = root / "inventory.yaml"
            inventory.write_text(yaml.safe_dump(self.example))
            output = root / "rendered"
            output.mkdir(mode=0o700)
            prior = output / "prior"
            prior.write_text("keep")
            with self.assertRaisesRegex(InventoryError, "PRIVATE_PATH_INSIDE_GIT"):
                render_inventory(load_inventory(inventory), output, approval=self.approval)
            self.assertEqual(prior.read_text(), "keep")

    def test_maintenance_reports_node_drift_without_private_artifact(self):
        with TemporaryDirectory() as scratch:
            root = Path(scratch)
            destination = root / "deployed"
            self.example["nodes"]["edge"]["deploy"] = {"mode": "local", "root": str(destination)}
            inventory = root / "inventory.yaml"
            inventory.write_text(yaml.safe_dump(self.example))
            with redirect_stdout(io.StringIO()) as report:
                self.assertEqual(main(["maintenance", "--inventory", str(inventory)]), 0)
            plan = json.loads(report.getvalue())
            self.assertEqual(plan["drifted_nodes"], ["edge"])
            self.assertFalse(destination.exists())

    def test_reserved_incumbent_requires_exclusive_matching_entrypoint(self):
        edge = self.example["nodes"]["edge"]["edge"]
        edge["entrypoints"]["apps"]["tailnet_https_port"] = 10444
        plan = self.example["tailnet_binding_plan"]
        origin = edge["entrypoints"]["apps"]["port"]
        plan["observed"][0].update(tailnet_port=10444, origin_port=origin)
        plan["occupied_ports"].append(10444)
        plan["occupied_port_owners"] = [{"port": 10444, "service": "browser", "origin_port": origin}]
        with TemporaryDirectory() as scratch:
            root = Path(scratch)
            inventory, output = root / "inventory.yaml", root / "rendered"
            inventory.write_text(yaml.safe_dump(self.example))
            with self.assertRaisesRegex(InventoryError, "incumbent_port_reserved"):
                render_inventory(load_inventory(inventory), output, approval=self.approval)
            del self.example["services"]["notes"]
            inventory.write_text(yaml.safe_dump(self.example))
            render_inventory(load_inventory(inventory), output, approval=self.approval)
            record = json.loads((output / "tailnet-bindings.json").read_text())
            self.assertEqual(record["bindings"][0]["port"], 10444)

    def test_documented_cli_flow_shares_private_paths_and_approval(self):
        with TemporaryDirectory() as scratch:
            root = Path(scratch)
            inventory = root / "inventory.yaml"
            inventory.write_text(yaml.safe_dump(self.example))
            approval = root / "approval.json"
            approval.write_bytes(self.approval_bytes)
            approval.chmod(0o600)
            render_args = ["--inventory", str(inventory), "--tailnet-approval", str(approval),
                           "--tailnet-approval-sha256", self.approval.sha256]
            output = root / "rendered"
            snapshot = root / "snapshot"
            snapshot.mkdir(mode=0o700)
            policy = snapshot / "policy.hujson"
            policy.write_bytes(b'{"grants":[]}')
            policy.chmod(0o600)
            metadata = snapshot / "manifest.json"
            metadata.write_text(json.dumps({
                "version": 1, "authority": "console", "etag": '"fixture"',
                "sha256": hashlib.sha256(policy.read_bytes()).hexdigest(),
            }))
            metadata.chmod(0o600)
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main(["validate", *render_args]), 0)
            with redirect_stdout(io.StringIO()) as result:
                self.assertEqual(main(["render", *render_args, "--output", str(output)]), 0)
            digest = json.loads(result.getvalue())["tailnet_bindings_sha256"]
            candidate = root / "candidate.hujson"
            with redirect_stdout(io.StringIO()), patch(
                "agent_homelab.tailscale_policy.PolicyClient", side_effect=AssertionError("provider access"),
            ):
                candidate_args = [
                    "tailscale-policy", "candidate", "--snapshot", str(snapshot), "--inventory", str(inventory),
                    "--bindings", str(output / "tailnet-bindings.json"),
                    "--approval", str(approval), "--approval-sha256", self.approval.sha256,
                    "--candidate", str(candidate),
                ]
                artifact = output / "tailnet-bindings.json"
                original = artifact.read_bytes()
                edited = json.loads(original)
                edited["bindings"][0]["port"] += 1
                artifact.write_text(json.dumps(edited))
                with redirect_stderr(io.StringIO()) as errors:
                    self.assertEqual(main([
                        *candidate_args, "--bindings-sha256", hashlib.sha256(artifact.read_bytes()).hexdigest(),
                    ]), 2)
                self.assertIn("BINDINGS_RENDER_MISMATCH", errors.getvalue())
                self.assertFalse(candidate.exists())
                artifact.write_bytes(original)
                self.assertEqual(main([*candidate_args, "--bindings-sha256", digest]), 0)
            self.assertIn(b'"tcp:10444"', candidate.read_bytes())

    def test_render_seals_bindings_outside_deployable_node_tree(self):
        with TemporaryDirectory() as scratch:
            root = Path(scratch)
            inventory = root / "inventory.yaml"
            inventory.write_text(yaml.safe_dump(self.example))
            output = root / "rendered"
            manifest = render_inventory(load_inventory(inventory), output, approval=self.approval)
            artifact = output / "tailnet-bindings.json"
            content = artifact.read_bytes()
            record = json.loads(content)
            self.assertEqual(stat.S_IMODE(artifact.stat().st_mode), 0o600)
            self.assertEqual(record["account"], "operator@example.invalid")
            self.assertEqual(record["bindings"][0]["port"], 10444)
            self.assertEqual(manifest["tailnet_bindings_sha256"], hashlib.sha256(content).hexdigest())
            self.assertEqual(list((output / "nodes").rglob(artifact.name)), [])
            del self.example["tailnet_binding_plan"]
            inventory.write_text(yaml.safe_dump(self.example))
            baseline = render_inventory(load_inventory(inventory), root / "baseline")
            self.assertEqual(manifest["nodes"], baseline["nodes"])

    def test_render_refuses_widened_route_before_touching_existing_output(self):
        self.example["tailnet_binding_plan"]["observed"][0]["paths"].append("/unrelated")
        with TemporaryDirectory() as scratch:
            root = Path(scratch)
            inventory = root / "inventory.yaml"
            inventory.write_text(yaml.safe_dump(self.example))
            output = root / "rendered"
            output.mkdir()
            prior = output / "prior"
            prior.write_text("keep")
            with self.assertRaisesRegex(InventoryError, "ingress_scope_mismatch"):
                render_inventory(load_inventory(inventory), output, approval=self.approval)
            self.assertEqual(prior.read_text(), "keep")

    def test_rejects_wildcard_account_and_unknown_service(self):
        plan = self.example["tailnet_binding_plan"]
        with TemporaryDirectory() as scratch:
            inventory = Path(scratch) / "inventory.yaml"
            plan["account"] = "*"
            inventory.write_text(yaml.safe_dump(self.example))
            with self.assertRaises(InventoryError):
                load_inventory(inventory)
            plan["account"] = "operator@example.invalid"
            plan["approved"][0]["service"] = "unknown"
            inventory.write_text(yaml.safe_dump(self.example))
            with self.assertRaisesRegex(InventoryError, "approved_service_unknown"):
                render_inventory(load_inventory(inventory), Path(scratch) / "rendered")
