import hashlib
import io
import json
import stat
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from dataclasses import replace
from ipaddress import IPv4Network
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

import yaml

from agent_homelab.cli import main
from agent_homelab.model import InventoryError, load_inventory
from agent_homelab.render import (
    _compose_for_node,
    _matches_rendered_socket,
    describe_tailnet_listeners,
    render_inventory,
)
from agent_homelab.tailnet_binding_plan import (
    ApprovedService,
    BindingPlanError,
    ObservedIngress,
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
            ObservedIngress("browser", "home", "127.0.0.1", 4100, ("/viewer", "/")),
        )

    def plan(self, *, approved=None, observations=None, **kwargs):
        inputs = {
            "node": "home",
            "address": "192.0.2.10",
            "port_range": (10443, 10446),
            "occupied_ports": (10443, 10444),
            **kwargs,
        }
        return plan_tailnet_bindings(
            self.approved if approved is None else approved,
            self.observations if observations is None else observations,
            **inputs,
        )

    def test_allocates_lowest_new_ports(self):
        plan = self.plan()
        self.assertEqual(
            [(row.service, row.address, row.port) for row in plan],
            [("browser", "192.0.2.10", 10445), ("model", "192.0.2.10", 10446)],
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

    def test_refuses_explicit_incumbent_free_occupied_or_reserved(self):
        model, browser = self.observations
        for port in (10443, 10444, 10446):
            with self.subTest(port=port), self.assertRaisesRegex(BindingPlanError, "incumbent_reuse_disallowed"):
                self.plan(observations=(model, replace(browser, tailnet_port=port)), reserved_ports=(10446,))

    def test_refuses_duplicate_origin_that_could_serve_unrelated_routes(self):
        model, browser = self.observations
        with self.assertRaisesRegex(BindingPlanError, "ingress_origin_conflict"):
            self.plan(observations=(replace(model, origin_port=browser.origin_port), browser))

    def test_refuses_when_only_occupied_or_reserved_ports_remain(self):
        with self.assertRaisesRegex(BindingPlanError, "tailnet_port_unavailable"):
            self.plan(reserved_ports=(10445, 10446))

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
        self.example = yaml.safe_load((Path(__file__).parent / "fixtures" / "tunnel.yaml").read_text())
        browser = self.example["services"]["browser"]
        browser["public"].pop("aliases")
        browser["public"]["entrypoint"] = "viewer"
        browser["upstream"].update(port=19082, port_source="synthetic browser service")
        browser["upstream"]["bridge"] = {"port": 19120, "unit_name": "browser-fixture", "terminal_backend": True}
        viewer = browser["path_routes"][0]["upstream"]
        viewer.update(port=19083, port_source="synthetic viewer service")
        viewer["bridge"] = {"port": 19121, "unit_name": "viewer-fixture", "terminal_backend": True}
        edge = self.example["nodes"]["edge"]["edge"]
        edge["entrypoints"]["viewer"] = {"port": 4100, "health_probe": False}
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

        with TemporaryDirectory() as scratch:
            inventory = Path(scratch) / "inventory.yaml"
            inventory.write_text(yaml.safe_dump(self.example))
            proposal = describe_tailnet_listeners(load_inventory(inventory))["listeners"][0]
        self.approval_record = {
            "version": 2, "scope": "option-a", "account": "operator@example.invalid",
            "services": [
                {"service": "browser", "paths": ["/", "/guacamole"], "listener_sha256": proposal["listener_sha256"]},
                {"service": "model", "paths": ["/api"], "listener_sha256": None},
                {"service": "capture", "paths": ["/"], "listener_sha256": None},
            ],
        }
        self.approval_bytes = json.dumps(self.approval_record).encode()
        digest = hashlib.sha256(self.approval_bytes).hexdigest()
        self.approval = OptionAApproval.from_record(self.approval_record, digest)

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

    def test_refuses_added_same_service_route_or_oauth_router(self):
        browser = self.example["services"]["browser"]
        extra = deepcopy(browser["path_routes"][0])
        extra.update(name="other", path_prefix="/other")
        browser["path_routes"].append(extra)
        self.assert_scope_refused("effective_listener_paths_mismatch")
        browser["path_routes"].pop()
        browser["public"]["oauth_mcp"] = deepcopy(self.example["services"]["notes"]["public"]["oauth_mcp"])
        del self.example["services"]["notes"]["public"]["oauth_mcp"]
        oauth_bridge = browser["public"]["oauth_mcp"]["upstream"]["bridge"]
        oauth_bridge.pop("requires_unit")
        oauth_bridge["terminal_backend"] = True
        self.assert_scope_refused("effective_listener_paths_mismatch")

    def test_refuses_wildcard_alias_and_literal_host_expansion(self):
        public = self.example["services"]["browser"]["public"]
        public["aliases"] = ["*.example.net"]
        self.assert_scope_refused("effective_listener_routes_opaque")
        public["aliases"] = ["other.example.net"]
        self.assert_scope_refused("effective_listener_scope_not_approved")

    def test_refuses_shared_or_hostless_listener(self):
        notes = self.example["services"]["notes"]["public"]
        notes["entrypoint"] = "viewer"
        self.assert_scope_refused("effective_listener_router_owner_unqualified")
        notes["entrypoint"] = "apps"
        del self.example["nodes"]["edge"]["edge"]["entrypoints"]["viewer"]["health_probe"]
        self.assert_scope_refused("effective_listener_router_owner_unqualified")

    def test_refuses_infrastructure_on_the_same_listener(self):
        self.example["nodes"]["edge"]["edge"]["authelia"]["entrypoint"] = "viewer"
        self.assert_scope_refused("effective_listener_router_owner_unqualified")

    def test_refuses_ambiguous_rendered_router_name(self):
        self.example["services"]["browser"]["public"]["aliases"] = ["a-b.example.net", "a.b.example.net"]
        self.assert_scope_refused("effective_listener_router_owner_unqualified")

    def test_refuses_changed_terminal_target_behind_unchanged_bridge(self):
        with TemporaryDirectory() as scratch:
            root = Path(scratch)
            path = root / "inventory.yaml"
            path.write_text(yaml.safe_dump(self.example))
            baseline = load_inventory(path)
            original = describe_tailnet_listeners(baseline)["listeners"][0]
            render_inventory(baseline, root / "baseline", approval=self.approval)
            before = original["listener"]["routes"]["Host(`browser.example.net`) && PathPrefix(`/guacamole`)"]
            self.example["services"]["browser"]["path_routes"][0]["upstream"]["port"] = 19084
            path.write_text(yaml.safe_dump(self.example))
            inventory = load_inventory(path)
            changed = describe_tailnet_listeners(inventory)["listeners"][0]
            after = changed["listener"]["routes"]["Host(`browser.example.net`) && PathPrefix(`/guacamole`)"]
            self.assertEqual(before["router"], after["router"])
            self.assertEqual(before["backend"], after["backend"])
            self.assertEqual(before["backend_chain"][0]["listen_port"], after["backend_chain"][0]["listen_port"])
            self.assertEqual(after["backend_chain"][-1]["port"], 19084)
            self.assertNotEqual(original["listener_sha256"], changed["listener_sha256"])
            output = root / "rendered"
            with self.assertRaisesRegex(InventoryError, "effective_listener_scope_not_approved"):
                render_inventory(inventory, output, approval=self.approval)
            self.assertFalse(output.exists())
            self.approval_record["services"][0]["listener_sha256"] = changed["listener_sha256"]
            approval = OptionAApproval.from_record(self.approval_record, "d" * 64)
            render_inventory(inventory, output, approval=approval)
            unit_names = ("viewer-fixture.socket", "viewer-fixture.service")
            for route, rendered in ((before, root / "baseline"), (after, output)):
                units = rendered / "nodes" / "edge" / "systemd"
                expected = {name: hashlib.sha256((units / name).read_bytes()).hexdigest() for name in unit_names}
                self.assertEqual(route["backend_chain"][0]["unit_sha256"], expected)

    def test_refuses_direct_declaration_of_a_generated_bridge_socket(self):
        browser = self.example["services"]["browser"]
        path = browser["path_routes"][0]["upstream"]
        for host in ("198.51.100.1", "[::ffff:198.51.100.1]", "gateway.example.net"):
            with self.subTest(host=host):
                path.update(host=host, port=19120)
                path.pop("bridge", None)
                self.assert_scope_refused("effective_listener_terminal_is_rendered_socket")

    def test_canonical_socket_overlap_is_port_scoped(self):
        cases = (
            ("198.51.100.1", "::ffff:198.51.100.1"),
            ("[::FFFF:c633:6401]", "198.51.100.1"),
            ("[2001:0DB8:0000:0000:0000:0000:0000:0001]", "2001:db8::1"),
            ("0.0.0.0", "2001:db8::1"),  # noqa: S104 - synthetic wildcard bind
            ("[::]", "192.0.2.10"),
            ("198.51.100.1", "::"),
            ("[2001:db8::1]", "0.0.0.0"),  # noqa: S104 - synthetic wildcard endpoint
        )
        for socket, host in cases:
            with self.subTest(socket=socket, host=host):
                units = {"fixture.socket": f"[Socket]\nListenStream={socket}:19120\n"}
                self.assertTrue(_matches_rendered_socket(host, 19120, units))
                self.assertFalse(_matches_rendered_socket(host, 19121, units))
        units = {"fixture.socket": "[Socket]\nListenStream=198.51.100.1:19120\n"}
        self.assertFalse(_matches_rendered_socket("192.0.2.10", 19120, units))

    def test_equivalent_gateway_addresses_keep_listener_digest(self):
        with TemporaryDirectory() as scratch:
            path = Path(scratch) / "inventory.yaml"
            edge = self.example["nodes"]["edge"]["edge"]
            for addresses in (
                ("198.51.100.1", "[::FFFF:c633:6401]"),
                ("2001:db8::1", "2001:0DB8:0000:0000:0000:0000:0000:0001"),
            ):
                with self.subTest(addresses=addresses):
                    listeners = []
                    for address in addresses:
                        edge["docker_gateway"] = address
                        path.write_text(yaml.safe_dump(self.example))
                        listeners.append(describe_tailnet_listeners(load_inventory(path))["listeners"][0])
                    self.assertEqual(listeners[0], listeners[1])

    def test_refuses_unqualified_external_relay_behind_bridge(self):
        bridge = self.example["services"]["browser"]["path_routes"][0]["upstream"]["bridge"]
        del bridge["terminal_backend"]
        self.assert_scope_refused("effective_listener_terminal_backend_unqualified")
        bridge.update(terminal_backend=True, requires_unit="external-relay.service")
        self.assert_scope_refused("effective_listener_terminal_backend_unqualified")

    def test_refuses_bridge_shared_by_different_services(self):
        self.example["services"]["notes"]["upstream"] = deepcopy(self.example["services"]["browser"]["upstream"])
        self.assert_scope_refused("effective_listener_bridge_owner_unqualified")

    def test_refuses_occupied_and_declared_reserved_destination_range(self):
        self.example["nodes"]["edge"]["edge"]["entrypoints"]["apps"]["tailnet_https_port"] = 10444
        plan = self.example["tailnet_binding_plan"]
        plan["port_range"] = [10443, 10444]
        self.assert_scope_refused("tailnet_port_unavailable")
        plan["observed"][0]["tailnet_port"] = 10444
        self.assert_scope_refused("incumbent_reuse_disallowed")

    def test_refuses_existing_serve_mapping_on_selected_origin(self):
        self.example["nodes"]["edge"]["edge"]["entrypoints"]["viewer"]["tailnet_https_port"] = 12000
        self.assert_scope_refused("incumbent_reuse_disallowed")

    def test_direct_default_entrypoint_uses_rendered_websecure(self):
        fixture = Path(__file__).parent / "fixtures" / "direct.yaml"
        direct = yaml.safe_load(fixture.read_text())
        direct["services"]["browser"] = direct["services"].pop("hello")
        direct["services"]["browser"]["public"]["hostname"] = "browser.example.net"
        direct["tailnet_binding_plan"] = self.example["tailnet_binding_plan"]
        plan = direct["tailnet_binding_plan"]
        plan["node"] = "homelab"
        plan["approved"][0]["paths"] = ["/"]
        plan["observed"][0].update(node="homelab", origin_port=443, paths=["/"])
        with TemporaryDirectory() as scratch:
            root = Path(scratch)
            path = root / "inventory.yaml"
            path.write_text(yaml.safe_dump(direct))
            inventory = load_inventory(path)
            with self.assertRaisesRegex(InventoryError, "effective_listener_origin_not_loopback_only"):
                describe_tailnet_listeners(inventory)
            loopback = _compose_for_node(direct, "homelab")
            loopback["services"]["traefik"]["ports"] = ["80:80", "127.0.0.1:443:443"]
            with patch("agent_homelab.render._compose_for_node", return_value=loopback):
                proposal = describe_tailnet_listeners(inventory)["listeners"][0]
                self.assertEqual(proposal["listener"]["entrypoint"], "websecure")
                plan["approved"][0]["paths"] = plan["observed"][0]["paths"] = ["/api"]
                path.write_text(yaml.safe_dump(direct))
                with self.assertRaisesRegex(InventoryError, "effective_listener_paths_mismatch"):
                    describe_tailnet_listeners(load_inventory(path))

    def assert_scope_refused(self, reason):
        with TemporaryDirectory() as scratch:
            root = Path(scratch)
            inventory, output = root / "inventory.yaml", root / "rendered"
            inventory.write_text(yaml.safe_dump(self.example))
            with self.assertRaisesRegex(InventoryError, reason):
                render_inventory(load_inventory(inventory), output, approval=self.approval)
            self.assertFalse(output.exists())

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
            proposal_file = root / "unapproved.json"
            with redirect_stdout(io.StringIO()), patch(
                "agent_homelab.tailscale_policy.PolicyClient", side_effect=AssertionError("provider access"),
            ):
                self.assertEqual(main(["tailscale-policy", "describe-listeners", "--inventory", str(inventory),
                                       "--output", str(proposal_file)]), 0)
                self.assertEqual(main(["validate", *render_args]), 0)
            proposal = json.loads(proposal_file.read_text())
            self.assertNotIn("bindings", proposal)
            self.assertNotIn("approval_sha256", proposal)
            self.assertEqual(proposal["listeners"][0]["listener_sha256"],
                             self.approval_record["services"][0]["listener_sha256"])
            self.assertEqual(stat.S_IMODE(proposal_file.stat().st_mode), 0o600)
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
                upstream = self.example["services"]["browser"]["path_routes"][0]["upstream"]
                original_port = upstream["port"]
                upstream["port"] = 19084
                inventory.write_text(yaml.safe_dump(self.example))
                with redirect_stderr(io.StringIO()):
                    self.assertEqual(main([*candidate_args, "--bindings-sha256", digest]), 2)
                self.assertFalse(candidate.exists())
                upstream["port"] = original_port
                inventory.write_text(yaml.safe_dump(self.example))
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
            with self.assertRaisesRegex(InventoryError, "option_a_service_not_approved"):
                render_inventory(load_inventory(inventory), Path(scratch) / "rendered", approval=self.approval)
