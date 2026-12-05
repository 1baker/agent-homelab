from dataclasses import replace
from unittest import TestCase

from agent_homelab.tailnet_binding_plan import (
    ApprovedService,
    BindingPlanError,
    ObservedIngress,
    plan_tailnet_bindings,
)


class TailnetBindingPlanTests(TestCase):
    def setUp(self):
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
            "address": "100.64.1.10",
            "port_range": (10443, 10446),
            "occupied_ports": (10443, 10444),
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
            [("browser", "100.64.1.10", 10444), ("model", "100.64.1.10", 10445)],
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
            replace(browser, origin_host="0.0.0.0"),
            replace(browser, node="other"),
        ):
            with self.subTest(observation=observation), self.assertRaisesRegex(
                BindingPlanError, "ingress_scope_mismatch"
            ):
                self.plan(observations=(model, observation))

    def test_refuses_unreported_or_colliding_incumbent(self):
        model, browser = self.observations
        with self.assertRaisesRegex(BindingPlanError, "incumbent_port_unqualified"):
            self.plan(occupied_ports=(10443,))
        with self.assertRaisesRegex(BindingPlanError, "incumbent_port_conflict"):
            self.plan(observations=(replace(model, tailnet_port=10444), browser))

    def test_refuses_duplicate_origin_that_could_serve_unrelated_routes(self):
        model, browser = self.observations
        with self.assertRaisesRegex(BindingPlanError, "ingress_origin_conflict"):
            self.plan(observations=(replace(model, origin_port=browser.origin_port), browser))

    def test_refuses_outside_ipv4_tailnet_and_exhausted_ports(self):
        with self.assertRaisesRegex(BindingPlanError, "tailnet_address_invalid"):
            self.plan(address="192.0.2.10")
        with self.assertRaisesRegex(BindingPlanError, "tailnet_port_unavailable"):
            self.plan(occupied_ports=(10443, 10444, 10445, 10446))
