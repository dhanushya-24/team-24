"""
Targeted regression tests for the Digital Twin Network Visualization module.

Verifies:
1. Correct node-state classification for entry, target, path, blocked, and normal nodes.
2. Attack path is ONLY stored when backend confirms success_rate > 0 AND outcome is VALID_PATH_FOUND.
3. Blocked / segmented scenarios produce an empty attack_path regardless of evaluated_path content.
4. Reachability edges are derived from actual asset data (not invented).
5. The figure is built without exceptions for all 5 scenario topologies.
6. A completely empty twin_state returns a valid (non-crashing) figure with 0 data traces or a message.
7. Device icon mapping covers key device types correctly.
"""

import unittest
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from backend.twin_network_viz import (
    DigitalTwinNetworkViz,
    build_twin_network_figure,
    build_twin_cyber_range_html,
    _device_icon,
)
from backend.core import DigitalTwinEngine


# ── Shared minimal twin state ──────────────────────────────────────────────────

def _make_state(reachability_a="reachable", reachability_b="reachable",
                reachability_c="not_reachable"):
    return {
        "assets": [
            {
                "asset_id": "A1", "hostname": "gateway.local",
                "ip_address": "192.168.1.1", "device_type": "Router",
                "reachability_status": reachability_a, "status": "Online",
                "os": "Cisco IOS", "risk_level": "High", "risk_score": 72.0, "ports": []
            },
            {
                "asset_id": "A2", "hostname": "webserver.local",
                "ip_address": "192.168.1.50", "device_type": "Server",
                "reachability_status": reachability_b, "status": "Online",
                "os": "Ubuntu 20.04", "risk_level": "Critical", "risk_score": 88.5, "ports": []
            },
            {
                "asset_id": "A3", "hostname": "isolated-db.local",
                "ip_address": "10.0.2.100", "device_type": "Server",
                "reachability_status": reachability_c, "status": "Online",
                "os": "RHEL 8", "risk_level": "Low", "risk_score": 10.0, "ports": []
            },
        ],
        "services": [],
        "vulnerabilities": [],
        "risks": [],
    }


def _success_eval(path):
    return {
        "success_rate": 100.0,
        "outcome_category": "VALID_PATH_FOUND",
        "evaluated_path": path,
    }


def _blocked_eval():
    return {
        "success_rate": 0.0,
        "outcome_category": "NO_TOPOLOGICAL_PATH",
        "evaluated_path": [],
    }


# ── Test cases ─────────────────────────────────────────────────────────────────

class TestNodeClassification(unittest.TestCase):

    def setUp(self):
        self.state = _make_state()
        self.viz = DigitalTwinNetworkViz(
            self.state,
            eval_result=_success_eval(["A1", "A2"]),
            entry_node="asset:A1",
            target_node="asset:A2",
        )

    def test_01_entry_node_classified_as_entry(self):
        """Entry node must always be classified as 'entry'."""
        self.assertEqual(self.viz._classify_node("A1"), "entry")

    def test_02_target_node_classified_as_target(self):
        """Target node must always be classified as 'target'."""
        self.assertEqual(self.viz._classify_node("A2"), "target")

    def test_03_blocked_node_classified_as_blocked(self):
        """Asset with reachability_status='not_reachable' must be classified as 'blocked'."""
        self.assertEqual(self.viz._classify_node("A3"), "blocked")

    def test_04_normal_node_classification(self):
        """An intermediate reachable node not on the path should be 'normal'."""
        state = _make_state()
        # Add a 4th normal asset not in the path
        state["assets"].append({
            "asset_id": "A4", "hostname": "extra-host.local",
            "ip_address": "192.168.1.99", "device_type": "Workstation",
            "reachability_status": "reachable", "status": "Online",
            "os": "Windows 10", "risk_level": "Low", "risk_score": 20.0, "ports": []
        })
        viz = DigitalTwinNetworkViz(
            state,
            eval_result=_success_eval(["A1", "A2"]),
            entry_node="asset:A1",
            target_node="asset:A2",
        )
        self.assertEqual(viz._classify_node("A4"), "normal")


class TestAttackPathStorage(unittest.TestCase):

    def test_05_path_stored_only_when_success_and_valid_outcome(self):
        """Attack path must only be populated when success_rate > 0 AND outcome is VALID_PATH_FOUND."""
        state = _make_state()
        viz = DigitalTwinNetworkViz(
            state,
            eval_result=_success_eval(["A1", "A2"]),
            entry_node="asset:A1",
            target_node="asset:A2",
        )
        self.assertEqual(viz.attack_path, ["A1", "A2"])

    def test_06_blocked_scenario_never_stores_path(self):
        """A blocked/segmented scenario must produce an empty attack_path, even if evaluated_path was returned."""
        state = _make_state()
        eval_res = {
            "success_rate": 0.0,
            "outcome_category": "NO_TOPOLOGICAL_PATH",
            "evaluated_path": ["A1", "A2"],   # Injected incorrectly — must be ignored
        }
        viz = DigitalTwinNetworkViz(state, eval_result=eval_res,
                                    entry_node="asset:A1", target_node="asset:A2")
        self.assertEqual(len(viz.attack_path), 0,
                         "Blocked outcome must produce empty attack_path regardless of evaluated_path content")

    def test_07_budget_exhausted_outcome_stores_no_path(self):
        """AGENT_BUDGET_EXHAUSTED outcome must produce an empty attack_path."""
        state = _make_state()
        eval_res = {
            "success_rate": 0.0,
            "outcome_category": "AGENT_BUDGET_EXHAUSTED",
            "evaluated_path": [],
        }
        viz = DigitalTwinNetworkViz(state, eval_result=eval_res,
                                    entry_node="asset:A1", target_node="asset:A2")
        self.assertEqual(len(viz.attack_path), 0)

    def test_08_no_sim_outcome_stores_no_path(self):
        """When no simulation has run (eval_result=None), attack_path must be empty."""
        state = _make_state()
        viz = DigitalTwinNetworkViz(state, eval_result=None,
                                    entry_node="asset:A1", target_node="asset:A2")
        self.assertEqual(len(viz.attack_path), 0)


class TestFigureBuilding(unittest.TestCase):

    def test_09_figure_built_without_exception_for_topology_preview(self):
        """build_figure() must succeed for a topology-only preview (no simulation)."""
        state = _make_state()
        viz = DigitalTwinNetworkViz(state, eval_result=None,
                                    entry_node="asset:A1", target_node="asset:A2")
        fig = viz.build_figure()
        self.assertIsNotNone(fig)
        self.assertGreater(len(fig.data), 0, "Figure must have at least one trace")

    def test_10_figure_built_for_successful_attack(self):
        """build_figure() must include an attack-path trace when a successful path exists."""
        state = _make_state()
        viz = DigitalTwinNetworkViz(
            state,
            eval_result=_success_eval(["A1", "A2"]),
            entry_node="asset:A1",
            target_node="asset:A2",
        )
        fig = viz.build_figure()
        trace_names = [t.name for t in fig.data]
        self.assertIn("⚡ Attack Path", trace_names,
                      "Attack path trace must be present for a successful simulation")

    def test_11_figure_built_for_blocked_scenario_has_no_attack_path_trace(self):
        """build_figure() must NOT include an attack-path trace when path is blocked."""
        state = _make_state()
        viz = DigitalTwinNetworkViz(
            state,
            eval_result=_blocked_eval(),
            entry_node="asset:A1",
            target_node="asset:A3",
        )
        fig = viz.build_figure()
        trace_names = [t.name for t in fig.data]
        self.assertNotIn("⚡ Attack Path", trace_names,
                         "Blocked scenario must not render an attack path trace")

    def test_12_empty_twin_state_returns_valid_figure(self):
        """An empty twin_state must return a Plotly figure without crashing."""
        fig = build_twin_network_figure({})
        self.assertIsNotNone(fig)

    def test_13_all_five_builtin_scenarios_produce_figures(self):
        """All 5 built-in scenario presets must render a figure without exceptions."""
        scenarios = [
            "flat_network",
            "segmented_network",
            "vulnerable_web_server",
            "compromised_workstation",
            "protected_database",
        ]
        engine = DigitalTwinEngine()
        for scen_key in scenarios:
            with self.subTest(scenario=scen_key):
                engine.load_scenario(scen_key, role="ADMIN")
                state = engine.get_digital_twin_state()
                fig = build_twin_network_figure(state, eval_result=None)
                self.assertIsNotNone(fig, f"Figure must not be None for scenario {scen_key}")
                self.assertGreater(len(fig.data), 0,
                                   f"Figure must have traces for scenario {scen_key}")


class TestReachabilityEdges(unittest.TestCase):

    def test_14_reachable_assets_produce_edges(self):
        """Two reachable assets on the same subnet must produce at least one edge."""
        state = _make_state()
        viz = DigitalTwinNetworkViz(state)
        edges = viz._build_reachability_edges()
        # A1 (192.168.1.1) and A2 (192.168.1.50) are on the same /24 subnet
        found = any(
            (set(e) == {"A1", "A2"}) for e in edges
        )
        self.assertTrue(found, "A1 and A2 should be connected (same subnet)")

    def test_15_isolated_asset_produces_no_edges_to_same_subnet(self):
        """Asset A3 on 10.0.2.100 is on a different subnet — no edge to 192.168.1.x."""
        state = _make_state()
        viz = DigitalTwinNetworkViz(state)
        edges = viz._build_reachability_edges()
        cross_subnet = [e for e in edges if "A3" in e and ("A1" in e or "A2" in e)]
        self.assertEqual(len(cross_subnet), 0,
                         "Cross-subnet isolated asset must not produce reachability edges")


class TestDeviceIconMapping(unittest.TestCase):

    def test_16_router_icon(self):
        self.assertEqual(_device_icon("Router"), "🔀")

    def test_17_workstation_icon(self):
        self.assertEqual(_device_icon("Workstation"), "💻")

    def test_18_domain_controller_icon(self):
        self.assertEqual(_device_icon("Server", hostname="corp-dc-01.local"), "🏛️")

    def test_19_mail_server_icon(self):
        self.assertEqual(_device_icon("Server", hostname="mail-server.local"), "📧")

    def test_20_database_icon(self):
        self.assertEqual(_device_icon("Server", hostname="oracle-master-db.local"), "🗄️")

    def test_21_web_server_icon(self):
        self.assertEqual(_device_icon("Server", hostname="nginx-web.local"), "🌐")

    def test_22_unknown_device_icon(self):
        """Unknown device type must return a safe fallback icon, not raise an error."""
        icon = _device_icon("UnknownDeviceXYZ", hostname="random-host")
        self.assertIsInstance(icon, str)
        self.assertGreater(len(icon), 0)


class TestCyberRangeHTMLGeneration(unittest.TestCase):

    def test_23_html_generation_for_active_breach_path(self):
        """HTML must render cyber-range container, animated attack edges, and target arrowheads on breach."""
        state = _make_state()
        html_out = build_twin_cyber_range_html(
            state,
            eval_result=_success_eval(["A1", "A2"]),
            entry_node="asset:A1",
            target_node="asset:A2"
        )
        self.assertIn("cyber-range-container", html_out)
        self.assertIn("attack-edge-anim", html_out)
        self.assertIn("arrow-red", html_out)
        self.assertIn("SIMULATED BREACH PATH ACTIVE", html_out)
        self.assertIn("cr-zoom-in", html_out)
        self.assertIn("cr-zoom-out", html_out)
        self.assertIn("cr-zoom-fit", html_out)

    def test_24_html_generation_for_blocked_segmentation(self):
        """Blocked/isolated scenario must render defensive segmentation status and no attack animation lines."""
        state = _make_state()
        html_out = build_twin_cyber_range_html(
            state,
            eval_result=_blocked_eval(),
            entry_node="asset:A1",
            target_node="asset:A3"
        )
        self.assertIn("cyber-range-container", html_out)
        self.assertIn("DEFENSIVE SEGMENTATION ACTIVE", html_out)
        self.assertNotIn('class="attack-edge-anim"', html_out)

    def test_25_html_generation_all_five_scenarios(self):
        """HTML must generate cleanly for all 5 built-in digital twin scenarios."""
        scenarios = [
            "flat_network",
            "segmented_network",
            "vulnerable_web_server",
            "compromised_workstation",
            "protected_database",
        ]
        engine = DigitalTwinEngine()
        for scen in scenarios:
            with self.subTest(scenario=scen):
                engine.load_scenario(scen, role="ADMIN")
                state = engine.get_digital_twin_state()
                html_out = build_twin_cyber_range_html(state)
                self.assertIn("cyber-range-container", html_out)
                self.assertGreater(len(html_out), 500)


if __name__ == "__main__":
    unittest.main()
