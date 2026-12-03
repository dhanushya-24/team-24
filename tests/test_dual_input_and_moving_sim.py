"""
Unit tests for Dual-Input Scan Ingestion and Dynamic Moving Attack Simulation.
"""

import unittest
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from backend.core import DigitalTwinEngine
from backend.ai.attack_simulator import QAttackAgent
from backend.twin_network_viz import build_twin_cyber_range_html


class TestDualInputAndMovingSimulation(unittest.TestCase):

    def setUp(self):
        self.engine = DigitalTwinEngine()

    def test_01_single_host_scan_followed_by_attacker_host(self):
        """Single host import yields 1 asset; attaching simulated attacker yields 2 valid endpoints."""
        ok = self.engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True, role="ADMIN")
        self.assertTrue(ok)
        self.assertEqual(len(self.engine.twin_state["assets"]), 1)

        # Attach attacker host
        ok_att = self.engine.add_simulated_attacker_host(role="ADMIN")
        self.assertTrue(ok_att)
        state = self.engine.get_digital_twin_state()
        self.assertEqual(len(state["assets"]), 2)

        # Verify Q-agent endpoints are valid
        a0 = state["assets"][0]["asset_id"]
        a1 = state["assets"][1]["asset_id"]
        agent = QAttackAgent(state, entry_node=f"asset:{a0}", target_node=f"asset:{a1}")
        self.assertTrue(agent.endpoints_valid)
        self.assertFalse(agent.endpoint_validation_error)

    def test_02_dual_scan_with_simulated_attacker_preset(self):
        """import_dual_scan with 'simulated_attacker' directly produces 2 assets."""
        ok = self.engine.import_dual_scan("data/scan.xml", "simulated_attacker", replace_mode=True, role="ADMIN")
        self.assertTrue(ok)
        state = self.engine.get_digital_twin_state()
        self.assertEqual(len(state["assets"]), 2)
        ips = [a["ip_address"] for a in state["assets"]]
        self.assertIn("192.168.56.100", ips)
        self.assertIn("192.168.56.101", ips)

    def test_03_dual_scan_with_secondary_xml_file(self):
        """import_dual_scan with scan.xml and scan_v2.xml merges multi-host scan."""
        ok = self.engine.import_dual_scan("data/scan.xml", "data/scan_v2.xml", replace_mode=True, role="ADMIN")
        self.assertTrue(ok)
        state = self.engine.get_digital_twin_state()
        self.assertGreaterEqual(len(state["assets"]), 2)

    def test_04_html_contains_moving_packet_and_playback_controls(self):
        """HTML output for active attack path includes animated traveling photon and playback HUD."""
        self.engine.import_dual_scan("data/scan.xml", "simulated_attacker", replace_mode=True, role="ADMIN")
        state = self.engine.get_digital_twin_state()
        a0 = state["assets"][0]["asset_id"]
        a1 = state["assets"][1]["asset_id"]

        agent = QAttackAgent(state, entry_node=f"asset:{a0}", target_node=f"asset:{a1}")
        agent.train(episodes=25, role="ADMIN")
        eval_res = agent.evaluate_agent(episodes=5)

        html_out = build_twin_cyber_range_html(
            state,
            eval_result=eval_res,
            entry_node=f"asset:{a0}",
            target_node=f"asset:{a1}"
        )

        # Check for traveling photon particle & motion
        self.assertIn("cyber-traveling-packet", html_out)
        self.assertIn("animateMotion", html_out)
        self.assertIn("glow-line-red", html_out)

        # Check for interactive playback HUD
        self.assertIn("cr-sim-play", html_out)
        self.assertIn("cr-sim-pause", html_out)
        self.assertIn("cr-sim-replay", html_out)
        self.assertIn("cr-sim-status-pill", html_out)

    def test_05_html_blocked_scenario_renders_firewall_barrier_motion(self):
        """Blocked segmentation renders defensive barrier and deflected probe particle."""
        state = {
            "assets": [
                {"asset_id": "A1", "hostname": "attacker", "ip_address": "192.168.1.10", "device_type": "Attacker Machine", "reachability_status": "reachable", "ports": []},
                {"asset_id": "A2", "hostname": "target", "ip_address": "10.0.0.5", "device_type": "Server", "reachability_status": "not_reachable", "ports": []}
            ],
            "services": [], "vulnerabilities": [], "risks": []
        }
        blocked_eval = {
            "success_rate": 0.0,
            "outcome_category": "NO_TOPOLOGICAL_PATH",
            "evaluated_path": []
        }
        html_out = build_twin_cyber_range_html(
            state,
            eval_result=blocked_eval,
            entry_node="asset:A1",
            target_node="asset:A2"
        )
        self.assertIn("DEFENSIVE SEGMENTATION ACTIVE", html_out)
        self.assertIn("firewall-shield-barrier", html_out)
        self.assertIn("defense-probe-anim", html_out)
        self.assertNotIn('class="attack-edge-anim"', html_out)


if __name__ == "__main__":
    unittest.main()
