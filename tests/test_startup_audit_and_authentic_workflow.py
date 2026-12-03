import unittest
import os
from backend.core import DigitalTwinEngine
from backend.ai.attack_simulator import QAttackAgent, BaselinePathfinders
from backend.security import PermissionDeniedError
from backend.twin_network_viz import build_twin_cyber_range_html


class TestStartupAuditAndAuthenticWorkflow(unittest.TestCase):
    """
    Automated verification suite for CyberTwinAI Startup Data Audit & Authentic Workflow (Rules 1-10).
    Validates:
      1. Fresh startup without imported data (empty workspace).
      2. Explicit synthetic demo mode (all assets tagged is_synthetic).
      3. Imported single-host Nmap XML (authentic evidence, is_synthetic=False).
      4. Imported multi-host XML.
      5. No silent mixing of synthetic and imported assets.
      6. Simulation not run automatically at startup.
      7. Single-host simulation correctly reports INSUFFICIENT_ENDPOINTS.
      8. Explicit simulated-attacker attachment (tagged synthetic, unlocks simulation).
      9. Disconnected topology (NO_TOPOLOGICAL_PATH, no fabricated paths).
      10. Twin changes invalidating stale simulation results.
      11. Report generation before and after simulation.
      12. Primary visualization retained and verified.
      13. Viewer permissions and report redaction.
    """

    # 1. Fresh startup without imported data
    def test_01_fresh_startup_empty_workspace(self):
        engine = DigitalTwinEngine(empty_startup=True)
        self.assertEqual(engine.active_mode, "NO_DATA")
        self.assertEqual(engine.active_source, "None (Awaiting Ingestion)")
        state = engine.get_digital_twin_state()
        self.assertEqual(len(state["assets"]), 0)
        self.assertEqual(len(state["services"]), 0)
        self.assertEqual(len(state["vulnerabilities"]), 0)
        self.assertEqual(len(state["risks"]), 0)
        self.assertIsNone(engine.last_simulation_eval)

    # 2. Explicit synthetic demo mode
    def test_02_explicit_synthetic_demo_mode(self):
        engine = DigitalTwinEngine(empty_startup=True)
        res = engine.load_demo_mode(role="ADMIN")
        self.assertTrue(res)
        self.assertEqual(engine.active_mode, "DEMO_MODE")
        state = engine.get_digital_twin_state()
        self.assertGreater(len(state["assets"]), 0)
        for a in state["assets"]:
            self.assertTrue(a.get("is_synthetic", False), f"Asset {a.get('asset_id')} must be marked is_synthetic in Demo Mode")
            self.assertEqual(a.get("evidence_type"), "SYNTHETIC_SCENARIO")

    # 3. Imported single-host Nmap XML
    def test_03_imported_single_host_nmap_xml(self):
        engine = DigitalTwinEngine(empty_startup=True)
        success = engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True, role="ADMIN")
        self.assertTrue(success)
        self.assertEqual(engine.active_mode, "IMPORTED_SCAN_MODE")
        state = engine.get_digital_twin_state()
        self.assertEqual(len(state["assets"]), 1)
        scanned_asset = state["assets"][0]
        self.assertEqual(scanned_asset["ip_address"], "192.168.56.101")
        self.assertFalse(scanned_asset.get("is_synthetic", False), "Scanned host must NOT be marked is_synthetic")
        self.assertEqual(scanned_asset.get("evidence_type"), "AUTHENTIC_SCAN")

    # 4. Imported multi-host XML
    def test_04_imported_multi_host_xml(self):
        engine = DigitalTwinEngine(empty_startup=True)
        success = engine.import_nmap_scan_xml("data/scan_v2.xml", replace_mode=True, role="ADMIN")
        self.assertTrue(success)
        state = engine.get_digital_twin_state()
        self.assertEqual(len(state["assets"]), 2)
        ips = [a["ip_address"] for a in state["assets"]]
        self.assertIn("192.168.56.101", ips)
        self.assertIn("192.168.56.102", ips)
        for a in state["assets"]:
            self.assertFalse(a.get("is_synthetic", False))

    # 5. No silent mixing of synthetic and imported assets
    def test_05_no_silent_mixing(self):
        engine = DigitalTwinEngine(empty_startup=True)
        # First load demo mode
        engine.load_demo_mode(role="ADMIN")
        self.assertEqual(len(engine.get_digital_twin_state()["assets"]), 3)
        # Import single host scan in replace mode
        engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True, role="ADMIN")
        state = engine.get_digital_twin_state()
        self.assertEqual(len(state["assets"]), 1, "Replace mode must completely purge previous demo hosts")
        self.assertEqual(state["assets"][0]["ip_address"], "192.168.56.101")
        # Ensure no demo asset IDs remain
        asset_ids = [a["asset_id"] for a in state["assets"]]
        self.assertNotIn("AST-COMP-01", asset_ids)
        self.assertNotIn("AST-COMP-02", asset_ids)

    # 6. Simulation not run at startup
    def test_06_simulation_not_run_at_startup(self):
        engine = DigitalTwinEngine(empty_startup=True)
        self.assertIsNone(engine.last_simulation_eval)
        self.assertIsNone(engine.last_simulation_meta)
        self.assertIsNone(engine.last_baseline_comparison)

    # 7. Single-host simulation correctly reports insufficient endpoints
    def test_07_single_host_insufficient_endpoints(self):
        engine = DigitalTwinEngine(empty_startup=True)
        engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True, role="ADMIN")
        state = engine.get_digital_twin_state()
        agent = QAttackAgent(state)
        self.assertFalse(agent.endpoints_valid)
        eval_res = agent.evaluate_agent()
        self.assertEqual(eval_res["outcome_category"], "INSUFFICIENT_ENDPOINTS")
        self.assertEqual(eval_res["success_rate"], 0.0)

    # 8. Explicit simulated-attacker attachment
    def test_08_explicit_simulated_attacker_attachment(self):
        engine = DigitalTwinEngine(empty_startup=True)
        engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True, role="ADMIN")
        engine.add_simulated_attacker_host(role="ADMIN")
        state = engine.get_digital_twin_state()
        self.assertEqual(len(state["assets"]), 2)
        attacker = [a for a in state["assets"] if "ATTACKER" in a["asset_id"]][0]
        self.assertTrue(attacker.get("is_synthetic"))
        self.assertEqual(attacker.get("evidence_type"), "SYNTHETIC_ATTACKER")
        self.assertIn("Simulated Attacker", attacker.get("hostname"))

        # Endpoints should now be valid
        agent = QAttackAgent(state)
        self.assertTrue(agent.endpoints_valid)
        self.assertTrue(agent.is_graph_reachable())

    # 9. Disconnected topology (NO_TOPOLOGICAL_PATH, no fabricated paths)
    def test_09_disconnected_topology_no_path(self):
        engine = DigitalTwinEngine(empty_startup=True)
        engine.load_scenario("segmented_network", role="ADMIN")
        state = engine.get_digital_twin_state()
        agent = QAttackAgent(state)
        eval_res = agent.evaluate_agent(episodes=5)
        self.assertEqual(eval_res["outcome_category"], "NO_TOPOLOGICAL_PATH")
        self.assertEqual(eval_res["success_rate"], 0.0)
        self.assertFalse(eval_res.get("target_reached", False))
        # Path does not reach target
        evaluated_path = eval_res.get("evaluated_path", [])
        self.assertNotIn(agent.target_node.replace("asset:", ""), evaluated_path)

    # 10. Twin changes invalidating stale simulation results
    def test_10_twin_changes_invalidate_stale_simulation(self):
        engine = DigitalTwinEngine(empty_startup=True)
        engine.load_scenario("flat_network", role="ADMIN")
        state = engine.get_digital_twin_state()
        agent = QAttackAgent(state)
        agent.train(episodes=15, role="ADMIN")
        eval_res = agent.evaluate_agent(episodes=5)
        engine.last_simulation_eval = eval_res
        self.assertIsNotNone(engine.last_simulation_eval)

        # Loading a new scenario or refreshing twin must invalidate previous simulation
        engine.load_scenario("segmented_network", role="ADMIN")
        self.assertIsNone(engine.last_simulation_eval, "Switching topology must invalidate stale simulation cache")

    # 11. Report generation before and after simulation
    def test_11_report_generation_before_and_after_simulation(self):
        engine = DigitalTwinEngine(empty_startup=True)
        engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True, role="ADMIN")
        # Before simulation
        rep_before = engine.generate_assessment_report_html(role="ADMIN")
        self.assertIn("No lateral attack simulation has been executed", rep_before)

        # Run simulation with attached attacker
        engine.add_simulated_attacker_host(role="ADMIN")
        state = engine.get_digital_twin_state()
        agent = QAttackAgent(state)
        agent.train(episodes=20, role="ADMIN")
        eval_res = agent.evaluate_agent(episodes=5)
        comp = BaselinePathfinders.compare_algorithms(state, role="ADMIN")

        # After simulation
        rep_after = engine.generate_assessment_report_html(
            role="ADMIN",
            sim_eval=eval_res,
            sim_meta={"episodes": 20, "entry_node": agent.entry_node, "target_node": agent.target_node},
            baseline_comparison=comp
        )
        self.assertIn("AI Attack Simulation & Lateral Traversal Analysis", rep_after)
        self.assertIn("VALID_PATH_FOUND", rep_after)
        self.assertIn("SYNTHETIC ATTACKER", rep_after)

    # 12. Primary visualization component renders cleanly
    def test_12_primary_visualization_renders(self):
        engine = DigitalTwinEngine(empty_startup=True)
        engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True, role="ADMIN")
        engine.add_simulated_attacker_host(role="ADMIN")
        state = engine.get_digital_twin_state()
        html_viz = build_twin_cyber_range_html(state)
        self.assertIn("<svg", html_viz)
        self.assertIn("192.168.56.101", html_viz)
        self.assertIn("192.168.56.100", html_viz)

    # 13. Viewer permissions and report redaction
    def test_13_viewer_permissions_and_redaction(self):
        engine = DigitalTwinEngine(empty_startup=True)
        with self.assertRaises(PermissionDeniedError):
            engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True, role="VIEWER")
        with self.assertRaises(PermissionDeniedError):
            engine.load_demo_mode(role="VIEWER")
        with self.assertRaises(PermissionDeniedError):
            engine.reset_to_empty(role="VIEWER")

        # Import as ADMIN, then export report as VIEWER
        engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True, role="ADMIN")
        viewer_report = engine.generate_assessment_report_html(role="VIEWER")
        self.assertIn("(Redacted)", viewer_report)
        self.assertNotIn("192.168.56.101", viewer_report)


if __name__ == "__main__":
    unittest.main()
