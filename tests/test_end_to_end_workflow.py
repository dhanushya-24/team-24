import unittest
import os
import networkx as nx
from backend.core import DigitalTwinEngine
from backend.knowledge_graph import DigitalTwinKnowledgeGraph
from backend.ai.attack_simulator import QAttackAgent, BaselinePathfinders
from backend.security import PermissionDeniedError


class TestEndToEndWorkflow(unittest.TestCase):
    """
    Phase 8: Rigorous automated verification across the 15 required user workflows.
    Ensures complete pipeline continuity from Ingestion -> Twin -> Graph -> RL Sim -> Benchmarks -> Report.
    """

    def setUp(self):
        self.engine = DigitalTwinEngine()

    # Workflow 1: Single-host Nmap scan ingestion
    def test_workflow_01_single_host_ingestion(self):
        success = self.engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True, role="ADMIN")
        self.assertTrue(success, "Single-host Nmap scan import must succeed")
        state = self.engine.get_digital_twin_state()
        self.assertEqual(len(state["assets"]), 1, "Digital twin must contain exactly 1 host from scan.xml")

    # Workflow 2: Verify single-host twin properties
    def test_workflow_02_single_host_twin_properties(self):
        self.engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True, role="ADMIN")
        state = self.engine.get_digital_twin_state()
        asset = state["assets"][0]
        self.assertEqual(asset["ip_address"], "192.168.56.101")
        self.assertGreater(len(state["services"]), 0, "Must detect open services")
        self.assertGreater(len(state["vulnerabilities"]), 0, "Must correlate CVE vulnerabilities")
        self.assertGreater(asset.get("risk_score", 0.0), 0.0, "Risk score must be computed > 0")

    # Workflow 3: Single-host lateral simulation pause with INSUFFICIENT_ENDPOINTS
    def test_workflow_03_single_host_simulation_paused(self):
        self.engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True, role="ADMIN")
        state = self.engine.get_digital_twin_state()
        agent = QAttackAgent(state)
        self.assertFalse(agent.endpoints_valid, "Single host cannot run lateral traversal without second endpoint")
        eval_res = agent.evaluate_agent()
        self.assertEqual(eval_res["outcome_category"], "INSUFFICIENT_ENDPOINTS")
        self.assertIn("at least 2 distinct network endpoints", eval_res["outcome_explanation"])

    # Workflow 4: Attach simulated attacker host resolution
    def test_workflow_04_attach_simulated_attacker(self):
        self.engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True, role="ADMIN")
        res = self.engine.add_simulated_attacker_host(role="ADMIN")
        self.assertTrue(res)
        state = self.engine.get_digital_twin_state()
        self.assertEqual(len(state["assets"]), 2, "Twin must now contain target host and attacker host")
        attacker_assets = [a for a in state["assets"] if "ATTACKER" in a.get("asset_id", "")]
        self.assertEqual(len(attacker_assets), 1)
        self.assertEqual(attacker_assets[0]["ip_address"], "192.168.56.100")

    # Workflow 5: Lateral simulation endpoints valid after attacker attached
    def test_workflow_05_endpoints_valid_after_attacker_attached(self):
        self.engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True, role="ADMIN")
        self.engine.add_simulated_attacker_host(role="ADMIN")
        state = self.engine.get_digital_twin_state()
        agent = QAttackAgent(state)
        self.assertTrue(agent.endpoints_valid, "Endpoints must be valid when attacker is attached")
        self.assertTrue(agent.is_graph_reachable(), "Graph reachability link must connect attacker to target subnet")

    # Workflow 6: Q-learning training runs and produces valid trajectory
    def test_workflow_06_q_learning_execution(self):
        self.engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True, role="ADMIN")
        self.engine.add_simulated_attacker_host(role="ADMIN")
        state = self.engine.get_digital_twin_state()
        agent = QAttackAgent(state)
        history = agent.train(episodes=30, seed=42, role="ADMIN")
        self.assertEqual(len(history), 30)
        eval_res = agent.evaluate_agent(episodes=5)
        self.assertEqual(eval_res["outcome_category"], "VALID_PATH_FOUND")
        self.assertGreater(eval_res["success_rate"], 0.0)

    # Workflow 7: Baseline algorithm comparison (BFS & Dijkstra)
    def test_workflow_07_baseline_algorithm_comparison(self):
        self.engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True, role="ADMIN")
        self.engine.add_simulated_attacker_host(role="ADMIN")
        state = self.engine.get_digital_twin_state()
        comp = BaselinePathfinders.compare_algorithms(
            state,
            episodes=30,
            role="ADMIN"
        )
        self.assertEqual(len(comp), 3, "Comparison must include BFS, Dijkstra, and Q-Learning")
        bfs_res = [c for c in comp if "BFS" in c["algorithm"]][0]
        self.assertTrue(bfs_res["target_reached"])

    # Workflow 8: Multi-host Nmap scan ingestion
    def test_workflow_08_multi_host_scan_ingestion(self):
        success = self.engine.import_nmap_scan_xml("data/scan_v2.xml", replace_mode=True, role="ADMIN")
        self.assertTrue(success)
        state = self.engine.get_digital_twin_state()
        self.assertGreaterEqual(len(state["assets"]), 2, "Multi-host scan must yield >= 2 assets")

    # Workflow 9: Multi-host simulation without synthetic attacker
    def test_workflow_09_multi_host_simulation_out_of_box(self):
        self.engine.import_nmap_scan_xml("data/scan_v2.xml", replace_mode=True, role="ADMIN")
        state = self.engine.get_digital_twin_state()
        agent = QAttackAgent(state)
        self.assertTrue(agent.endpoints_valid, "Multi-host twin must automatically select valid distinct endpoints")

    # Workflow 10: Segmented / disconnected topology validation
    def test_workflow_10_segmented_topology_no_path(self):
        self.engine.load_scenario("segmented_network", role="ADMIN")
        state = self.engine.get_digital_twin_state()
        agent = QAttackAgent(state)
        eval_res = agent.evaluate_agent(episodes=5)
        self.assertEqual(eval_res["outcome_category"], "NO_TOPOLOGICAL_PATH")
        self.assertEqual(eval_res["success_rate"], 0.0)

    # Workflow 11: Rollback and Replace vs Merge mode
    def test_workflow_11_replace_vs_merge_mode(self):
        self.engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True, role="ADMIN")
        self.assertEqual(len(self.engine.get_digital_twin_state()["assets"]), 1)
        # Merge scan_v2.xml
        self.engine.import_nmap_scan_xml("data/scan_v2.xml", replace_mode=False, role="ADMIN")
        self.assertEqual(len(self.engine.get_digital_twin_state()["assets"]), 2)
        # Replace mode resets to single file
        self.engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True, role="ADMIN")
        self.assertEqual(len(self.engine.get_digital_twin_state()["assets"]), 1)

    # Workflow 12: Role-based data sanitization (VIEWER)
    def test_workflow_12_role_based_sanitization(self):
        self.engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True, role="ADMIN")
        viewer_state = self.engine.get_role_filtered_state("VIEWER")
        viewer_asset = viewer_state["assets"][0]
        self.assertIn("(Redacted)", viewer_asset["ip_address"])
        self.assertNotIn("192.168.56.101", viewer_asset["ip_address"])

    # Workflow 13: RBAC permission denial for VIEWER
    def test_workflow_13_rbac_viewer_permission_denial(self):
        with self.assertRaises(PermissionDeniedError):
            self.engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True, role="VIEWER")
        with self.assertRaises(PermissionDeniedError):
            self.engine.load_scenario("flat_network", role="VIEWER")

    # Workflow 14: End-to-end report generation with simulation & baseline data
    def test_workflow_14_end_to_end_report_generation(self):
        self.engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True, role="ADMIN")
        self.engine.add_simulated_attacker_host(role="ADMIN")
        state = self.engine.get_digital_twin_state()
        agent = QAttackAgent(state)
        agent.train(episodes=20, role="ADMIN")
        eval_res = agent.evaluate_agent(episodes=5)
        comp = BaselinePathfinders.compare_algorithms(state, role="ADMIN")

        html_report = self.engine.generate_assessment_report_html(
            role="ADMIN",
            sim_eval=eval_res,
            sim_meta={"episodes": 20, "entry_node": agent.entry_node, "target_node": agent.target_node},
            baseline_comparison=comp
        )
        self.assertIn("AI Attack Simulation & Lateral Traversal Analysis", html_report)
        self.assertIn("Pathfinding Algorithm Comparison", html_report)
        self.assertIn("Prioritized Defensive Recommendations", html_report)
        self.assertIn("End-to-End Workflow Verification & Provenance Disclosure", html_report)
        self.assertIn("VALID_PATH_FOUND", html_report)

    # Workflow 15: Sanitized report generation for VIEWER role
    def test_workflow_15_viewer_sanitized_report(self):
        self.engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True, role="ADMIN")
        html_report = self.engine.generate_assessment_report_html(role="VIEWER")
        self.assertIn("(Redacted)", html_report)
        self.assertNotIn("192.168.56.101", html_report)


if __name__ == "__main__":
    unittest.main()
