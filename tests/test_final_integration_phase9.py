"""
tests/test_final_integration_phase9.py

Comprehensive Integration Test Suite for CyberTwinAI Phase 9.
Verifies the cohesive, end-to-end user journey across all integrated modules:
1. Digital Twin lifecycle (Demo mode vs. Offline Nmap XML scan import).
2. Atomic rollback & state protection on invalid scan input.
3. Cross-page data consistency between twin state, findings, and reports.
4. RBAC multi-role enforcement and data redaction (ADMIN, ANALYST, VIEWER).
5. Role-aware report export integrity (CSV and HTML).
6. AI attack simulation & baseline pathfinding algorithm comparison on verified endpoints.
"""

import unittest
import csv
import io
import tempfile
import os
from backend.core import DigitalTwinEngine
from backend.security.rbac import RBACManager, PermissionDeniedError
from backend.ai.attack_simulator import BaselinePathfinders, QAttackAgent


class TestPhase9FinalIntegration(unittest.TestCase):
    """End-to-end integration test layer validating platform coherence and data trust."""

    def setUp(self):
        self.engine = DigitalTwinEngine()

    def test_01_initial_demo_mode_lifecycle(self):
        """Digital twin initializes in demo mode with consistent metrics and topology."""
        self.assertEqual(self.engine.active_mode, "DEMO_MODE")
        state = self.engine.twin_state
        self.assertGreater(len(state.get("assets", [])), 0)
        self.assertGreater(len(state.get("services", [])), 0)
        self.assertGreater(len(state.get("vulnerabilities", [])), 0)
        self.assertGreaterEqual(self.engine.twin_version, 1)

    def test_02_nmap_scan_import_updates_twin_and_summary(self):
        """Importing valid Nmap XML updates twin state, version, and scan summary."""
        initial_version = self.engine.twin_version
        success = self.engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True, role="ADMIN")
        self.assertTrue(success)
        self.assertGreater(self.engine.twin_version, initial_version)
        self.assertEqual(self.engine.active_mode, "IMPORTED_SCAN_MODE")

        # Summary integrity
        summary = self.engine.last_import_summary
        self.assertIsNotNone(summary)
        self.assertEqual(summary.get("status"), "SUCCESS")
        self.assertGreater(summary.get("assets_imported", 0), 0)
        self.assertGreater(summary.get("open_ports_count", 0), 0)

        # Asset and finding parity
        state = self.engine.twin_state
        self.assertEqual(len(state["assets"]), summary.get("assets_imported"))
        self.assertEqual(len(state["services"]), summary.get("open_ports_count"))

    def test_03_invalid_scan_atomic_rollback(self):
        """Corrupted XML import triggers atomic rollback, preserving existing twin state."""
        # Establish known good baseline
        self.engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True, role="ADMIN")
        baseline_version = self.engine.twin_version
        baseline_asset_cnt = len(self.engine.twin_state["assets"])

        with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False) as f:
            f.write("<not_nmap_xml><broken></not_nmap_xml>")
            bad_path = f.name

        try:
            success = self.engine.import_nmap_scan_xml(bad_path, replace_mode=True, role="ADMIN")
            self.assertFalse(success)
            # Verify atomic preservation
            self.assertEqual(self.engine.twin_version, baseline_version)
            self.assertEqual(len(self.engine.twin_state["assets"]), baseline_asset_cnt)
            self.assertIsNotNone(self.engine.last_error)
        finally:
            if os.path.exists(bad_path):
                os.remove(bad_path)

    def test_04_rbac_backend_permission_boundaries(self):
        """Backend operations strictly enforce least-privilege role boundaries."""
        # VIEWER cannot modify state or run simulations
        with self.assertRaises(PermissionDeniedError):
            self.engine.reset_twin_state(role="VIEWER")

        with self.assertRaises(PermissionDeniedError):
            self.engine.import_nmap_scan_xml("data/scan.xml", role="VIEWER")

        with self.assertRaises(PermissionDeniedError):
            self.engine.load_scenario("flat_network", role="VIEWER")

        with self.assertRaises(PermissionDeniedError):
            BaselinePathfinders.compare_algorithms(self.engine.twin_state, role="VIEWER")

        # ANALYST cannot import scans or switch scenarios
        with self.assertRaises(PermissionDeniedError):
            self.engine.import_nmap_scan_xml("data/scan.xml", role="ANALYST")

        with self.assertRaises(PermissionDeniedError):
            self.engine.load_scenario("flat_network", role="ANALYST")

        # ANALYST CAN run algorithm comparisons
        res = BaselinePathfinders.compare_algorithms(
            self.engine.twin_state,
            entry_node="asset:AST-19216856101",
            target_node="asset:AST-19216856102",
            episodes=5,
            role="ANALYST"
        )
        self.assertIsInstance(res, list)
        self.assertEqual(len(res), 3)

    def test_05_role_based_data_redaction_in_twin_state(self):
        """VIEWER role view redacts sensitive IPs and MACs while ADMIN preserves them."""
        self.engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True, role="ADMIN")

        admin_state = self.engine.get_role_filtered_state(role="ADMIN")
        viewer_state = self.engine.get_role_filtered_state(role="VIEWER")

        # Admin sees real IP
        admin_ips = [a.get("ip_address") for a in admin_state["assets"]]
        self.assertTrue(any("192.168.56." in ip for ip in admin_ips if ip))

        # Viewer receives sanitized IP
        viewer_ips = [a.get("ip_address") for a in viewer_state["assets"]]
        for ip in viewer_ips:
            self.assertEqual(ip, "10.0.X.X (Redacted)")

        viewer_macs = [a.get("mac_address") for a in viewer_state["assets"]]
        for mac in viewer_macs:
            self.assertIn("Redacted", mac)

    def test_06_role_aware_csv_export(self):
        """CSV export accurately reflects findings and redacts IPs for VIEWER."""
        self.engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True, role="ADMIN")

        # Admin export
        admin_csv = self.engine.generate_vulnerabilities_csv(role="ADMIN")
        self.assertIn("192.168.56.101", admin_csv)
        self.assertIn("CVE-2011-2523", admin_csv)

        # Viewer export
        viewer_csv = self.engine.generate_vulnerabilities_csv(role="VIEWER")
        self.assertNotIn("192.168.56.101", viewer_csv)
        self.assertIn("10.0.X.X (Redacted)", viewer_csv)
        self.assertIn("CVE-2011-2523", viewer_csv)

        # Structure validation
        reader = csv.DictReader(io.StringIO(viewer_csv))
        rows = list(reader)
        self.assertEqual(len(rows), len(self.engine.twin_state["vulnerabilities"]))

    def test_07_role_aware_html_assessment_report(self):
        """HTML report contains technical methodology, separates findings, and redacts for VIEWER."""
        self.engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True, role="ADMIN")

        # Admin HTML
        admin_html = self.engine.generate_assessment_report_html(role="ADMIN")
        self.assertIn("Deterministic Risk Scoring Methodology", admin_html)
        self.assertIn("Technical Boundaries & Limitations", admin_html)
        self.assertIn("Confirmed Vulnerability Findings", admin_html)
        self.assertIn("192.168.56.101", admin_html)

        # Viewer HTML
        viewer_html = self.engine.generate_assessment_report_html(role="VIEWER")
        self.assertNotIn("192.168.56.101", viewer_html)
        self.assertIn("10.0.X.X (Redacted)", viewer_html)

    def test_08_attack_simulation_and_baseline_pathfinders(self):
        """Simulation produces distinct endpoint paths, valid metrics, and timeline events."""
        self.engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True, role="ADMIN")
        entry_node = "asset:AST-19216856101"
        target_node = "asset:AST-19216856102"

        # Baseline comparison
        comp = BaselinePathfinders.compare_algorithms(
            self.engine.twin_state,
            role="ADMIN",
            entry_node=entry_node,
            target_node=target_node,
            episodes=5
        )
        self.assertEqual(len(comp), 3)
        algo_names = [c["algorithm"] for c in comp]
        self.assertIn("BFS (Breadth-First)", algo_names)
        self.assertIn("Dijkstra (Shortest Path)", algo_names)
        self.assertIn("Q-Learning (Reinforcement Learning)", algo_names)

        # Verify metric separation
        bfs_item = next(c for c in comp if "BFS" in c["algorithm"])
        ql_item = next(c for c in comp if "Q-Learning" in c["algorithm"])
        self.assertEqual(bfs_item["metric_name"], "Hop Count")
        self.assertEqual(ql_item["metric_name"], "Learned Cumulative Reward")

        # Simulation timeline verification
        agent = QAttackAgent(
            self.engine.twin_state,
            entry_node=entry_node,
            target_node=target_node,
            seed=42
        )
        agent.train(episodes=5, role="ADMIN")
        eval_res = agent.evaluate_agent(episodes=5)
        timeline = eval_res.get("structured_timeline", [])
        self.assertIsInstance(timeline, list)
        self.assertGreater(len(timeline), 0)
        for step in timeline:
            self.assertTrue(step.get("is_simulated", False))


if __name__ == "__main__":
    unittest.main()
