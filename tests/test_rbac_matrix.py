"""
Automated Test Suite for CyberTwinAI Centralized RBAC and Authorization Boundaries.
Validates:
- Complete 26-action permission matrix across ADMIN, ANALYST, and VIEWER.
- Enforcement at the backend boundary (engine, Q-learning agent, counterfactual simulator).
- Dynamic navigation page permissions for each role (17 for ADMIN, 16 for ANALYST, 11 for VIEWER).
- Automatic audit violation logging upon unauthorized operation attempts.
- Data minimization and topology redaction for VIEWER vs unredacted state for ADMIN/ANALYST.
- Role metadata completeness and permission matrix generation.
"""

import os
import unittest
from backend.core import DigitalTwinEngine
from backend.security import (
    RBACManager, PermissionDeniedError, AuditLogger, TopologyProtector
)
from backend.ai.attack_simulator import (
    QAttackAgent, WhatIfCounterfactualSimulator
)

class TestRBACMatrixAndEnforcement(unittest.TestCase):

    def setUp(self):
        self.engine = DigitalTwinEngine()
        self.twin_state = self.engine.get_digital_twin_state()

    def test_01_admin_authorized_for_all_actions(self):
        """ADMIN must be authorized for all 26 defined permissions."""
        for action in RBACManager.PERMISSIONS:
            self.assertTrue(
                RBACManager.is_authorized("ADMIN", action),
                f"ADMIN should be authorized for {action}"
            )
            # check_permission should not raise
            self.assertTrue(RBACManager.check_permission("ADMIN", action))
            self.assertTrue(RBACManager.require_permission("ADMIN", action))

    def test_02_analyst_permissions_boundary(self):
        """ANALYST is permitted for simulations and readouts, but strictly denied admin actions."""
        allowed_analyst_actions = [
            "RUN_SIMULATION", "RUN_WHAT_IF", "SAVE_LOAD_MODEL",
            "VIEW_ATTACK_PATHS", "VIEW_KNOWLEDGE_GRAPH", "VIEW_DEFENSIVE_ENGINE",
            "VIEW_RAW_TOPOLOGY", "VIEW_OVERVIEW", "VIEW_ASSETS",
            "VIEW_VULNERABILITIES", "VIEW_SUMMARIZED_RISK", "VIEW_RISK",
            "VIEW_RECOMMENDATIONS", "VIEW_SIMULATION_RESULTS", "VIEW_REPORTS",
            "VIEW_MONITORING", "VIEW_CHANGES_ALERTS", "VIEW_ACCESS_CONTROL"
        ]
        denied_analyst_actions = [
            "IMPORT_SCAN", "LOAD_SCENARIO", "LOAD_DEMO_DATA",
            "SIMULATE_DEMO_EVENT", "RESET_STATE", "MODIFY_SECURITY_CONFIG",
            "DECRYPT_SECRETS", "DEANONYMIZE_IDENTITY", "VIEW_AUDIT_LOGS"
        ]

        for action in allowed_analyst_actions:
            self.assertTrue(
                RBACManager.is_authorized("ANALYST", action),
                f"ANALYST should be authorized for {action}"
            )
            self.assertTrue(RBACManager.check_permission("ANALYST", action))

        for action in denied_analyst_actions:
            self.assertFalse(
                RBACManager.is_authorized("ANALYST", action),
                f"ANALYST should NOT be authorized for {action}"
            )
            with self.assertRaises(PermissionDeniedError):
                RBACManager.check_permission("ANALYST", action)

    def test_03_viewer_least_privilege_boundary(self):
        """VIEWER is restricted to read-only views; all mutations and simulations are blocked."""
        allowed_viewer_actions = [
            "VIEW_OVERVIEW", "VIEW_ASSETS", "VIEW_VULNERABILITIES",
            "VIEW_SUMMARIZED_RISK", "VIEW_RISK", "VIEW_RECOMMENDATIONS",
            "VIEW_SIMULATION_RESULTS", "VIEW_REPORTS", "VIEW_MONITORING",
            "VIEW_CHANGES_ALERTS", "VIEW_ACCESS_CONTROL"
        ]
        denied_viewer_actions = [
            "IMPORT_SCAN", "LOAD_SCENARIO", "LOAD_DEMO_DATA", "SIMULATE_DEMO_EVENT",
            "RESET_STATE", "MODIFY_SECURITY_CONFIG", "DECRYPT_SECRETS",
            "DEANONYMIZE_IDENTITY", "VIEW_AUDIT_LOGS", "VIEW_RAW_TOPOLOGY",
            "RUN_SIMULATION", "RUN_WHAT_IF", "SAVE_LOAD_MODEL",
            "VIEW_ATTACK_PATHS", "VIEW_KNOWLEDGE_GRAPH", "VIEW_DEFENSIVE_ENGINE"
        ]

        for action in allowed_viewer_actions:
            self.assertTrue(
                RBACManager.is_authorized("VIEWER", action),
                f"VIEWER should be authorized for {action}"
            )
            self.assertTrue(RBACManager.check_permission("VIEWER", action))

        for action in denied_viewer_actions:
            self.assertFalse(
                RBACManager.is_authorized("VIEWER", action),
                f"VIEWER should NOT be authorized for {action}"
            )
            with self.assertRaises(PermissionDeniedError):
                RBACManager.check_permission("VIEWER", action)

    def test_04_backend_engine_enforces_rbac_on_direct_calls(self):
        """Direct backend engine mutation calls raise PermissionDeniedError when unauthorized."""
        # VIEWER cannot load scenarios
        with self.assertRaises(PermissionDeniedError):
            self.engine.load_scenario("flat_network", role="VIEWER")

        # ANALYST cannot switch scenario presets
        with self.assertRaises(PermissionDeniedError):
            self.engine.load_scenario("flat_network", role="ANALYST")

        # VIEWER cannot import scan data
        with self.assertRaises(PermissionDeniedError):
            self.engine.import_nmap_scan_xml("data/scan.xml", role="VIEWER")

        # ANALYST cannot import scan data
        with self.assertRaises(PermissionDeniedError):
            self.engine.import_nmap_scan_xml("data/scan.xml", role="ANALYST")

        # VIEWER cannot switch to demo mode
        with self.assertRaises(PermissionDeniedError):
            self.engine.load_demo_mode(role="VIEWER")

        # VIEWER cannot simulate demo events
        with self.assertRaises(PermissionDeniedError):
            self.engine.simulate_demo_event(role="VIEWER")

        # ANALYST cannot ingest multi-source data
        with self.assertRaises(PermissionDeniedError):
            self.engine.ingest_multi_source_data("nmap_xml", "data/scan.xml", role="ANALYST")

    def test_05_backend_ai_simulator_enforces_rbac_on_direct_calls(self):
        """Direct AI simulation calls raise PermissionDeniedError when unauthorized."""
        agent = QAttackAgent(self.twin_state)

        # VIEWER cannot train agent
        with self.assertRaises(PermissionDeniedError):
            agent.train(episodes=5, role="VIEWER")

        # VIEWER cannot save model
        with self.assertRaises(PermissionDeniedError):
            agent.save_model("data/test_q_table.json", role="VIEWER")

        # VIEWER cannot load model
        with self.assertRaises(PermissionDeniedError):
            agent.load_model("data/test_q_table.json", role="VIEWER")

        # VIEWER cannot run what-if simulation
        sim = WhatIfCounterfactualSimulator(self.engine)
        with self.assertRaises(PermissionDeniedError):
            sim.run_counterfactual_simulation("AST-001", "PATCH_VULNERABILITY", "CVE-2024-21626", role="VIEWER")

        # ANALYST IS permitted to train and run what-if
        hist = agent.train(episodes=2, role="ANALYST")
        self.assertGreater(len(hist), 0)

    def test_06_unauthorized_action_logs_audit_violation(self):
        """When an unauthorized action is rejected, an audit violation log is recorded."""
        initial_log_count = len(AuditLogger.get_audit_logs("ADMIN"))

        with self.assertRaises(PermissionDeniedError):
            RBACManager.check_permission("VIEWER", "IMPORT_SCAN")

        updated_logs = AuditLogger.get_audit_logs("ADMIN")
        self.assertGreaterEqual(len(updated_logs), initial_log_count + 1)
        latest_log = updated_logs[-1]
        self.assertEqual(latest_log["status"], "DENIED")
        self.assertIn("UNAUTHORIZED_IMPORT_SCAN", latest_log["action"])
        self.assertEqual(latest_log["role"], "VIEWER")

    def test_07_allowed_pages_per_role(self):
        """Dynamic navigation menu allows exactly the authorized pages per role."""
        admin_pages = RBACManager.get_allowed_pages("ADMIN")
        analyst_pages = RBACManager.get_allowed_pages("ANALYST")
        viewer_pages = RBACManager.get_allowed_pages("VIEWER")

        self.assertEqual(len(admin_pages), 17)
        self.assertEqual(len(analyst_pages), 16)
        self.assertEqual(len(viewer_pages), 11)

        self.assertIn("SECURITY & TRUST LAYER", admin_pages)
        self.assertNotIn("SECURITY & TRUST LAYER", analyst_pages)
        self.assertNotIn("SECURITY & TRUST LAYER", viewer_pages)

        self.assertIn("KNOWLEDGE GRAPH", analyst_pages)
        self.assertNotIn("KNOWLEDGE GRAPH", viewer_pages)

        self.assertIn("ATTACK PATHS", analyst_pages)
        self.assertNotIn("ATTACK PATHS", viewer_pages)

        self.assertIn("ACCESS CONTROL & RBAC", admin_pages)
        self.assertIn("ACCESS CONTROL & RBAC", analyst_pages)
        self.assertIn("ACCESS CONTROL & RBAC", viewer_pages)

    def test_08_data_minimization_redaction(self):
        """VIEWER filtered state redacts sensitive network identifiers; ADMIN/ANALYST retain raw data."""
        viewer_state = self.engine.get_role_filtered_state("VIEWER")
        for asset in viewer_state.get("assets", []):
            self.assertIn("Redacted", asset.get("ip_address", ""))
            self.assertIn("Redacted", asset.get("mac_address", ""))
            self.assertTrue(asset.get("hostname", "").startswith("Monitored Host"))

        admin_state = self.engine.get_role_filtered_state("ADMIN")
        analyst_state = self.engine.get_role_filtered_state("ANALYST")
        for asset in admin_state.get("assets", []):
            self.assertNotIn("Redacted", asset.get("ip_address", ""))

        for asset in analyst_state.get("assets", []):
            self.assertNotIn("Redacted", asset.get("ip_address", ""))

    def test_09_permission_matrix_generation(self):
        """Permission matrix table is properly structured for UI presentation."""
        matrix = RBACManager.get_permission_matrix()
        self.assertEqual(len(matrix), len(RBACManager.PERMISSIONS))
        for row in matrix:
            self.assertIn("Action", row)
            self.assertIn("Description", row)
            self.assertIn("ADMIN", row)
            self.assertIn("ANALYST", row)
            self.assertIn("VIEWER", row)
            self.assertIn("ALLOW", row["ADMIN"])

    def test_10_role_metadata_completeness(self):
        """Role metadata provides complete UI badges, colors, and capabilities."""
        for role in ["ADMIN", "ANALYST", "VIEWER"]:
            meta = RBACManager.get_role_metadata(role)
            self.assertIn("title", meta)
            self.assertIn("badge", meta)
            self.assertIn("color", meta)
            self.assertIn("description", meta)
            self.assertIn("capabilities", meta)
            self.assertIsInstance(meta["capabilities"], list)
            self.assertGreater(len(meta["capabilities"]), 0)


if __name__ == "__main__":
    unittest.main()
