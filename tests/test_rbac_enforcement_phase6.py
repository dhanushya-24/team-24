"""
Targeted RBAC Security Verification Tests for CyberTwinAI (Phase 6).
Verifies:
1. ADMIN allowed for administrative and mutative operations.
2. ANALYST allowed for investigation, training, and simulations, but denied data/config mutations.
3. VIEWER strictly blocked at backend boundary from any state mutation, simulation, or crypto actions.
4. Redaction of network topology identifiers for VIEWER.
5. Audit trail generation upon authorization denial.
"""

import os
import unittest
from backend.core import DigitalTwinEngine
from backend.security import (
    RBACManager, PermissionDeniedError, AuditLogger, TopologyProtector
)
from backend.ai.attack_simulator import (
    QAttackAgent, WhatIfCounterfactualSimulator, BaselinePathfinders
)


class TestRBACSecurityVerificationPhase6(unittest.TestCase):

    def setUp(self):
        self.engine = DigitalTwinEngine()
        self.engine.load_demo_mode(role="ADMIN")
        self.twin_state = self.engine.get_digital_twin_state()

    def test_01_admin_full_backend_permissions(self):
        """ADMIN role can execute all administrative and simulation backend operations."""
        # 1. Demo mode & event
        self.assertTrue(self.engine.load_demo_mode(role="ADMIN"))
        self.assertTrue(self.engine.simulate_demo_event(role="ADMIN"))

        # 2. Scenario preset loading
        self.assertTrue(self.engine.load_scenario("flat_network", role="ADMIN"))

        # 3. Encrypted snapshots
        snap_path = "data/test_admin_snap.bin"
        try:
            self.assertTrue(self.engine.save_encrypted_snapshot(snap_path, role="ADMIN"))
            loaded = self.engine.load_encrypted_snapshot(snap_path, role="ADMIN")
            self.assertIsNotNone(loaded)
        finally:
            if os.path.exists(snap_path):
                os.remove(snap_path)

        # 4. State reset
        self.assertTrue(self.engine.reset_twin_state(role="ADMIN"))
        self.assertEqual(len(self.engine.twin_state["assets"]), 0)

        # 5. Reload demo and verify AI simulation execution
        self.engine.load_demo_mode(role="ADMIN")
        agent = QAttackAgent(self.engine.twin_state)
        history = agent.train(episodes=2, role="ADMIN")
        self.assertGreater(len(history), 0)

    def test_02_analyst_permissions_and_restrictions(self):
        """ANALYST can train, run what-if, and compare algorithms, but is denied mutations."""
        agent = QAttackAgent(self.twin_state)

        # Allowed for ANALYST
        hist = agent.train(episodes=2, role="ANALYST")
        self.assertGreater(len(hist), 0)

        sim = WhatIfCounterfactualSimulator(self.engine)
        if self.twin_state.get("assets"):
            first_aid = self.twin_state["assets"][0]["asset_id"]
            whatif_res = sim.run_counterfactual_simulation(first_aid, "ISOLATE_HOST", role="ANALYST")
            self.assertIn("after_path", whatif_res)

        comp_res = BaselinePathfinders.compare_algorithms(self.twin_state, role="ANALYST")
        self.assertEqual(len(comp_res), 3)
        self.assertIn("Q-Learning", comp_res[0]["algorithm"])

        # Denied for ANALYST (raises PermissionDeniedError)
        with self.assertRaises(PermissionDeniedError):
            self.engine.import_nmap_scan_xml("data/scan.xml", role="ANALYST")

        with self.assertRaises(PermissionDeniedError):
            self.engine.ingest_multi_source_data("nmap_xml", "data/scan.xml", role="ANALYST")

        with self.assertRaises(PermissionDeniedError):
            self.engine.load_scenario("flat_network", role="ANALYST")

        with self.assertRaises(PermissionDeniedError):
            self.engine.load_demo_mode(role="ANALYST")

        with self.assertRaises(PermissionDeniedError):
            self.engine.simulate_demo_event(role="ANALYST")

        with self.assertRaises(PermissionDeniedError):
            self.engine.reset_twin_state(role="ANALYST")

        with self.assertRaises(PermissionDeniedError):
            self.engine.save_encrypted_snapshot("data/snap.bin", role="ANALYST")

        with self.assertRaises(PermissionDeniedError):
            self.engine.load_encrypted_snapshot("data/snap.bin", role="ANALYST")

    def test_03_viewer_strictly_blocked_from_all_mutations_and_simulations(self):
        """VIEWER cannot modify data, reset state, or execute simulations via direct calls."""
        agent = QAttackAgent(self.twin_state)
        sim = WhatIfCounterfactualSimulator(self.engine)

        # Scan import denied
        with self.assertRaises(PermissionDeniedError):
            self.engine.import_nmap_scan_xml("data/scan.xml", role="VIEWER")

        # Multi-source ingest denied
        with self.assertRaises(PermissionDeniedError):
            self.engine.ingest_multi_source_data("nmap_xml", "data/scan.xml", role="VIEWER")

        # Scenario loading denied
        with self.assertRaises(PermissionDeniedError):
            self.engine.load_scenario("flat_network", role="VIEWER")

        # Demo mode / simulation event denied
        with self.assertRaises(PermissionDeniedError):
            self.engine.load_demo_mode(role="VIEWER")

        with self.assertRaises(PermissionDeniedError):
            self.engine.simulate_demo_event(role="VIEWER")

        # Reset twin state denied
        with self.assertRaises(PermissionDeniedError):
            self.engine.reset_twin_state(role="VIEWER")

        # Crypto actions denied
        with self.assertRaises(PermissionDeniedError):
            self.engine.save_encrypted_snapshot("data/snap.bin", role="VIEWER")

        with self.assertRaises(PermissionDeniedError):
            self.engine.load_encrypted_snapshot("data/snap.bin", role="VIEWER")

        # RL training denied
        with self.assertRaises(PermissionDeniedError):
            agent.train(episodes=5, role="VIEWER")

        # RL model persistence denied
        with self.assertRaises(PermissionDeniedError):
            agent.save_model("data/test_q.json", role="VIEWER")

        with self.assertRaises(PermissionDeniedError):
            agent.load_model("data/test_q.json", role="VIEWER")

        # What-if simulation denied
        with self.assertRaises(PermissionDeniedError):
            sim.run_counterfactual_simulation("AST-001", "ISOLATE_HOST", role="VIEWER")

        # Algorithm comparison execution denied
        with self.assertRaises(PermissionDeniedError):
            BaselinePathfinders.compare_algorithms(self.twin_state, role="VIEWER")

    def test_04_viewer_data_sanitization(self):
        """VIEWER view redacts IP, MAC, hostnames, and service details."""
        sanitized = self.engine.get_role_filtered_state("VIEWER")
        for asset in sanitized.get("assets", []):
            self.assertEqual(asset["ip_address"], "10.0.X.X (Redacted)")
            self.assertEqual(asset["mac_address"], "XX:XX:XX:XX:XX:XX (Redacted)")
            self.assertTrue(asset["hostname"].startswith("Monitored Host #"))

        for srv in sanitized.get("services", []):
            self.assertEqual(srv["ip_address"], "10.0.X.X (Redacted)")
            self.assertEqual(srv["version"], "[Version Redacted]")

        for vuln in sanitized.get("vulnerabilities", []):
            self.assertEqual(vuln["ip_address"], "10.0.X.X (Redacted)")

    def test_05_unauthorized_attempts_generate_audit_trail(self):
        """Unauthorized backend calls record an explicit DENIED audit log entry."""
        initial_count = len(AuditLogger.get_audit_logs("ADMIN"))

        with self.assertRaises(PermissionDeniedError):
            self.engine.reset_twin_state(role="VIEWER")

        logs = AuditLogger.get_audit_logs("ADMIN")
        self.assertGreater(len(logs), initial_count)
        last_log = logs[-1]
        self.assertEqual(last_log["role"], "VIEWER")
        self.assertEqual(last_log["status"], "DENIED")
        self.assertIn("RESET_STATE", last_log["action"])


if __name__ == "__main__":
    unittest.main()
