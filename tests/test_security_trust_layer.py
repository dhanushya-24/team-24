import os
import unittest
from backend.core import DigitalTwinEngine
from backend.security import (
    CryptoManager, CryptoError, IntegrityError,
    Pseudonymizer, RBACManager, PermissionDeniedError,
    AuditLogger, TopologyProtector, IsolationAuditor, ThreatModel
)
from backend.ai.attack_simulator import QAttackAgent, BaselinePathfinders, WhatIfCounterfactualSimulator

class TestSecurityTrustLayer(unittest.TestCase):
    """
    Automated Test Suite for CyberTwinAI Security & Trust Layer:
    - Encrypted Twin save/load (AES-256-GCM)
    - Wrong decryption key rejection
    - Modified/tampered payload integrity failure
    - Least-privilege RBAC enforcement (ADMIN, ANALYST, VIEWER)
    - VIEWER raw topology redaction
    - ANALYST security config restriction
    - ADMIN authorization validation
    - Append-only audit logging & secret sanitization
    - AI agent network isolation audit (zero socket/subprocess access)
    - Twin versioning history preservation
    - What-If counterfactual simulation functionality
    - BFS, Dijkstra, and Q-learning pathfinding functionality
    """

    def setUp(self):
        self.engine = DigitalTwinEngine()
        self.sample_key = "Test-Security-Key-32-Bytes-Long!!"

    def test_01_encrypted_twin_save_and_load(self):
        """1. Encrypted Twin can be saved and loaded cleanly."""
        test_file = "data/test_encrypted_twin.bin"
        saved = CryptoManager.save_encrypted_twin(self.engine.twin_state, test_file, self.sample_key)
        self.assertTrue(saved, "CryptoManager.save_encrypted_twin should return True")

        loaded_state = CryptoManager.load_encrypted_twin(test_file, self.sample_key)
        self.assertIsNotNone(loaded_state, "Loaded state must not be None")
        self.assertEqual(len(loaded_state["assets"]), len(self.engine.twin_state["assets"]))

        if os.path.exists(test_file):
            os.remove(test_file)

    def test_02_wrong_key_fails_decryption(self):
        """2. Decryption with wrong key fails explicitly."""
        test_file = "data/test_encrypted_key.bin"
        CryptoManager.save_encrypted_twin(self.engine.twin_state, test_file, self.sample_key)

        wrong_key = "Wrong-Key-That-Should-Fail-12345!"
        with self.assertRaises((IntegrityError, CryptoError)):
            CryptoManager.load_encrypted_twin(test_file, wrong_key)

        if os.path.exists(test_file):
            os.remove(test_file)

    def test_03_modified_twin_fails_integrity(self):
        """3. Modified/tampered Twin payload fails integrity verification."""
        test_file = "data/test_integrity_tamper.bin"
        CryptoManager.save_encrypted_twin(self.engine.twin_state, test_file, self.sample_key)

        with open(test_file, "rb") as f:
            data = bytearray(f.read())
        # Tamper byte near end of ciphertext payload
        data[-5] ^= 0xFF
        with open(test_file, "wb") as f:
            f.write(data)

        with self.assertRaises((IntegrityError, CryptoError)):
            CryptoManager.load_encrypted_twin(test_file, self.sample_key)

        if os.path.exists(test_file):
            os.remove(test_file)

    def test_04_rbac_blocks_unauthorized_operations(self):
        """4. RBAC blocks unauthorized operations for VIEWER role."""
        with self.assertRaises(PermissionDeniedError):
            RBACManager.check_permission("VIEWER", "IMPORT_SCAN")

    def test_05_viewer_cannot_access_detailed_topology(self):
        """5. VIEWER role cannot access raw unredacted IPs or MACs."""
        role_view = TopologyProtector.get_role_view(self.engine.twin_state, "VIEWER")
        for asset in role_view.get("assets", []):
            self.assertIn("Redacted", asset["ip_address"])
            self.assertIn("Redacted", asset["mac_address"])

    def test_06_analyst_cannot_change_security_config(self):
        """6. ANALYST role cannot modify security settings."""
        with self.assertRaises(PermissionDeniedError):
            RBACManager.check_permission("ANALYST", "MODIFY_SECURITY_CONFIG")

    def test_07_admin_authorized_operations(self):
        """7. ADMIN can perform all authorized security operations."""
        self.assertTrue(RBACManager.check_permission("ADMIN", "IMPORT_SCAN"))
        self.assertTrue(RBACManager.check_permission("ADMIN", "MODIFY_SECURITY_CONFIG"))
        self.assertTrue(RBACManager.check_permission("ADMIN", "DECRYPT_SECRETS"))

    def test_08_audit_events_generated(self):
        """8. Audit events are recorded in append-only log."""
        entry = AuditLogger.log_event("ADMIN", "TEST_SECURITY_ACTION", "SUCCESS", 1, "Test audit event logging")
        self.assertEqual(entry["action"], "TEST_SECURITY_ACTION")
        self.assertEqual(entry["status"], "SUCCESS")

    def test_09_sensitive_secrets_sanitized_in_audit(self):
        """9. Sensitive keys, passwords, or tokens do not appear in audit log text."""
        sanitized = AuditLogger.sanitize_text("User logged in with key=SECRET_KEY_12345 and password=SUPER_SECRET_PASS")
        self.assertNotIn("SECRET_KEY_12345", sanitized)
        self.assertNotIn("SUPER_SECRET_PASS", sanitized)
        self.assertIn("[REDACTED_SECRET]", sanitized)

    def test_10_ai_isolation_audit(self):
        """10. Q-learning agent has zero socket or subprocess network access."""
        report = IsolationAuditor.verify_ai_isolation()
        self.assertTrue(report["is_isolated"], "AI Agent code must pass static isolation audit with zero network calls")
        self.assertEqual(report["violations_found"], 0)

    def test_11_twin_versioning_preservation(self):
        """11. Existing Twin versioning and history work alongside security layer."""
        v_before = self.engine.twin_version
        self.engine.refresh_digital_twin()
        self.assertGreater(self.engine.twin_version, v_before)
        self.assertGreater(len(self.engine.twin_history), 0)

    def test_12_what_if_simulation_functionality(self):
        """12. Existing What-If simulation works with dynamic counterfactuals."""
        self.engine.import_nmap_scan_xml()
        simulator = WhatIfCounterfactualSimulator(self.engine)
        res = simulator.run_counterfactual_simulation("AST-19216856101", "PATCH_VULNERABILITY", "CVE-2011-2523")
        self.assertIsNotNone(res)
        self.assertIn("risk_reduction", res)

    def test_13_baseline_pathfinders_and_q_learning(self):
        """13. Existing BFS, Dijkstra, and Q-learning pathfinding work cleanly."""
        self.engine.import_nmap_scan_xml()
        comp = BaselinePathfinders.compare_algorithms(self.engine.twin_state)
        self.assertEqual(len(comp), 3)

if __name__ == "__main__":
    unittest.main()
