import os
import unittest
from backend.core import DigitalTwinEngine, ReachabilityModel
from backend.nmap_parser import NmapXMLParser
from backend.knowledge_graph import DigitalTwinKnowledgeGraph
from backend.ai.attack_simulator import (
    QAttackAgent, AttackPathAnalyzer, DefensiveDecisionEngine,
    WhatIfCounterfactualSimulator, BaselinePathfinders
)
from backend.security import CryptoManager, IsolationAuditor, RBACManager, AuditLogger

class TestDataFlowAndValidation(unittest.TestCase):
    """
    Automated Test Suite for CyberTwinAI Data Flow, Input Processing, and Validation:
    - Mode A (Demo Mode) vs. Mode B (Imported Scan Mode) separation
    - Fixture A (ports 21, 22, 80) to Fixture B (ports 22, 80, 443) Replacement Mode workflow
    - Malformed XML error handling
    - Single source of truth & graph/risk/attack path synchronization
    - What-If simulation state isolation (zero main twin state mutation)
    - Idempotent demo events & refresh non-mutation
    - Security layer preservation (AES-256-GCM, RBAC, Audit, AST Isolation)
    """

    def setUp(self):
        self.temp_db = "data/test_data_flow_temp.json"
        if os.path.exists(self.temp_db):
            os.remove(self.temp_db)
        self.engine = DigitalTwinEngine(data_filepath=self.temp_db)

    def tearDown(self):
        if os.path.exists(self.temp_db):
            os.remove(self.temp_db)

    def test_01_xml_parsing_and_malformed_input(self):
        """1. Verifies parsing of valid XML and clean error capture on malformed XML."""
        # Non-existent file returns False and sets error
        res = self.engine.import_nmap_scan_xml("data/non_existent_file.xml")
        self.assertFalse(res)
        self.assertIn("File Not Found", self.engine.last_error)

        # Create temporary malformed XML file
        malformed_path = "data/test_malformed.xml"
        with open(malformed_path, "w", encoding="utf-8") as f:
            f.write("<nmaprun><host><status state='up'/><address addr='192.168.1.1'/><ports>") # Unclosed tags

        res_malformed = self.engine.import_nmap_scan_xml(malformed_path)
        self.assertFalse(res_malformed)
        self.assertIsNotNone(self.engine.last_error)

        if os.path.exists(malformed_path):
            os.remove(malformed_path)

    def test_02_mode_a_and_mode_b_separation(self):
        """2. Verifies distinct Mode A (Demo Mode) and Mode B (Imported Scan Mode) properties."""
        self.engine.load_demo_mode()
        self.assertEqual(self.engine.active_mode, "DEMO_MODE")
        self.assertEqual(self.engine.active_source, "data/demo_data.json")

        self.engine.import_nmap_scan_xml("data/fixture_a.xml", replace_mode=True)
        self.assertEqual(self.engine.active_mode, "IMPORTED_SCAN_MODE")
        self.assertEqual(self.engine.active_source, "data/fixture_a.xml")
        self.assertEqual(self.engine.import_mode_option, "REPLACE")

    def test_03_replacement_vs_merge_import_semantics(self):
        """3. Verifies Replacement Mode clears previous assets while Merge Mode combines them."""
        # Load Demo Mode baseline (3 assets)
        self.engine.load_demo_mode()
        demo_count = len(self.engine.twin_state["assets"])

        # Replacement import of Fixture A (1 host: 192.168.56.101)
        self.engine.import_nmap_scan_xml("data/fixture_a.xml", replace_mode=True)
        replace_count = len(self.engine.twin_state["assets"])
        self.assertEqual(replace_count, 1, "Replacement Mode must contain strictly imported host 192.168.56.101")
        self.assertEqual(self.engine.twin_state["assets"][0]["ip_address"], "192.168.56.101")

        # Merge import of demo data
        self.engine.load_demo_mode()
        self.engine.import_nmap_scan_xml("data/fixture_a.xml", replace_mode=False)
        merge_count = len(self.engine.twin_state["assets"])
        self.assertGreater(merge_count, replace_count, "Merge Mode must combine imported scan with existing assets")

    def test_04_fixture_a_to_fixture_b_end_to_end(self):
        """4. End-to-End Validation: Import Fixture A -> Record state -> Import Fixture B -> Verify delta."""
        # Step 1: Import Fixture A (ports 21, 22, 80)
        res_a = self.engine.import_nmap_scan_xml("data/fixture_a.xml", replace_mode=True)
        self.assertTrue(res_a)
        v1_version = self.engine.twin_version

        assets_a = self.engine.twin_state["assets"]
        self.assertEqual(len(assets_a), 1)
        ports_a = [p["port"] for p in self.engine.twin_state["services"]]
        self.assertIn(21, ports_a)
        self.assertIn(22, ports_a)
        self.assertIn(80, ports_a)
        self.assertNotIn(443, ports_a)

        # Step 2: Import Fixture B (ports 22, 80, 443 - port 21 closed)
        res_b = self.engine.import_nmap_scan_xml("data/fixture_b.xml", replace_mode=True)
        self.assertTrue(res_b)
        v2_version = self.engine.twin_version

        self.assertGreater(v2_version, v1_version, "Twin version must increment upon importing Fixture B")
        assets_b = self.engine.twin_state["assets"]
        self.assertEqual(len(assets_b), 1)
        ports_b = [p["port"] for p in self.engine.twin_state["services"]]

        self.assertIn(443, ports_b, "Port 443 must appear in Fixture B state")
        self.assertIn(22, ports_b)
        self.assertIn(80, ports_b)
        self.assertNotIn(21, ports_b, "Port 21 must no longer be open in Fixture B replacement state")

        # Step 3: Delta detection validation
        changes = self.engine.detected_changes
        self.assertGreater(len(changes), 0)
        change_msgs = [c["message"] for c in changes]
        self.assertTrue(any("443" in m for m in change_msgs), "Delta detection should log newly opened port 443")
        self.assertTrue(any("21" in m for m in change_msgs), "Delta detection should log closed port 21")

    def test_05_graph_and_analysis_synchronization(self):
        """5. Verifies Knowledge Graph, Risk Scores, and Attack Paths recompute when twin state changes."""
        self.engine.import_nmap_scan_xml("data/fixture_a.xml", replace_mode=True)
        kg_a = DigitalTwinKnowledgeGraph(self.engine.twin_state)
        graph_a = kg_a.get_graph()
        risk_a = self.engine.twin_state["assets"][0]["risk_score"]

        # Port 21 is vsftpd 2.3.4 (CVSS 9.8) -> High Risk
        self.assertGreater(risk_a, 40.0)

        # Import Fixture B (Port 21 vsftpd removed -> lower vulnerability density)
        self.engine.import_nmap_scan_xml("data/fixture_b.xml", replace_mode=True)
        kg_b = DigitalTwinKnowledgeGraph(self.engine.twin_state)
        graph_b = kg_b.get_graph()
        risk_b = self.engine.twin_state["assets"][0]["risk_score"]

        self.assertNotEqual(graph_a.number_of_edges(), graph_b.number_of_edges())
        self.assertLess(risk_b, risk_a, "Risk score should decrease when vsftpd 2.3.4 backdoor is no longer present")

    def test_06_what_if_isolation_and_non_mutation(self):
        """6. Verifies What-If counterfactual simulation operates on isolated copy without mutating main Twin."""
        self.engine.import_nmap_scan_xml("data/fixture_a.xml", replace_mode=True)
        v_orig = self.engine.twin_version
        risk_orig = self.engine.twin_state["assets"][0]["risk_score"]

        simulator = WhatIfCounterfactualSimulator(self.engine)
        res = simulator.run_counterfactual_simulation("AST-19216856101", "CLOSE_PORT", 21)

        self.assertIsNotNone(res)
        self.assertEqual(self.engine.twin_version, v_orig, "What-If simulation must not increment main twin version")
        self.assertEqual(self.engine.twin_state["assets"][0]["risk_score"], risk_orig, "Main twin risk score must remain unmutated")

    def test_07_no_duplicate_demo_events_on_refresh(self):
        """7. Verifies dashboard refresh does not mutate state or add duplicate assets."""
        self.engine.load_demo_mode()
        count_init = len(self.engine.twin_state["assets"])

        # Multiple refreshes do not add assets
        self.engine.refresh_digital_twin()
        self.engine.refresh_digital_twin()
        count_after = len(self.engine.twin_state["assets"])
        self.assertEqual(count_init, count_after)

        # Simulate demo event once
        self.engine.simulate_demo_event()
        count_event = len(self.engine.twin_state["assets"])
        self.assertEqual(count_event, count_init + 1)

        # Repeated click on simulate_demo_event toggles status idempotently without duplicate host creation
        self.engine.simulate_demo_event()
        count_repeat = len(self.engine.twin_state["assets"])
        self.assertEqual(count_repeat, count_event)

    def test_08_security_layer_preservation(self):
        """8. Verifies AES-256-GCM encryption, RBAC permissions, audit logging, and AST isolation pass."""
        test_file = "data/test_df_encrypted.bin"
        saved = CryptoManager.save_encrypted_twin(self.engine.twin_state, test_file)
        self.assertTrue(saved)
        loaded = CryptoManager.load_encrypted_twin(test_file)
        self.assertIsNotNone(loaded)
        if os.path.exists(test_file):
            os.remove(test_file)

        # RBAC
        self.assertTrue(RBACManager.check_permission("ADMIN", "IMPORT_SCAN"))

        # Audit Logger
        log_entry = AuditLogger.log_event("ADMIN", "DATA_FLOW_TEST", "SUCCESS", 1, "Testing data flow audit log")
        self.assertEqual(log_entry["action"], "DATA_FLOW_TEST")

        # AST Isolation
        report = IsolationAuditor.verify_ai_isolation()
        self.assertTrue(report["is_isolated"])

    def test_09_multi_source_ingestion_and_sqlite_persistence(self):
        """9. Verifies multi-source ingestion (vuln, config, cloud) and SQLite persistent datastore recovery."""
        # 1. Vulnerability Scan Ingestion
        res_v = self.engine.ingest_multi_source_data("vulnerability_scan", "data/samples/sample_vuln_scan.json", replace_mode=False)
        self.assertTrue(res_v)
        vuln_cves = [v["cve_id"] for v in self.engine.twin_state["vulnerabilities"]]
        self.assertIn("CVE-2024-21626", vuln_cves)

        # 2. Cloud Inventory Ingestion
        res_c = self.engine.ingest_multi_source_data("cloud_inventory", "data/samples/sample_cloud_inventory.json", replace_mode=False)
        self.assertTrue(res_c)
        cloud_assets = [a for a in self.engine.twin_state["assets"] if "CLOUD" in a["asset_id"]]
        self.assertGreater(len(cloud_assets), 0)

        # 3. SQLite Database Reconstruction Test
        # Re-load twin state directly from SQLite
        reloaded_state = self.engine.sqlite_manager.load_twin_state()
        self.assertIsNotNone(reloaded_state)
        self.assertEqual(len(reloaded_state["assets"]), len(self.engine.twin_state["assets"]))

if __name__ == "__main__":
    unittest.main()
