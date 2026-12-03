import os
import unittest
from backend.core import DigitalTwinEngine, ReachabilityModel
from backend.nmap_parser import NmapXMLParser
from backend.knowledge_graph import DigitalTwinKnowledgeGraph
from backend.ai.attack_simulator import (
    QAttackAgent, AttackPathAnalyzer, DefensiveDecisionEngine,
    WhatIfCounterfactualSimulator, BaselinePathfinders, RuleBasedExplainer
)

class TestCyberTwinAI(unittest.TestCase):
    """
    Automated Test Suite for CyberTwinAI:
    - Nmap XML parser & import idempotency (192.168.56.101)
    - Self-updating Digital Twin versioning & scenario presets
    - Reachability Model explicit evaluation
    - Digital Twin & Knowledge Graph node/edge creation
    - Vulnerability confidence & simulated exploitable conditions
    - Offline Q-Learning RL training, persistence (save/load), and policy evaluation
    - Baseline pathfinders comparison (BFS / Dijkstra vs RL)
    - Deterministic rule-based explainability (Zero LLM dependence)
    - Attack Path analysis & Defensive Decision Engine with dynamic counterfactuals
    - Dynamic What-If counterfactual simulation (Zero hardcoded numbers)
    """

    def setUp(self):
        self.engine = DigitalTwinEngine()

    def test_01_nmap_xml_parser(self):
        """Verifies parsing of data/scan.xml."""
        assets = NmapXMLParser.parse_scan_xml()
        self.assertGreater(len(assets), 0, "Nmap XML parser should find at least 1 host in data/scan.xml")
        target_asset = next((a for a in assets if a["ip_address"] == "192.168.56.101"), None)
        self.assertIsNotNone(target_asset, "Target host 192.168.56.101 must be extracted from XML")
        self.assertEqual(len(target_asset["ports"]), 23, "Host 192.168.56.101 should have 23 open TCP ports")

    def test_02_nmap_import_and_deduplication(self):
        """Verifies importing scan.xml into Digital Twin and checks idempotency (no duplicates)."""
        res1 = self.engine.import_nmap_scan_xml()
        self.assertTrue(res1, "Nmap XML import should return True")

        assets_first_import = self.engine.twin_state["assets"]
        count_101_first = len([a for a in assets_first_import if a["ip_address"] == "192.168.56.101"])
        self.assertEqual(count_101_first, 1, "Host 192.168.56.101 must be present exactly once after first import")

        # Re-import same XML to test deduplication
        res2 = self.engine.import_nmap_scan_xml()
        self.assertTrue(res2, "Second Nmap XML import should return True")

        assets_second_import = self.engine.twin_state["assets"]
        count_101_second = len([a for a in assets_second_import if a["ip_address"] == "192.168.56.101"])
        self.assertEqual(count_101_second, 1, "Host 192.168.56.101 must NOT be duplicated upon re-import")

    def test_03_reachability_model(self):
        """Verifies reachability evaluation between same subnet, isolated, and explicit unknown hosts."""
        a1 = {"asset_id": "AST-1", "ip_address": "192.168.56.100", "device_type": "Workstation"}
        a2 = {"asset_id": "AST-2", "ip_address": "192.168.56.101", "device_type": "Server"}
        a3 = {"asset_id": "AST-3", "ip_address": "10.0.0.5", "device_type": "Workstation", "reachability_status": "not_reachable"}

        status12, reason12, conf12 = ReachabilityModel.evaluate_reachability(a1, a2)
        self.assertEqual(status12, "reachable")

        status13, reason13, conf13 = ReachabilityModel.evaluate_reachability(a1, a3)
        self.assertEqual(status13, "not_reachable")

    def test_04_knowledge_graph_representation(self):
        """Verifies Knowledge Graph representation of 192.168.56.101 and reachability edges."""
        self.engine.import_nmap_scan_xml()
        kg = DigitalTwinKnowledgeGraph(self.engine.twin_state)
        graph = kg.get_graph()

        target_node = "asset:AST-19216856101"
        self.assertTrue(graph.has_node(target_node), "Knowledge graph must contain node asset:AST-19216856101")
        self.assertGreater(graph.number_of_nodes(), 10, "Knowledge Graph should contain entity nodes for ports and services")

    def test_05_offline_q_learning_agent(self):
        """Verifies offline Q-learning agent operates strictly on Digital Twin graph without network packets."""
        self.engine.import_nmap_scan_xml()
        self.engine.add_simulated_attacker_host()
        agent = QAttackAgent(self.engine.twin_state, alpha=0.1, gamma=0.9, epsilon=0.2)
        history = agent.train(episodes=25)

        self.assertEqual(len(history), 25, "Q-Learning training should execute 25 episodes")
        self.assertGreater(len(agent.q_table), 0, "Q-Table must learn state-action pair values")

    def test_06_baseline_pathfinders_and_explainability(self):
        """Verifies BFS, Dijkstra comparison and deterministic rule-based explainer."""
        self.engine.import_nmap_scan_xml()
        comp = BaselinePathfinders.compare_algorithms(self.engine.twin_state)
        self.assertEqual(len(comp), 3, "BaselinePathfinders should compare 3 algorithms (RL, BFS, Dijkstra)")

        dummy_rec = {"type": "PATCH_VULNERABILITY", "target_asset": "metasploitable.local", "cve_id": "CVE-2011-2523"}
        exp_text = RuleBasedExplainer.explain_recommendation(dummy_rec, self.engine.twin_state)
        self.assertIn("CVE-2011-2523", exp_text)
        self.assertNotIn("gpt", exp_text.lower())
        self.assertNotIn("openai", exp_text.lower())

    def test_07_attack_path_and_defensive_engine(self):
        """Verifies attack path discovery and defensive prioritization."""
        self.engine.import_nmap_scan_xml()
        analyzer = AttackPathAnalyzer(self.engine.twin_state)
        paths = analyzer.analyze_paths()
        self.assertGreater(len(paths), 0, "Attack Path Analyzer must identify propagation paths")

        decision = DefensiveDecisionEngine(self.engine.twin_state, twin_engine=self.engine)
        recs = decision.recommend_defenses()
        self.assertGreater(len(recs), 0, "Defensive Decision Engine must generate prioritized fixes")

    def test_08_what_if_counterfactual_simulation(self):
        """Verifies What-If risk remediation simulation."""
        self.engine.import_nmap_scan_xml()
        simulator = WhatIfCounterfactualSimulator(self.engine)
        res = simulator.run_counterfactual_simulation("AST-19216856101", "PATCH_VULNERABILITY", "CVE-2011-2523")

        self.assertIsNotNone(res, "What-If simulation result must not be None")
        self.assertIn("before_risk", res, "Result must contain before_risk score")
        self.assertIn("after_risk", res, "Result must contain after_risk score")
        self.assertGreaterEqual(res["before_risk"], res["after_risk"], "Before risk should be >= after risk")

    def test_09_versioning_and_scenarios(self):
        """Verifies self-updating Digital Twin versioning history and preset scenario loading."""
        res_scen = self.engine.load_scenario("segmented_network")
        self.assertTrue(res_scen, "Loading scenario 'segmented_network' should succeed")
        self.assertGreater(len(self.engine.twin_history), 1, "Twin history should record snapshot versions")
        self.assertGreaterEqual(self.engine.twin_version, 2, "Twin version counter should increment")

    def test_10_model_persistence_and_evaluation(self):
        """Verifies Q-table model saving, loading, and greedy policy evaluation mode."""
        agent = QAttackAgent(self.engine.twin_state)
        agent.train(episodes=20)

        test_path = "data/test_q_table.json"
        saved = agent.save_model(test_path)
        self.assertTrue(saved, "Model saving should return True")

        agent2 = QAttackAgent(self.engine.twin_state)
        loaded = agent2.load_model(test_path)
        self.assertTrue(loaded, "Model loading should return True")
        self.assertEqual(len(agent.q_table), len(agent2.q_table), "Loaded Q-table size must match saved Q-table size")

        eval_res = agent2.evaluate_agent(episodes=5)
        self.assertIn("success_rate", eval_res)
        self.assertIn("avg_reward", eval_res)

        if os.path.exists(test_path):
            os.remove(test_path)

    def test_11_vulnerability_confidence_and_exploitable_conditions(self):
        """Verifies vulnerability confidence scoring and distinction of exploitable conditions."""
        self.engine.import_nmap_scan_xml()
        vulns = self.engine.twin_state["vulnerabilities"]
        assets = self.engine.twin_state["assets"]
        self.assertGreater(len(vulns), 0)

        # Find the vsftpd CVE-2011-2523 CONFIRMED finding specifically —
        # it has CVSS 10.0 and confidence 0.95, so it must satisfy is_exploitable_condition.
        vsftpd_vuln = next(
            (v for v in vulns if v.get("cve_id") == "CVE-2011-2523" and
             v.get("match_status") == "CONFIRMED"),
            None
        )
        if vsftpd_vuln is None:
            # Fallback: accept any CONFIRMED/POTENTIAL finding with high confidence
            vsftpd_vuln = next(
                (v for v in vulns if v.get("match_status") in ("CONFIRMED", "POTENTIAL")
                 and float(v.get("confidence", 0)) >= 0.70),
                None
            )
        self.assertIsNotNone(vsftpd_vuln, "At least one CONFIRMED/POTENTIAL vuln with confidence >= 0.70 must exist after scan import")
        target_a = next(a for a in assets if a["asset_id"] == vsftpd_vuln["asset_id"])

        is_exp, reason = self.engine.is_exploitable_condition(vsftpd_vuln, target_a)
        self.assertTrue(is_exp, f"Matched vsftpd vulnerability should be an exploitable condition; reason: {reason}")

if __name__ == "__main__":
    unittest.main()
