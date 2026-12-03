import os
import unittest
from backend.core import DigitalTwinEngine
from backend.security import CryptoManager, CryptoError, IntegrityError, AuditLogger, IsolationAuditor
from backend.ai.evaluation import QLearningEvaluator
from backend.ai.benchmark import PathfindingBenchmark
from backend.ai.scenario_evaluator import ScenarioEvaluator
from backend.ai.scalability import ScalabilityBenchmark

class TestExperimentsAndSecurity(unittest.TestCase):
    """
    Automated Test Suite for CyberTwinAI Validation & Experimental Evaluation:
    - Encryption key management & production/dev security modes
    - Payload tampering & HMAC/GCM integrity enforcement
    - Audit log secret sanitization
    - Q-learning reproducible random seed & training vs greedy evaluation
    - BFS vs Dijkstra vs Q-learning fair benchmark comparison
    - What-If quantitative evaluation metrics
    - Self-updating version delta detection (scan_v1 vs scan_v2)
    - Synthetic scalability benchmarking
    - AST static code security isolation
    """

    def setUp(self):
        self.engine = DigitalTwinEngine()
        self.orig_env = os.environ.get("CYBERTWIN_ENV")
        self.orig_key = os.environ.get("CYBERTWIN_MASTER_KEY")

    def tearDown(self):
        if self.orig_env is not None:
            os.environ["CYBERTWIN_ENV"] = self.orig_env
        elif "CYBERTWIN_ENV" in os.environ:
            del os.environ["CYBERTWIN_ENV"]

        if self.orig_key is not None:
            os.environ["CYBERTWIN_MASTER_KEY"] = self.orig_key
        elif "CYBERTWIN_MASTER_KEY" in os.environ:
            del os.environ["CYBERTWIN_MASTER_KEY"]

    def test_14_missing_production_key_rejected(self):
        """14. Missing master key in production mode raises CryptoError."""
        os.environ["CYBERTWIN_ENV"] = "production"
        if "CYBERTWIN_MASTER_KEY" in os.environ:
            del os.environ["CYBERTWIN_MASTER_KEY"]

        with self.assertRaises(CryptoError):
            CryptoManager.get_master_key()

    def test_15_valid_production_key_encryption(self):
        """15. Valid production key encrypts and decrypts state correctly."""
        os.environ["CYBERTWIN_ENV"] = "production"
        os.environ["CYBERTWIN_MASTER_KEY"] = "My-Strict-Production-Secret-Key-2026!"

        payload = CryptoManager.encrypt_twin_data(self.engine.twin_state)
        self.assertIsNotNone(payload)
        decrypted = CryptoManager.decrypt_twin_data(payload)
        self.assertEqual(len(decrypted["assets"]), len(self.engine.twin_state["assets"]))

    def test_16_dev_mode_key_fallback(self):
        """16. Development mode allows demo key when master key is absent."""
        os.environ["CYBERTWIN_ENV"] = "development"
        if "CYBERTWIN_MASTER_KEY" in os.environ:
            del os.environ["CYBERTWIN_MASTER_KEY"]

        key = CryptoManager.get_master_key()
        self.assertEqual(len(key), 32)

    def test_17_qlearning_reproducible_evaluation(self):
        """17. Q-learning experiment with random seed yields reproducible evaluation metrics."""
        res1 = QLearningEvaluator.run_experiment(self.engine.twin_state, episodes=20, random_seed=42)
        res2 = QLearningEvaluator.run_experiment(self.engine.twin_state, episodes=20, random_seed=42)

        self.assertEqual(res1["random_seed"], 42)
        self.assertEqual(res1["hyperparameters"]["episodes"], 20)
        self.assertEqual(res1["training_metrics"]["training_success_rate"], res2["training_metrics"]["training_success_rate"])

    def test_18_algorithm_comparison_benchmark(self):
        """18. Algorithm benchmark compares BFS, Dijkstra, and Q-learning on same scenario."""
        bench = PathfindingBenchmark.run_benchmark(self.engine.twin_state, episodes=20)
        self.assertIn("benchmark_algorithms", bench)
        self.assertEqual(len(bench["benchmark_algorithms"]), 3)

        names = [a["algorithm"] for a in bench["benchmark_algorithms"]]
        self.assertTrue(any("BFS" in n for n in names))
        self.assertTrue(any("Dijkstra" in n for n in names))
        self.assertTrue(any("Q-Learning" in n for n in names))

    def test_19_what_if_quantitative_metrics(self):
        """19. What-If evaluation computes quantitative risk reduction and broken paths."""
        scen_res = ScenarioEvaluator.run_all_scenarios_experiment()
        self.assertGreater(len(scen_res), 0)
        first_scen = next(iter(scen_res.values()))
        self.assertIn("what_if_evaluations", first_scen)

    def test_20_version_delta_detection(self):
        """20. Self-updating Digital Twin detects changes between scan_v1.xml and scan_v2.xml."""
        temp_file = "data/test_delta_temp.json"
        if os.path.exists(temp_file):
            os.remove(temp_file)

        engine_v = DigitalTwinEngine(data_filepath=temp_file)
        engine_v.import_nmap_scan_xml("data/scan_v1.xml")
        v1_count = len(engine_v.twin_state["assets"])

        engine_v.import_nmap_scan_xml("data/scan_v2.xml")
        v2_count = len(engine_v.twin_state["assets"])

        self.assertGreater(v2_count, v1_count, "Importing scan_v2.xml should add newly discovered host 192.168.56.102")
        self.assertGreater(len(engine_v.detected_changes), 0, "Detected changes should log newly added asset and open port")

        if os.path.exists(temp_file):
            os.remove(temp_file)

    def test_21_synthetic_scalability_benchmark(self):
        """21. Synthetic scalability benchmark generates and measures network sizes."""
        synth_state = ScalabilityBenchmark.generate_synthetic_twin_state(size=10)
        self.assertEqual(len(synth_state["assets"]), 10)

        results = ScalabilityBenchmark.run_benchmark()
        self.assertEqual(len(results), 5)
        self.assertEqual(results[0]["asset_count"], 10)
        self.assertEqual(results[-1]["asset_count"], 250)

    def test_22_ai_static_code_isolation(self):
        """22. AST static code analysis confirms QAttackAgent makes 0 socket/network calls."""
        report = IsolationAuditor.verify_ai_isolation()
        self.assertTrue(report["is_isolated"])
        self.assertEqual(report["violations_found"], 0)

if __name__ == "__main__":
    unittest.main()
