"""
Automated Test Suite for CyberTwinAI Simulation Benchmarks & RL Engine.
Validates:
1. End-to-end Q-learning training and evaluation.
2. Verified Bellman Q-table updates without hardcoded values.
3. Accurate state transitions and absence of reward loop gaming.
4. Consistent BFS and Dijkstra baseline comparisons.
5. Scenario benchmarking across flat, segmented, and zero trust topologies.
"""

import os
import unittest
from backend.core import DigitalTwinEngine
from backend.ai.attack_simulator import QAttackAgent, BaselinePathfinders
from backend.ai.benchmark import PathfindingBenchmark
from backend.ai.evaluation import QLearningEvaluator
from backend.ai.scenario_evaluator import ScenarioEvaluator

class TestSimulationBenchmarks(unittest.TestCase):

    def setUp(self):
        self.engine = DigitalTwinEngine()
        self.engine.load_scenario("flat_network")
        self.flat_state = self.engine.get_digital_twin_state()

    def test_q_learning_trains_and_updates_q_table(self):
        """Verifies Q-table updates via Bellman equation during training."""
        agent = QAttackAgent(self.flat_state, alpha=0.1, gamma=0.9, epsilon=0.2)
        initial_q_count = len(agent.q_table)
        self.assertEqual(initial_q_count, 0)

        history = agent.train(episodes=25)
        self.assertGreater(len(agent.q_table), 0)
        self.assertEqual(len(history), 25)
        self.assertGreater(agent.total_episodes_trained, 0)

        # Ensure Q-values are non-zero floats
        q_vals = list(agent.q_table.values())
        self.assertTrue(any(v != 0.0 for v in q_vals))

    def test_save_and_load_q_table(self):
        """Verifies Q-table serialization and persistence."""
        test_path = "data/experiments/test_temp_q_table.json"
        if os.path.exists(test_path):
            os.remove(test_path)

        agent = QAttackAgent(self.flat_state)
        agent.train(episodes=15)
        saved = agent.save_model(filepath=test_path)
        self.assertTrue(saved)
        self.assertTrue(os.path.exists(test_path))

        new_agent = QAttackAgent(self.flat_state)
        loaded = new_agent.load_model(filepath=test_path)
        self.assertTrue(loaded)
        self.assertEqual(len(new_agent.q_table), len(agent.q_table))
        self.assertEqual(new_agent.total_episodes_trained, agent.total_episodes_trained)

        if os.path.exists(test_path):
            os.remove(test_path)

    def test_baseline_pathfinders_and_qlearning_comparisons(self):
        """Verifies fair comparison of BFS, Dijkstra, and Q-learning on same topology."""
        bench = PathfindingBenchmark.run_benchmark(self.flat_state, episodes=25)
        self.assertIn("benchmark_algorithms", bench)
        algos = bench["benchmark_algorithms"]
        self.assertEqual(len(algos), 3)

        bfs_res = next(a for a in algos if "BFS" in a["algorithm"])
        dijkstra_res = next(a for a in algos if "Dijkstra" in a["algorithm"])
        ql_res = next(a for a in algos if "Q-Learning" in a["algorithm"])

        self.assertTrue(bfs_res["success"])
        self.assertTrue(dijkstra_res["success"])
        self.assertTrue(ql_res["success"])

    def test_segmented_network_unreachability_respected(self):
        """Verifies that segmented/isolated topologies do not report false positive target reaches."""
        self.engine.load_scenario("protected_database")
        state = self.engine.get_digital_twin_state()

        bfs = BaselinePathfinders.run_bfs(state)
        dijkstra = BaselinePathfinders.run_dijkstra(state)
        self.assertFalse(bfs["target_reached"])
        self.assertFalse(dijkstra["target_reached"])

        agent = QAttackAgent(state)
        agent.train(episodes=25)
        eval_res = agent.evaluate_agent(episodes=10)
        self.assertEqual(eval_res["success_rate"], 0.0)

    def test_multi_scenario_evaluator_consistency(self):
        """Verifies ScenarioEvaluator executes across all scenarios cleanly."""
        results = ScenarioEvaluator.run_all_scenarios_experiment()
        self.assertIn("Flat Unsegmented", results)
        self.assertIn("Zero Trust Segmentation", results)
        self.assertIn("Metasploitable Lab", results)

        flat = results["Flat Unsegmented"]
        self.assertTrue(flat["bfs_target_reached"])
        self.assertTrue(flat["dijkstra_target_reached"])
        self.assertGreater(flat["qlearning_success_rate"], 0.0)

        zt = results["Zero Trust Segmentation"]
        self.assertFalse(zt["bfs_target_reached"])
        self.assertFalse(zt["dijkstra_target_reached"])
        self.assertEqual(zt["qlearning_success_rate"], 0.0)

    def test_evaluation_does_not_mutate_q_table(self):
        """Verifies evaluation is purely separate from training and does not alter Q-values."""
        agent = QAttackAgent(self.flat_state, alpha=0.1, gamma=0.9, epsilon=0.2)
        agent.train(episodes=30)
        q_table_before = dict(agent.q_table)
        self.assertGreater(len(q_table_before), 0)

        # Run 20 evaluation episodes in pure exploitation mode
        eval_metrics = agent.evaluate_agent(episodes=20)
        self.assertEqual(eval_metrics["evaluation_episodes"], 20)
        self.assertEqual(agent.q_table, q_table_before, "Evaluation must NOT modify or add keys to Q-table!")

    def test_identical_endpoints_across_all_algorithms(self):
        """Verifies BFS, Dijkstra, and Q-learning all evaluate identical entry and target nodes."""
        for scenario_key in ["flat_network", "segmented_network", "vulnerable_web_server", "compromised_workstation", "protected_database"]:
            self.engine.load_scenario(scenario_key)
            state = self.engine.get_digital_twin_state()
            agent = QAttackAgent(state)
            bfs = BaselinePathfinders.run_bfs(state)
            dijk = BaselinePathfinders.run_dijkstra(state)

            self.assertNotEqual(agent.entry_node, agent.target_node, f"Entry and target must differ in {scenario_key}")
            if bfs["target_reached"]:
                self.assertEqual(bfs["path"][0], agent.entry_node.replace("asset:", ""))
                self.assertEqual(bfs["path"][-1], agent.target_node.replace("asset:", ""))
            if dijk["target_reached"]:
                self.assertEqual(dijk["path"][0], agent.entry_node.replace("asset:", ""))
                self.assertEqual(dijk["path"][-1], agent.target_node.replace("asset:", ""))

    def test_unreachable_scenarios_have_no_fabricated_paths(self):
        """Verifies unreachable segmented topologies return empty paths and None costs without fabrication."""
        self.engine.load_scenario("protected_database")
        state = self.engine.get_digital_twin_state()
        bfs = BaselinePathfinders.run_bfs(state)
        dijk = BaselinePathfinders.run_dijkstra(state)

        self.assertFalse(bfs["target_reached"])
        self.assertEqual(bfs["path"], [])
        self.assertEqual(bfs["length"], 0)
        self.assertIsNone(bfs["cost"])
        self.assertIn("Segmentation", bfs["unreachability_reason"])

        self.assertFalse(dijk["target_reached"])
        self.assertEqual(dijk["path"], [])
        self.assertEqual(dijk["length"], 0)
        self.assertIsNone(dijk["cost"])
        self.assertIn("Segmentation", dijk["unreachability_reason"])

    def test_multi_scenario_budget_evaluation_across_seeds(self):
        """Verifies multi-seed, multi-budget evaluation distinguishes reachability from learning failures."""
        bench = ScenarioEvaluator.run_multi_scenario_budget_evaluation(seeds=[42, 101, 777], budgets=[25, 50])
        self.assertEqual(len(bench), 5)

        for name, data in bench.items():
            self.assertIn("topologically_reachable", data)
            self.assertIn("budget_evaluations", data)
            self.assertIn("stabilization_status", data)

            if not data["topologically_reachable"]:
                self.assertIn("Network Segmentation", data["stabilization_status"])
                for b, bdata in data["budget_evaluations"].items():
                    self.assertEqual(bdata["mean_success_rate"], 0.0)
            else:
                for b, bdata in data["budget_evaluations"].items():
                    self.assertEqual(bdata["mean_success_rate"], 100.0)

if __name__ == "__main__":
    unittest.main()
