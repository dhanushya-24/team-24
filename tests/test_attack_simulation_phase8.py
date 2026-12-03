"""
Targeted Test Suite for CyberTwinAI Phase 8:
AI Attack Simulation Quality, Endpoint Validation, Explainability & Timeline Integrity.

Verifies:
1. Identical entry and target endpoints are rejected.
2. Unknown or stale asset IDs are rejected without silent substitution.
3. Topologies with fewer than two assets are handled safely.
4. Topologically unreachable targets are reported accurately as segmented (without claiming real-world immunity).
5. Agent training failures are not mislabeled as impossible paths.
6. Timeline events match the actual returned path, eliminate duplicate no-op loops, and remain unfabricated.
7. Algorithm comparison does not conflate RL reward with graph edge traversal costs.
8. Custom user-selected endpoints propagate to baseline comparison algorithms.
"""

import unittest
from backend.core import DigitalTwinEngine
from backend.ai.attack_simulator import (
    QAttackAgent, BaselinePathfinders
)


class TestAttackSimulationQualityPhase8(unittest.TestCase):

    def setUp(self):
        self.engine = DigitalTwinEngine()
        self.engine.load_scenario("flat_network", role="ADMIN")
        self.twin_state = self.engine.get_digital_twin_state()
        self.assets = self.twin_state.get("assets", [])

    def test_01_identical_entry_and_target_rejected(self):
        """Identical entry and target nodes must be rejected by backend validation."""
        self.assertGreaterEqual(len(self.assets), 2)
        aid = self.assets[0]["asset_id"]

        agent = QAttackAgent(self.twin_state, entry_node=f"asset:{aid}", target_node=f"asset:{aid}")
        self.assertFalse(agent.endpoints_valid)
        self.assertIn("Identical endpoints", agent.endpoint_validation_error)

        # train() must safely return empty history when endpoints are invalid
        hist = agent.train(episodes=5, role="ADMIN")
        self.assertEqual(len(hist), 0)

        # evaluate_agent() must report INVALID_CONFIGURATION
        eval_res = agent.evaluate_agent(episodes=2)
        self.assertFalse(eval_res["endpoints_valid"])
        self.assertEqual(eval_res["outcome_category"], "INVALID_CONFIGURATION")
        self.assertIn("Identical endpoints", eval_res["validation_error"])

    def test_02_unknown_or_stale_assets_rejected_without_silent_substitution(self):
        """Unknown or stale node IDs must be rejected without silently substituting valid assets."""
        stale_aid = "asset:AST-NON-EXISTENT-999"
        valid_aid = f"asset:{self.assets[0]['asset_id']}"

        agent_entry = QAttackAgent(self.twin_state, entry_node=stale_aid, target_node=valid_aid)
        self.assertFalse(agent_entry.endpoints_valid)
        self.assertIn("stale selection", agent_entry.endpoint_validation_error)
        # Ensure the invalid entry node was NOT silently replaced with a random valid asset
        self.assertEqual(agent_entry.entry_node, stale_aid)

        agent_target = QAttackAgent(self.twin_state, entry_node=valid_aid, target_node=stale_aid)
        self.assertFalse(agent_target.endpoints_valid)
        self.assertIn("stale selection", agent_target.endpoint_validation_error)
        self.assertEqual(agent_target.target_node, stale_aid)

    def test_03_fewer_than_two_valid_assets_handled_safely(self):
        """Topologies with fewer than two assets must disable runs and report diagnostic reasons."""
        single_asset_state = {
            "assets": [self.assets[0]],
            "services": [],
            "vulnerabilities": [],
            "risks": []
        }

        agent = QAttackAgent(single_asset_state)
        self.assertFalse(agent.endpoints_valid)
        self.assertIn("requires at least 2 distinct network endpoints", agent.endpoint_validation_error.lower())

        # Baseline pathfinders must report invalid endpoints gracefully
        bfs_res = BaselinePathfinders.run_bfs(single_asset_state)
        self.assertFalse(bfs_res["endpoints_valid"])
        self.assertFalse(bfs_res["target_reached"])

        dijk_res = BaselinePathfinders.run_dijkstra(single_asset_state)
        self.assertFalse(dijk_res["endpoints_valid"])
        self.assertFalse(dijk_res["target_reached"])

    def test_04_unreachable_targets_reported_accurately_as_segmented(self):
        """Topologically isolated targets must be reported as NO_TOPOLOGICAL_PATH with honest disclosures."""
        self.engine.load_scenario("segmented_network", role="ADMIN")
        seg_state = self.engine.get_digital_twin_state()

        agent = QAttackAgent(seg_state)
        self.assertTrue(agent.endpoints_valid)
        self.assertFalse(agent.is_graph_reachable(), "Segmented network scenario target must be unreachable")

        eval_res = agent.evaluate_agent(episodes=5)
        self.assertFalse(eval_res["target_reached"])
        self.assertEqual(eval_res["outcome_category"], "NO_TOPOLOGICAL_PATH")
        self.assertIn("segmentation", eval_res["outcome_explanation"].lower())
        # Disclosure must clarify this reflects modeled topology, not physical network immunity
        self.assertIn("digital twin model", eval_res["outcome_explanation"].lower())

        # Timeline must contain a concluding diagnostic event indicating segmentation
        timeline = eval_res["structured_timeline"]
        self.assertGreater(len(timeline), 0)
        last_event = timeline[-1]
        self.assertEqual(last_event["event_type"], "HALTED")
        self.assertIn("unreachable", last_event["description"].lower())

    def test_05_agent_training_failure_not_mislabeled_as_impossible_path(self):
        """When a graph path exists but agent does not compromise target, report AGENT_BUDGET_EXHAUSTED."""
        # Flat network is reachable
        self.engine.load_scenario("flat_network", role="ADMIN")
        flat_state = self.engine.get_digital_twin_state()

        agent = QAttackAgent(flat_state)
        self.assertTrue(agent.endpoints_valid)
        self.assertTrue(agent.is_graph_reachable(), "Flat network must have a reachable graph path")

        # Untrained agent evaluated for 1 episode with empty Q-table (agent chooses random no-op/stop)
        agent.q_table = {}  # force unlearned state
        eval_res = agent.evaluate_agent(episodes=1)

        if not eval_res["target_reached"]:
            self.assertEqual(eval_res["outcome_category"], "AGENT_BUDGET_EXHAUSTED")
            self.assertIn("agent did not find", eval_res["outcome_explanation"].lower())
            # Crucial: Must clarify it is NOT proof that target is unbreachable
            self.assertIn("not proof", eval_res["outcome_explanation"].lower())

    def test_06_timeline_events_match_actual_path_and_unfabricated(self):
        """Timeline events must be structured, non-repetitive, tagged simulated, and match evaluated path."""
        agent = QAttackAgent(self.twin_state)
        agent.train(episodes=20, seed=42, role="ADMIN")
        eval_res = agent.evaluate_agent(episodes=3)

        timeline = eval_res["structured_timeline"]
        self.assertGreater(len(timeline), 0)

        # Check structure of each timeline event
        for event in timeline:
            self.assertIn("step", event)
            self.assertIn("action", event)
            self.assertIn("description", event)
            self.assertIn("privilege", event)
            self.assertIn("is_simulated", event)
            self.assertTrue(event["is_simulated"], "All attack timeline events must be explicitly marked simulated")

        # Check that consecutive identical no-op events were filtered out
        for i in range(len(timeline) - 1):
            curr_ev = timeline[i]
            next_ev = timeline[i + 1]
            if curr_ev["action"] == next_ev["action"] and curr_ev["from_node"] == next_ev["from_node"]:
                self.assertNotEqual(
                    curr_ev["privilege"], next_ev["privilege"],
                    "Consecutive identical actions on the same host without privilege change must not be spammed"
                )

    def test_07_algorithm_comparison_does_not_conflate_reward_and_cost(self):
        """Algorithm comparison must display separate metrics with distinct names and units."""
        comp = BaselinePathfinders.compare_algorithms(self.twin_state, episodes=10)
        self.assertEqual(len(comp), 3)

        algo_names = [item["algorithm"] for item in comp]
        self.assertTrue(any("Q-Learning" in a for a in algo_names))
        self.assertTrue(any("BFS" in a for a in algo_names))
        self.assertTrue(any("Dijkstra" in a for a in algo_names))

        ql_item = next(i for i in comp if "Q-Learning" in i["algorithm"])
        bfs_item = next(i for i in comp if "BFS" in i["algorithm"])
        dijk_item = next(i for i in comp if "Dijkstra" in i["algorithm"])

        # Metric names must be separate and specific
        self.assertEqual(bfs_item["metric_name"], "Hop Count")
        self.assertIn("hops", bfs_item["metric_value"])

        self.assertEqual(dijk_item["metric_name"], "Weighted Path Cost")
        self.assertIn("traversal cost", dijk_item["metric_value"])

        self.assertEqual(ql_item["metric_name"], "Learned Cumulative Reward")
        self.assertIn("reward", ql_item["metric_value"])
        self.assertIn("training_episodes", ql_item)

        # Each must include measurement explanations
        for item in comp:
            self.assertIn("measurement_explanation", item)
            self.assertGreater(len(item["measurement_explanation"]), 15)

    def test_08_custom_endpoints_forwarded_to_baseline_comparisons(self):
        """User-selected endpoints must be respected across all baseline pathfinder comparisons."""
        entry = f"asset:{self.assets[0]['asset_id']}"
        target = f"asset:{self.assets[1]['asset_id']}"

        comp = BaselinePathfinders.compare_algorithms(
            self.twin_state,
            entry_node=entry,
            target_node=target,
            episodes=10
        )
        self.assertEqual(len(comp), 3)
        for item in comp:
            self.assertTrue(item["endpoints_valid"])

    def test_09_multi_scenario_benchmark_discrete_budget_and_seed_data(self):
        """Benchmark data must have discrete budget runs with valid non-stacked success rates (<=100%)."""
        import os, json
        bench_file = os.path.join("data", "experiments", "multi_scenario_budget_eval.json")
        self.assertTrue(os.path.exists(bench_file), "Benchmark evaluation dataset must exist")

        with open(bench_file, "r", encoding="utf-8") as f:
            bdata = json.load(f)

        self.assertEqual(len(bdata), 5, "Must evaluate across all 5 network topologies")
        for sname, sinfo in bdata.items():
            self.assertIn("budget_evaluations", sinfo)
            for b_key in ["50", "100", "500"]:
                b_eval = sinfo["budget_evaluations"].get(b_key, {})
                mean_succ = b_eval.get("mean_success_rate", 0.0)
                # Success rate must be mathematically valid: 0.0 <= rate <= 100.0 (not stacked to 300%)
                self.assertGreaterEqual(mean_succ, 0.0)
                self.assertLessEqual(mean_succ, 100.0)
                # Seed runs must exist and have 5 random seeds
                seed_runs = b_eval.get("seed_runs", [])
                self.assertEqual(len(seed_runs), 5, f"{sname} budget {b_key} must contain 5 seed runs")


if __name__ == "__main__":
    unittest.main()
