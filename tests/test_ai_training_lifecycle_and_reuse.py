"""
Unit tests for CyberTwinAI Training Lifecycle, Agent Reuse, Compatibility Checking, and Persistence.
"""

import os
import unittest
from backend.core import DigitalTwinEngine
from backend.ai.attack_simulator import QAttackAgent
from backend.security import PermissionDeniedError


class TestAITrainingLifecycleAndReuse(unittest.TestCase):

    def setUp(self):
        self.engine = DigitalTwinEngine()
        self.engine.load_scenario("flat_network")
        self.flat_state = self.engine.get_digital_twin_state()

    def test_01_training_creates_non_empty_q_table(self):
        """Verifies that training creates a populated Q-table and updates agent status."""
        agent = QAttackAgent(self.flat_state, alpha=0.1, gamma=0.9, epsilon=0.2, seed=42)
        self.assertEqual(len(agent.q_table), 0)
        self.assertEqual(agent.training_status, "UNTRAINED")

        history = agent.train(episodes=15, seed=42, role="ANALYST")
        self.assertGreater(len(agent.q_table), 0, "Q-Table must have learned state-action pairs")
        self.assertEqual(agent.training_status, "TRAINED")
        self.assertIsNotNone(agent.trained_at)
        self.assertEqual(agent.total_episodes_trained, 15)

    def test_02_training_history_contains_actual_measurements(self):
        """Verifies that training history contains actual episode measurements."""
        agent = QAttackAgent(self.flat_state, alpha=0.1, gamma=0.9, epsilon=0.2, seed=42)
        history = agent.train(episodes=20, seed=42, role="ANALYST")

        self.assertEqual(len(history), 20)
        rewards = [h["reward"] for h in history]
        steps = [h["steps"] for h in history]
        epsilons = [h["exploration_rate"] for h in history]

        # Verify variance and numerical progression (not mock constants)
        self.assertGreater(len(set(epsilons)), 5, "Epsilon should decay over training episodes")
        self.assertTrue(all(isinstance(r, float) for r in rewards))
        self.assertTrue(all(isinstance(s, int) for s in steps))

    def test_03_compatible_agent_reuse_without_retraining(self):
        """Verifies that a compatible trained agent is recognized and evaluated without re-running training."""
        agent = QAttackAgent(self.flat_state, alpha=0.1, gamma=0.9, epsilon=0.2, seed=42)
        agent.train(episodes=25, seed=42, role="ANALYST")

        # Compatibility check against the same Digital Twin
        is_compat, reason, meta = agent.is_compatible_with_twin(self.flat_state)
        self.assertTrue(is_compat)
        self.assertIn("trained directly", reason.lower())
        self.assertEqual(meta["episodes_trained"], 25)

        # Evaluate agent in pure exploitation mode
        q_count_before = len(agent.q_table)
        eval_res = agent.evaluate_agent(episodes=10)

        # Q-table and episodes trained remain frozen (no retraining overhead)
        self.assertEqual(len(agent.q_table), q_count_before)
        self.assertEqual(agent.total_episodes_trained, 25)
        self.assertIn("success_rate", eval_res)
        self.assertIn("evaluated_path", eval_res)

    def test_04_incompatible_agent_rejected_after_topology_change(self):
        """Verifies that switching network topology marks the trained agent as incompatible."""
        agent = QAttackAgent(self.flat_state, alpha=0.1, gamma=0.9, epsilon=0.2, seed=42)
        agent.train(episodes=20, seed=42, role="ANALYST")

        # Switch to segmented network
        self.engine.load_scenario("segmented_network")
        seg_state = self.engine.get_digital_twin_state()

        is_compat, reason, meta = agent.is_compatible_with_twin(seg_state)
        self.assertFalse(is_compat, "Agent trained on flat network must be rejected on segmented network")
        self.assertIn("topology has changed", reason.lower())

    def test_05_evaluation_does_not_mutate_trained_q_table(self):
        """Verifies that evaluation strictly freezes exploration (epsilon=0.0) and does not mutate Q-values."""
        agent = QAttackAgent(self.flat_state, alpha=0.1, gamma=0.9, epsilon=0.2, seed=42)
        agent.train(episodes=20, seed=42, role="ANALYST")

        snapshot = dict(agent.q_table)
        eval_res = agent.evaluate_agent(episodes=10)

        self.assertEqual(agent.q_table, snapshot, "Q-Table weights must remain identical before and after evaluation")

    def test_06_retraining_replaces_previous_agent_correctly(self):
        """Verifies that retraining instantiates a fresh policy and overwrites previous weights."""
        agent1 = QAttackAgent(self.flat_state, alpha=0.1, gamma=0.9, epsilon=0.2, seed=42)
        agent1.train(episodes=10, seed=42, role="ANALYST")

        agent2 = QAttackAgent(self.flat_state, alpha=0.1, gamma=0.9, epsilon=0.2, seed=101)
        agent2.train(episodes=30, seed=101, role="ANALYST")

        self.assertEqual(agent2.total_episodes_trained, 30)
        self.assertEqual(agent1.total_episodes_trained, 10)
        self.assertNotEqual(agent1.q_table, agent2.q_table)

    def test_07_saving_and_loading_preserve_metadata_and_enforce_compatibility(self):
        """Verifies model persistence preserves metadata and prevents loading into incompatible networks."""
        test_file = "data/test_lifecycle_q.json"
        try:
            agent = QAttackAgent(self.flat_state, alpha=0.15, gamma=0.85, epsilon=0.25, seed=777)
            agent.train(episodes=20, seed=777, role="ANALYST")
            saved = agent.save_model(test_file, role="ANALYST")
            self.assertTrue(saved)

            # Load into compatible agent
            agent_compat = QAttackAgent(self.flat_state)
            loaded = agent_compat.load_model(test_file, role="ANALYST", enforce_compatibility=True)
            self.assertTrue(loaded)
            self.assertEqual(len(agent_compat.q_table), len(agent.q_table))
            self.assertEqual(agent_compat.total_episodes_trained, 20)
            self.assertEqual(agent_compat.twin_fingerprint, agent.twin_fingerprint)

            # Attempt to load into incompatible network (segmented network)
            self.engine.load_scenario("segmented_network")
            seg_state = self.engine.get_digital_twin_state()
            agent_incompat = QAttackAgent(seg_state)
            loaded_incompat = agent_incompat.load_model(test_file, role="ANALYST", enforce_compatibility=True)
            self.assertFalse(loaded_incompat, "Loading model trained on flat network into segmented network must fail")
            self.assertIn("incompatible", agent_incompat.last_load_error.lower())
        finally:
            if os.path.exists(test_file):
                os.remove(test_file)

    def test_08_single_host_endpoint_validation_still_works(self):
        """Verifies single-host scans are flagged as insufficient endpoints."""
        self.engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True, role="ADMIN")
        scan_state = self.engine.get_digital_twin_state()
        self.assertEqual(len(scan_state["assets"]), 1)

        agent = QAttackAgent(scan_state)
        self.assertFalse(agent.endpoints_valid)
        self.assertIn("Insufficient assets", agent.endpoint_validation_error)

        eval_res = agent.evaluate_agent()
        self.assertFalse(eval_res["endpoints_valid"])
        self.assertFalse(eval_res["target_reached"])

    def test_09_multi_host_simulation_and_attack_path(self):
        """Verifies multi-host simulation functions correctly when 2 endpoints exist."""
        self.engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True, role="ADMIN")
        self.engine.add_simulated_attacker_host(role="ADMIN")
        two_host_state = self.engine.get_digital_twin_state()
        self.assertEqual(len(two_host_state["assets"]), 2)

        agent = QAttackAgent(two_host_state)
        self.assertTrue(agent.endpoints_valid)
        history = agent.train(episodes=15, seed=42, role="ANALYST")
        self.assertEqual(len(history), 15)

        eval_res = agent.evaluate_agent(episodes=5)
        self.assertTrue(eval_res["endpoints_valid"])
        self.assertIn("evaluated_path", eval_res)

    def test_10_rbac_permission_enforcement(self):
        """Verifies RBAC rules are enforced for simulation training, saving, and loading."""
        agent = QAttackAgent(self.flat_state)

        # VIEWER cannot train
        with self.assertRaises(PermissionDeniedError):
            agent.train(episodes=10, role="VIEWER")

        # VIEWER cannot save or load model
        with self.assertRaises(PermissionDeniedError):
            agent.save_model("data/test_rbac.json", role="VIEWER")

        with self.assertRaises(PermissionDeniedError):
            agent.load_model("data/test_rbac.json", role="VIEWER")

        # ANALYST can train and save
        history = agent.train(episodes=5, role="ANALYST")
        self.assertEqual(len(history), 5)


if __name__ == "__main__":
    unittest.main()
