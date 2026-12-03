import unittest
from backend.core import DigitalTwinEngine
from backend.ai.attack_simulator import QAttackAgent, BaselinePathfinders

class TestSimulationEndpointsAndActions(unittest.TestCase):
    """
    Regression test suite for:
    1. Endpoint semantics & validation (identical endpoints, single-node, disconnected, distinct endpoints)
    2. Repeated unproductive action elimination & action masking
    3. Privilege escalation preconditions & valid state transitions
    """

    def setUp(self):
        self.engine = DigitalTwinEngine()
        self.engine.load_demo_mode()
        self.demo_state = self.engine.get_digital_twin_state()

    def test_single_node_graph_has_no_target(self):
        """Single-node graph sets target_node to None and flags endpoints_valid as False."""
        single_asset_state = {
            "assets": [
                {
                    "asset_id": "AST-19216856101",
                    "hostname": "metasploitable.local",
                    "ip_address": "192.168.56.101",
                    "device_type": "Server",
                    "ports": [{"port": 80, "protocol": "TCP", "state": "Open", "service": "HTTP"}]
                }
            ],
            "services": [{"asset_id": "AST-19216856101", "port": 80, "protocol": "TCP", "service": "HTTP"}],
            "vulnerabilities": [],
            "risks": []
        }
        agent = QAttackAgent(single_asset_state)
        self.assertFalse(agent.endpoints_valid)
        self.assertIn("Insufficient assets", agent.endpoint_validation_error)
        self.assertEqual(agent.entry_node, "asset:AST-19216856101")
        self.assertIsNone(agent.target_node, "Target must be None on single-node graph, NOT identical to entry!")
        self.assertNotEqual(agent.entry_node, agent.target_node)

        # Baseline pathfinders also handle single-node graph cleanly
        bfs = BaselinePathfinders.run_bfs(single_asset_state)
        self.assertFalse(bfs["endpoints_valid"])
        self.assertFalse(bfs["target_reached"])
        self.assertIn("Insufficient assets", bfs["unreachability_reason"])

    def test_identical_endpoints_explicitly_rejected(self):
        """Passing identical entry and target nodes flags validation error."""
        agent = QAttackAgent(self.demo_state, entry_node="asset:AST-001", target_node="asset:AST-001")
        self.assertFalse(agent.endpoints_valid)
        self.assertIn("Identical endpoints", agent.endpoint_validation_error)

    def test_valid_distinct_endpoints_across_all_scenarios(self):
        """Multi-asset topologies resolve distinct, valid entry and target nodes."""
        for scenario in ["flat_network", "segmented_network", "vulnerable_web_server", "compromised_workstation", "protected_database"]:
            self.engine.load_scenario(scenario)
            state = self.engine.get_digital_twin_state()
            agent = QAttackAgent(state)

            self.assertTrue(agent.endpoints_valid, f"Endpoints should be valid in scenario: {scenario}")
            self.assertIsNotNone(agent.entry_node)
            self.assertIsNotNone(agent.target_node)
            self.assertNotEqual(agent.entry_node, agent.target_node, f"Entry and target must differ in {scenario}")
            self.assertTrue(agent.graph.has_node(agent.entry_node))
            self.assertTrue(agent.graph.has_node(agent.target_node))

    def test_disconnected_graph_handling(self):
        """Disconnected topologies (segmented network) have valid endpoints but graph reachability is False."""
        self.engine.load_scenario("protected_database")
        state = self.engine.get_digital_twin_state()
        agent = QAttackAgent(state)

        self.assertTrue(agent.endpoints_valid, "Endpoints are distinct valid assets")
        self.assertFalse(agent.is_graph_reachable(), "Graph must be disconnected between source and protected target")

        bfs = BaselinePathfinders.run_bfs(state)
        dijk = BaselinePathfinders.run_dijkstra(state)
        self.assertTrue(bfs["endpoints_valid"])
        self.assertFalse(bfs["target_reached"])
        self.assertTrue(dijk["endpoints_valid"])
        self.assertFalse(dijk["target_reached"])

    def test_no_repeated_unproductive_actions_in_evaluation(self):
        """Trajectory does NOT contain dominant repeated failing actions (e.g. 29 duplicate exploits)."""
        self.engine.load_scenario("protected_database")
        state = self.engine.get_digital_twin_state()
        agent = QAttackAgent(state, seed=42)
        agent.train(episodes=30, seed=42)

        eval_res = agent.evaluate_agent(episodes=5)
        traj = eval_res.get("last_trajectory", [])

        # The trajectory should terminate cleanly when unproductive rather than repeating 30 times
        self.assertLess(len(traj), 20, f"Trajectory should stop gracefully, got {len(traj)} steps")

        # Check maximum consecutive identical actions
        max_consecutive_same_action = 1
        curr_consecutive = 1
        for i in range(1, len(traj)):
            act_prev = traj[i-1].split("--[")[1].split("]-->")[0] if "--[" in traj[i-1] else ""
            act_curr = traj[i].split("--[")[1].split("]-->")[0] if "--[" in traj[i] else ""
            if act_prev == act_curr:
                curr_consecutive += 1
                if curr_consecutive > max_consecutive_same_action:
                    max_consecutive_same_action = curr_consecutive
            else:
                curr_consecutive = 1

        self.assertLessEqual(max_consecutive_same_action, 3, "Same action must not repeat indefinitely in failure loop")

    def test_agent_can_choose_stop(self):
        """Agent can select STOP action and STOP cleanly halts the episode."""
        agent = QAttackAgent(self.demo_state)
        # Directly test _step with STOP
        next_node, next_priv, reward, done, reached = agent._step(agent.entry_node, "STOP", {agent.entry_node}, "NONE")
        self.assertTrue(done, "STOP action must terminate episode")
        self.assertFalse(reached, "STOP action does not compromise target")
        self.assertEqual(reward, 0.0, "STOP action returns neutral reward")

    def test_privilege_escalation_preconditions(self):
        """Privilege escalation requires initial access (USER privilege) and fails if NONE or already ADMIN."""
        agent = QAttackAgent(self.demo_state)
        entry = agent.entry_node

        # 1. At NONE privilege: escalation must fail
        n, p, rew_none, done, reached = agent._step(entry, "PRIVILEGE_ESCALATION", {entry}, "NONE")
        self.assertEqual(p, "NONE", "Escalation must fail when privilege is NONE")
        self.assertLess(rew_none, 0.0, "Failed escalation incurs penalty")

        # 2. At ADMIN privilege: escalation must be rejected
        n, p, rew_admin, done, reached = agent._step(entry, "PRIVILEGE_ESCALATION", {entry}, "ADMIN")
        self.assertEqual(p, "ADMIN")
        self.assertLess(rew_admin, 0.0, "Redundant escalation at ADMIN incurs penalty")

        # 3. Valid actions filter: PRIVILEGE_ESCALATION only present if privilege == USER
        valid_none = agent.get_valid_actions(entry, "NONE", {entry})
        self.assertNotIn("PRIVILEGE_ESCALATION", valid_none)

        valid_user = agent.get_valid_actions(entry, "USER", {entry})
        self.assertIn("PRIVILEGE_ESCALATION", valid_user)

    def test_target_not_automatically_compromised(self):
        """Target is NOT marked reached if agent stays on entry or endpoints are invalid."""
        single_asset_state = {
            "assets": [{"asset_id": "AST-101", "hostname": "solo.local", "ip_address": "10.0.0.1"}],
            "services": [], "vulnerabilities": [], "risks": []
        }
        agent = QAttackAgent(single_asset_state)
        eval_res = agent.evaluate_agent(episodes=5)
        self.assertFalse(eval_res["target_reached"])
        self.assertEqual(eval_res["success_rate"], 0.0)

if __name__ == "__main__":
    unittest.main()
