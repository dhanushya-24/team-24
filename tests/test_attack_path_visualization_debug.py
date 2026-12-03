import unittest
from backend.core import DigitalTwinEngine
from backend.scenarios import SCENARIOS
from backend.ai.attack_simulator import QAttackAgent, BaselinePathfinders
from backend.twin_network_viz import DigitalTwinNetworkViz, build_twin_cyber_range_html

class TestAttackPathVisualizationDebug(unittest.TestCase):
    def setUp(self):
        self.engine = DigitalTwinEngine(empty_startup=True)

    def test_flat_network_all_reachability_edges_drawn(self):
        """
        Verifies that on Flat Network (Unsegmented), all 3 genuine reachability links
        are drawn in the SVG canvas so the direct L2 connection between Web Server and Workstation
        is never hidden, eliminating the visual appearance of a skipped router.
        """
        self.assertTrue(self.engine.load_scenario("flat_network", role="ADMIN"))
        state = self.engine.get_digital_twin_state()
        viz = DigitalTwinNetworkViz(
            state,
            entry_node="asset:AST-FLAT-03",
            target_node="asset:AST-FLAT-02"
        )
        reach_edges = viz._build_reachability_edges()
        self.assertEqual(len(reach_edges), 3, "Flat network must have 3 reachability edges (Router-WS, Router-Web, Web-WS)")

        # Verify Q-learning evaluation on flat network
        agent = QAttackAgent(state, entry_node="asset:AST-FLAT-03", target_node="asset:AST-FLAT-02")
        agent.train(episodes=60)
        eval_res = agent.evaluate_agent(episodes=10)

        self.assertEqual(eval_res["outcome_category"], "VALID_PATH_FOUND")
        self.assertEqual(eval_res["evaluated_path"], ["AST-FLAT-03", "AST-FLAT-02"])
        self.assertEqual(len(eval_res["evaluated_path"]) - 1, 1, "Flat network must be a 1-hop direct transition")
        self.assertGreaterEqual(eval_res["avg_steps"], 1.0)

        # Baseline BFS & Dijkstra must agree
        bfs = BaselinePathfinders.run_bfs(state, "asset:AST-FLAT-03", "asset:AST-FLAT-02")
        dijk = BaselinePathfinders.run_dijkstra(state, "asset:AST-FLAT-03", "asset:AST-FLAT-02")
        self.assertEqual(bfs["path"], ["AST-FLAT-03", "AST-FLAT-02"])
        self.assertEqual(dijk["path"], ["AST-FLAT-03", "AST-FLAT-02"])

        # Render HTML and verify that the direct link is drawn as a normal link
        html = build_twin_cyber_range_html(state, eval_res, "asset:AST-FLAT-03", "asset:AST-FLAT-02")
        self.assertIn('stroke="#00d4ff"', html, "Normal reachability lines must be present")
        self.assertIn('id="attack-edge-0"', html, "Attack edge must be drawn")
        self.assertIn("SIMULATED BREACH PATH ACTIVE", html)

    def test_three_node_routed_path_through_intermediate_router(self):
        """
        Verifies a routed multi-subnet topology where the attacker MUST traverse the intermediate router.
        """
        self.assertTrue(self.engine.load_scenario("routed_pivot_network", role="ADMIN"))
        state = self.engine.get_digital_twin_state()

        viz = DigitalTwinNetworkViz(
            state,
            entry_node="asset:AST-ROUTE-01",
            target_node="asset:AST-ROUTE-03"
        )
        reach_edges = viz._build_reachability_edges()
        # In routed network, Web Server (192.168.1.50) cannot directly reach Workstation (10.0.2.15)
        self.assertEqual(len(reach_edges), 2, "Routed network must only have 2 edges (Web-Router, Router-WS)")
        self.assertNotIn(("AST-ROUTE-01", "AST-ROUTE-03"), reach_edges)
        self.assertNotIn(("AST-ROUTE-03", "AST-ROUTE-01"), reach_edges)

        # Train and evaluate
        agent = QAttackAgent(state, entry_node="asset:AST-ROUTE-01", target_node="asset:AST-ROUTE-03")
        agent.train(episodes=80)
        eval_res = agent.evaluate_agent(episodes=10)

        self.assertEqual(eval_res["outcome_category"], "VALID_PATH_FOUND")
        self.assertEqual(eval_res["evaluated_path"], ["AST-ROUTE-01", "AST-ROUTE-02", "AST-ROUTE-03"])
        self.assertEqual(len(eval_res["evaluated_path"]) - 1, 2, "Routed network must be a 2-hop transition")
        self.assertGreaterEqual(eval_res["avg_steps"], 2.0)

        bfs = BaselinePathfinders.run_bfs(state, "asset:AST-ROUTE-01", "asset:AST-ROUTE-03")
        dijk = BaselinePathfinders.run_dijkstra(state, "asset:AST-ROUTE-01", "asset:AST-ROUTE-03")
        self.assertEqual(bfs["path"], ["AST-ROUTE-01", "AST-ROUTE-02", "AST-ROUTE-03"])
        self.assertEqual(dijk["path"], ["AST-ROUTE-01", "AST-ROUTE-02", "AST-ROUTE-03"])

        # Render HTML and verify both attack edges are drawn
        html = build_twin_cyber_range_html(state, eval_res, "asset:AST-ROUTE-01", "asset:AST-ROUTE-03")
        self.assertIn('id="attack-edge-0"', html)
        self.assertIn('id="attack-edge-1"', html)
        self.assertIn("[PIVOT HOST]", html)
        self.assertIn("[TARGET DESTINATION]", html)

    def test_direct_two_node_path(self):
        """Verifies direct 2-node scenario (vulnerable_web_server)."""
        self.assertTrue(self.engine.load_scenario("vulnerable_web_server", role="ADMIN"))
        state = self.engine.get_digital_twin_state()
        agent = QAttackAgent(state, entry_node="asset:AST-VULN-01", target_node="asset:AST-VULN-02")
        agent.train(episodes=50)
        eval_res = agent.evaluate_agent(episodes=10)
        self.assertEqual(eval_res["outcome_category"], "VALID_PATH_FOUND")
        self.assertEqual(eval_res["evaluated_path"], ["AST-VULN-01", "AST-VULN-02"])

    def test_segmented_network_no_path(self):
        """Verifies segmented scenario where target is topologically unreachable."""
        self.assertTrue(self.engine.load_scenario("segmented_network", role="ADMIN"))
        state = self.engine.get_digital_twin_state()
        agent = QAttackAgent(state, entry_node="asset:AST-SEG-01", target_node="asset:AST-SEG-03")
        agent.train(episodes=40)
        eval_res = agent.evaluate_agent(episodes=10)
        self.assertEqual(eval_res["outcome_category"], "NO_TOPOLOGICAL_PATH")
        self.assertEqual(eval_res["success_rate"], 0.0)

        html = build_twin_cyber_range_html(state, eval_res, "asset:AST-SEG-01", "asset:AST-SEG-03")
        self.assertIn("DEFENSIVE SEGMENTATION ACTIVE", html)
        self.assertIn("FIREWALL", html)

    def test_switching_scenarios_cleanly(self):
        """Verifies switching between multiple scenarios updates twin state and active scenario key."""
        scenarios = ["flat_network", "routed_pivot_network", "segmented_network", "vulnerable_web_server"]
        for sc in scenarios:
            self.assertTrue(self.engine.load_scenario(sc, role="ADMIN"))
            self.assertEqual(self.engine.active_scenario_key, sc)
            state = self.engine.get_digital_twin_state()
            self.assertGreater(len(state["assets"]), 0)

if __name__ == "__main__":
    unittest.main()
