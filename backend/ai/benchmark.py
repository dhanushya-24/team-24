"""
CyberTwinAI Algorithm Comparison Benchmark Module.
Evaluates BFS, Dijkstra, and Q-Learning Reinforcement Learning on identical Digital Twin topologies.
Enforces research fairness by contextualizing unweighted, weighted, and dynamic decision-making paradigms.
"""

import time
import os
import json
import networkx as nx
from backend.knowledge_graph import DigitalTwinKnowledgeGraph
from backend.ai.attack_simulator import QAttackAgent, BaselinePathfinders

class PathfindingBenchmark:
    """
    Benchmark engine comparing graph algorithms (BFS, Dijkstra) with Q-Learning.
    """

    @staticmethod
    def run_benchmark(twin_state, episodes=100, random_seed=42):
        """
        Runs BFS, Dijkstra, and Q-Learning on the SAME Digital Twin state representation.
        Returns structured empirical comparison metrics.
        """
        assets = twin_state.get("assets", [])
        if not assets:
            return []

        # 1. Run BFS
        t0_bfs = time.time()
        bfs_data = BaselinePathfinders.run_bfs(twin_state)
        t_bfs = round(time.time() - t0_bfs, 5)

        # 2. Run Dijkstra
        t0_dijkstra = time.time()
        dijkstra_data = BaselinePathfinders.run_dijkstra(twin_state)
        t_dijkstra = round(time.time() - t0_dijkstra, 5)

        # 3. Run Q-Learning Agent
        t0_ql = time.time()
        agent = QAttackAgent(twin_state)
        agent.train(episodes=episodes)
        eval_res = agent.evaluate_agent(episodes=10)
        t_ql = round(time.time() - t0_ql, 5)

        # Structure normalized results
        results = {
            "scenario_assets_count": len(assets),
            "benchmark_algorithms": [
                {
                    "algorithm": "BFS (Breadth-First Search)",
                    "paradigm": "Unweighted Shortest Path Discovery",
                    "success": bfs_data.get("target_reached", False),
                    "path_found": bfs_data.get("path", []),
                    "path_length": bfs_data.get("length", 0),
                    "execution_time_sec": t_bfs,
                    "cost_or_reward": bfs_data.get("cost", 0.0),
                    "research_utility": "Baseline topological connectivity check; ignores link costs and node vulnerabilities."
                },
                {
                    "algorithm": "Dijkstra (Shortest Path)",
                    "paradigm": "Weighted Minimum-Cost Path",
                    "success": dijkstra_data.get("target_reached", False),
                    "path_found": dijkstra_data.get("path", []),
                    "path_length": dijkstra_data.get("length", 0),
                    "execution_time_sec": t_dijkstra,
                    "cost_or_reward": dijkstra_data.get("cost", 0.0),
                    "research_utility": "Finds minimum weight path across static edge weights; cannot adapt to privilege escalation or dynamic defense state changes."
                },
                {
                    "algorithm": "Q-Learning (Reinforcement Learning)",
                    "paradigm": "Sequential Decision-Making Policy",
                    "success": eval_res.get("success_rate", 0) > 0.0,
                    "path_found": eval_res.get("evaluated_path", []) if eval_res.get("success_rate", 0) > 0.0 else [],
                    "path_length": len(eval_res.get("evaluated_path", [])) if eval_res.get("success_rate", 0) > 0.0 else 0,
                    "execution_time_sec": t_ql,
                    "cost_or_reward": eval_res.get("avg_reward", 0.0),
                    "research_utility": "Learns optimal state-action policies under dynamic security conditions, reachability constraints, and privilege state transitions."
                }
            ],
            "research_fairness_summary": (
                "BFS and Dijkstra provide fast, exact graph solutions for unweighted and static weighted graphs. "
                "Q-Learning models dynamic state transitions (privileges, exploit attempts, defensive controls), "
                "learning an adaptive attack policy through interaction with the Digital Twin software model."
            )
        }

        # Save to data/experiments/algorithm_comparison.json
        exp_dir = os.path.join("data", "experiments")
        os.makedirs(exp_dir, exist_ok=True)
        res_filepath = os.path.join(exp_dir, "algorithm_comparison.json")
        with open(res_filepath, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2)

        return results
