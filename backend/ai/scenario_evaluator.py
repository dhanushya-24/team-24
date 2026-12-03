"""
CyberTwinAI Multi-Scenario & Quantitative What-If Evaluation Module.
Evaluates Digital Twin topologies across pre-configured scenarios and calculates
empirical defense effectiveness (risk reduction, attack paths broken).
Conducts multi-seed, multi-budget Q-learning reinforcement learning benchmarks
against BFS and Dijkstra graph baselines.
"""

import time
import os
import json
import random
import statistics
from backend.core import DigitalTwinEngine
from backend.scenarios import SCENARIOS
from backend.ai.attack_simulator import (
    QAttackAgent, BaselinePathfinders, AttackPathAnalyzer,
    DefensiveDecisionEngine, WhatIfCounterfactualSimulator
)

class ScenarioEvaluator:
    """
    Runs multi-scenario evaluation, algorithm comparisons, and quantitative What-If benchmarking.
    """

    SCENARIO_MAP = {
        "Flat Unsegmented": "flat_network",
        "Enterprise Standard": "segmented_network",
        "Metasploitable Lab": "vulnerable_web_server",
        "Compromised Workstation": "compromised_workstation",
        "Zero Trust Segmentation": "protected_database"
    }

    @staticmethod
    def run_all_scenarios_experiment():
        """
        Executes complete evaluation suite across all 5 network scenarios.
        Calculates risk, reachability, pathfinding, Q-learning, and What-If metrics.
        """
        engine = DigitalTwinEngine()
        all_scenario_results = {}
        what_if_all_results = []

        for scenario_name, scenario_key in ScenarioEvaluator.SCENARIO_MAP.items():
            # 1. Load scenario into Digital Twin Engine
            engine.load_scenario(scenario_key)
            twin_state = engine.get_digital_twin_state()
            assets = twin_state.get("assets", [])
            vulns = twin_state.get("vulnerabilities", [])
            avg_risk = round(sum([a.get("risk_score", 0.0) for a in assets]) / max(len(assets), 1), 2)

            # 2. Pathfinding baselines
            bfs_res = BaselinePathfinders.run_bfs(twin_state)
            dijkstra_res = BaselinePathfinders.run_dijkstra(twin_state)

            # 3. Q-Learning Training & Eval
            agent = QAttackAgent(twin_state)
            agent.train(episodes=50)
            eval_res = agent.evaluate_agent(episodes=10)

            # 4. Attack Paths Analysis
            analyzer = AttackPathAnalyzer(twin_state)
            paths_before = analyzer.analyze_paths()

            # 5. What-If Quantitative Simulation
            simulator = WhatIfCounterfactualSimulator(engine)
            what_if_scenario_list = []

            if assets:
                target_asset = assets[0]
                aid = target_asset["asset_id"]

                # Test Patching Vulnerability
                asset_vulns = [v for v in vulns if v.get("asset_id") == aid]
                if asset_vulns:
                    cve = asset_vulns[0]["cve_id"]
                    sim_patch = simulator.run_counterfactual_simulation(aid, "PATCH_VULNERABILITY", cve)
                    what_if_entry = {
                        "scenario": scenario_name,
                        "defense_action": "PATCH_VULNERABILITY",
                        "target": target_asset["hostname"],
                        "parameter": cve,
                        "risk_before": sim_patch["before_risk"],
                        "risk_after": sim_patch["after_risk"],
                        "risk_reduction": round(sim_patch["before_risk"] - sim_patch["after_risk"], 2),
                        "attack_paths_before": len(paths_before),
                        "attack_paths_after": len(sim_patch.get("after_path", [])) // max(len(sim_patch.get("before_path", [])), 1),
                        "paths_broken": 1 if sim_patch["path_broken"] else 0,
                        "critical_paths_broken": 1 if sim_patch["path_broken"] else 0
                    }
                    what_if_scenario_list.append(what_if_entry)
                    what_if_all_results.append(what_if_entry)

                # Test Closing Port
                sim_port = simulator.run_counterfactual_simulation(aid, "CLOSE_PORT", 80)
                what_if_port_entry = {
                    "scenario": scenario_name,
                    "defense_action": "CLOSE_PORT",
                    "target": target_asset["hostname"],
                    "parameter": "Port 80",
                    "risk_before": sim_port["before_risk"],
                    "risk_after": sim_port["after_risk"],
                    "risk_reduction": round(sim_port["before_risk"] - sim_port["after_risk"], 2),
                    "attack_paths_before": len(paths_before),
                    "attack_paths_after": len(sim_port.get("after_path", [])),
                    "paths_broken": 1 if sim_port["path_broken"] else 0,
                    "critical_paths_broken": 1 if sim_port["path_broken"] else 0
                }
                what_if_scenario_list.append(what_if_port_entry)
                what_if_all_results.append(what_if_port_entry)

            # Defensive Decision Engine Ranking
            def_engine = DefensiveDecisionEngine(twin_state, twin_engine=engine)
            ranked_recs = def_engine.recommend_defenses()

            all_scenario_results[scenario_name] = {
                "scenario_key": scenario_key,
                "asset_count": len(assets),
                "vulnerability_count": len(vulns),
                "average_risk_score": avg_risk,
                "bfs_target_reached": bfs_res.get("target_reached", False),
                "dijkstra_target_reached": dijkstra_res.get("target_reached", False),
                "qlearning_success_rate": eval_res.get("success_rate", 0.0),
                "qlearning_avg_reward": eval_res.get("avg_reward", 0.0),
                "attack_paths_count": len(paths_before),
                "ranked_defense_recommendations": ranked_recs,
                "what_if_evaluations": what_if_scenario_list
            }

        exp_dir = os.path.join("data", "experiments")
        os.makedirs(exp_dir, exist_ok=True)

        with open(os.path.join(exp_dir, "scenario_results.json"), "w", encoding="utf-8") as f:
            json.dump(all_scenario_results, f, indent=2)

        with open(os.path.join(exp_dir, "what_if_results.json"), "w", encoding="utf-8") as f:
            json.dump(what_if_all_results, f, indent=2)

        return all_scenario_results

    @staticmethod
    def run_multi_scenario_budget_evaluation(seeds=None, budgets=None, save_file=None):
        """
        Evaluates Q-learning across all 5 built-in scenarios using multiple random seeds
        and distinct training budgets (e.g. 50, 100, 500 episodes).
        Compares with BFS and Dijkstra baselines on identical entry/target endpoints.
        Distinguishes network segmentation unreachability from learning failures.
        Verifies that evaluation is separate from training and does not mutate the Q-table.
        """
        is_default_run = (seeds is None and budgets is None)
        if seeds is None:
            seeds = [42, 101, 2024, 777, 999]
        if budgets is None:
            budgets = [50, 100, 500]

        engine = DigitalTwinEngine()
        all_evaluations = {}

        for scenario_name, scenario_key in ScenarioEvaluator.SCENARIO_MAP.items():
            engine.load_scenario(scenario_key)
            twin_state = engine.get_digital_twin_state()
            assets = twin_state.get("assets", [])

            ref_agent = QAttackAgent(twin_state)
            entry_node = ref_agent.entry_node
            target_node = ref_agent.target_node

            # Baselines with identical endpoints
            bfs_res = BaselinePathfinders.run_bfs(twin_state)
            dijkstra_res = BaselinePathfinders.run_dijkstra(twin_state)

            topologically_reachable = bfs_res.get("target_reached", False)
            unreachability_reason = None
            if not topologically_reachable:
                unreachability_reason = "Target unreachable from entry node (Network Segmentation / Security Isolation)"

            budget_stats = {}
            for budget in budgets:
                success_rates = []
                avg_rewards = []
                avg_steps_list = []
                train_times = []
                seed_runs = []

                for seed in seeds:
                    random.seed(seed)
                    agent = QAttackAgent(twin_state, seed=seed)
                    t0 = time.time()
                    agent.train(episodes=budget, seed=seed)
                    train_dur = time.time() - t0

                    # Verify separation: evaluate without mutating Q-table
                    q_table_snapshot = dict(agent.q_table)
                    eval_res = agent.evaluate_agent(episodes=10)
                    assert agent.q_table == q_table_snapshot, "Evaluation must not mutate Q-table!"

                    success_rates.append(eval_res["success_rate"])
                    avg_rewards.append(eval_res["avg_reward"])
                    avg_steps_list.append(eval_res["avg_steps"])
                    train_times.append(train_dur)

                    seed_runs.append({
                        "seed": seed,
                        "success_rate": eval_res["success_rate"],
                        "avg_reward": eval_res["avg_reward"],
                        "avg_steps": eval_res["avg_steps"],
                        "train_time_sec": round(train_dur, 4)
                    })

                budget_stats[str(budget)] = {
                    "budget_episodes": budget,
                    "mean_success_rate": round(statistics.mean(success_rates), 2),
                    "std_success_rate": round(statistics.stdev(success_rates), 2) if len(success_rates) > 1 else 0.0,
                    "mean_reward": round(statistics.mean(avg_rewards), 2),
                    "std_reward": round(statistics.stdev(avg_rewards), 2) if len(avg_rewards) > 1 else 0.0,
                    "mean_steps": round(statistics.mean(avg_steps_list), 2),
                    "mean_train_time_sec": round(statistics.mean(train_times), 4),
                    "seed_runs": seed_runs
                }

            # Stabilization check
            success_diff = abs(budget_stats[str(budgets[-1])]["mean_success_rate"] - budget_stats[str(budgets[0])]["mean_success_rate"])
            reward_diff = abs(budget_stats[str(budgets[-1])]["mean_reward"] - budget_stats[str(budgets[0])]["mean_reward"])

            if not topologically_reachable:
                stabilization_status = "Consistently Unreachable (Network Segmentation Confirmed)"
            elif success_diff == 0.0 and reward_diff < 15.0:
                stabilization_status = "Stabilized (Policy Converged across All Budgets)"
            else:
                stabilization_status = "Improving with Higher Training Budget"

            all_evaluations[scenario_name] = {
                "scenario_name": scenario_name,
                "scenario_key": scenario_key,
                "asset_count": len(assets),
                "entry_node": entry_node,
                "target_node": target_node,
                "topologically_reachable": topologically_reachable,
                "unreachability_reason": unreachability_reason,
                "bfs": {
                    "target_reached": bfs_res.get("target_reached", False),
                    "cost": bfs_res.get("cost"),
                    "path": bfs_res.get("path", []),
                    "time_ms": bfs_res.get("time_ms", 0.0)
                },
                "dijkstra": {
                    "target_reached": dijkstra_res.get("target_reached", False),
                    "cost": dijkstra_res.get("cost"),
                    "path": dijkstra_res.get("path", []),
                    "time_ms": dijkstra_res.get("time_ms", 0.0)
                },
                "budget_evaluations": budget_stats,
                "stabilization_status": stabilization_status
            }

        exp_dir = os.path.join("data", "experiments")
        os.makedirs(exp_dir, exist_ok=True)
        target_file = save_file
        if target_file is None and is_default_run:
            target_file = os.path.join(exp_dir, "multi_scenario_budget_eval.json")
        if target_file:
            with open(target_file, "w", encoding="utf-8") as f:
                json.dump(all_evaluations, f, indent=2)

        return all_evaluations
