"""
CyberTwinAI Automated Research Report Generator Module.
Synthesizes experimental results from Q-learning evaluation, algorithm comparison,
What-If quantitative analysis, and scalability benchmarks into Markdown and JSON reports.
Includes honest technical limitations and security boundary disclosures.
"""

import os
import json
from datetime import datetime
from backend.ai.evaluation import QLearningEvaluator
from backend.ai.benchmark import PathfindingBenchmark
from backend.ai.scenario_evaluator import ScenarioEvaluator
from backend.ai.scalability import ScalabilityBenchmark

class ResearchReportGenerator:
    """
    Automated research report generator synthesizing measured experimental findings.
    """

    @staticmethod
    def generate_full_report(twin_state):
        """
        Executes evaluation suite, collects measured findings, and outputs Markdown & JSON research reports.
        """
        # 1. Run Experiments
        q_results = QLearningEvaluator.run_experiment(twin_state, episodes=100, random_seed=42)
        bench_results = PathfindingBenchmark.run_benchmark(twin_state, episodes=50, random_seed=42)
        scenario_results = ScenarioEvaluator.run_all_scenarios_experiment()
        scalability_results = ScalabilityBenchmark.run_benchmark()

        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        report_dict = {
            "title": "CyberTwinAI Research & Experimental Evaluation Report",
            "timestamp": now_str,
            "1_experimental_setup": {
                "active_scenario_assets": len(twin_state.get("assets", [])),
                "q_learning_hyperparameters": q_results["hyperparameters"],
                "random_seed": q_results["random_seed"]
            },
            "2_training_results": q_results["training_metrics"],
            "3_evaluation_results": q_results["evaluation_metrics"],
            "4_algorithm_comparison": bench_results,
            "5_scenario_evaluations": scenario_results,
            "6_scalability_benchmark": scalability_results,
            "7_technical_limitations": [
                "Tabular Q-learning state space grows exponentially with large asset counts; deep reinforcement learning (DQN/PPO) or state abstraction is required for massive networks.",
                "Nmap XML ingestion provides periodic state discovery updates rather than real-time continuous packet streaming.",
                "CVSS and vulnerability matching models simulated exploitable conditions based on software metadata; the system performs no active socket exploitation.",
                "Synthetic scalability networks use simplified subnet models and cannot capture all edge configurations of physical enterprise topologies.",
                "Reinforcement learning policy convergence depends on reward function design, exploration decay rate, and network connectivity density."
            ]
        }

        # Format Markdown Report
        md_content = f"""# 🛡️ CyberTwinAI — Experimental Evaluation & Validation Report
*Generated on:* `{now_str}`

---

## 1. Experimental Setup & Configuration
- **Network Assets Count:** `{report_dict['1_experimental_setup']['active_scenario_assets']}`
- **Random Seed:** `{report_dict['1_experimental_setup']['random_seed']}`
- **Q-Learning Parameters:**
  - Episodes: `{q_results['hyperparameters']['episodes']}`
  - Learning Rate (alpha): `{q_results['hyperparameters']['alpha']}`
  - Discount Factor (gamma): `{q_results['hyperparameters']['gamma']}`
  - Initial Epsilon (epsilon): `{q_results['hyperparameters']['initial_epsilon']}`
  - Final Epsilon (epsilon_final): `{q_results['hyperparameters']['final_epsilon']}`

---

## 2. Q-Learning Training & Deterministic Evaluation Results

### Exploration Training (epsilon > 0)
- **Training Success Rate:** `{q_results['training_metrics']['training_success_rate']}%`
- **Average Reward:** `{q_results['training_metrics']['average_reward']}`
- **Max Reward:** `{q_results['training_metrics']['max_reward']}`
- **Min Reward:** `{q_results['training_metrics']['min_reward']}`
- **Average Steps to Target:** `{q_results['training_metrics']['average_steps']}`
- **Training Time:** `{q_results['training_metrics']['training_time_sec']}s`

### Deterministic Policy Evaluation (epsilon = 0.0)
- **Evaluation Success Rate:** `{q_results['evaluation_metrics']['evaluation_success_rate']}%`
- **Evaluation Avg Reward:** `{q_results['evaluation_metrics']['evaluation_average_reward']}`
- **Evaluation Avg Steps:** `{q_results['evaluation_metrics']['evaluation_average_steps']}`
- **Evaluation Execution Time:** `{q_results['evaluation_metrics']['evaluation_time_sec']}s`

---

## 3. Algorithm Comparison Benchmark (BFS vs. Dijkstra vs. Q-Learning)
| Algorithm | Paradigm | Path Length | Exec Time (s) | Target Reached | Metric / Reward |
| :--- | :--- | :---: | :---: | :---: | :---: |
"""

        for algo in bench_results.get("benchmark_algorithms", []):
            md_content += f"| **{algo['algorithm']}** | {algo['paradigm']} | `{algo['path_length']}` | `{algo['execution_time_sec']}` | `{'YES' if algo['success'] else 'NO'}` | `{algo['cost_or_reward']}` |\n"

        md_content += f"""
> **Research Fairness Context:** {bench_results.get('research_fairness_summary', '')}

---

## 4. Multi-Scenario & What-If Quantitative Defense Evaluation
"""

        for s_name, s_data in scenario_results.items():
            md_content += f"### Scenario: {s_name}\n"
            md_content += f"- **Assets:** `{s_data['asset_count']}` | **Vulnerabilities:** `{s_data['vulnerability_count']}` | **Avg Risk:** `{s_data['average_risk_score']}`\n"
            md_content += f"- **BFS Target Reached:** `{'YES' if s_data['bfs_target_reached'] else 'NO'}` | **Q-Learning Success Rate:** `{s_data['qlearning_success_rate']}%`\n"

            if s_data.get("what_if_evaluations"):
                md_content += "- **What-If Simulations:**\n"
                for w in s_data["what_if_evaluations"]:
                    md_content += f"  - Defense `{w['defense_action']}` on `{w['target']}` ({w['parameter']}): Risk `{w['risk_before']}` ➔ `{w['risk_after']}` (Reduction: `-{w['risk_reduction']}` pts, Broken Paths: `{w['paths_broken']}`)\n"
            md_content += "\n"

        md_content += """---

## 5. Synthetic Network Scalability Benchmark
| Synthetic Network Assets | Nodes | Edges | Graph Const. (s) | BFS Time (s) | Dijkstra Time (s) | Q-Train Time (s) | Total Time (s) |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
"""

        for s in scalability_results:
            md_content += f"| `{s['asset_count']}` | `{s['node_count']}` | `{s['edge_count']}` | `{s['graph_construction_time_sec']}` | `{s['bfs_time_sec']}` | `{s['dijkstra_time_sec']}` | `{s['q_learning_training_time_sec']}` | `{s['total_benchmark_time_sec']}` |\n"

        md_content += """
---

## 6. Technical Limitations & Disclosures
"""
        for lim in report_dict["7_technical_limitations"]:
            md_content += f"1. {lim}\n"

        exp_dir = os.path.join("data", "experiments")
        os.makedirs(exp_dir, exist_ok=True)

        json_path = os.path.join(exp_dir, "research_report.json")
        md_path = os.path.join(exp_dir, "research_report.md")

        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(report_dict, f, indent=2)

        with open(md_path, "w", encoding="utf-8") as f:
            f.write(md_content)

        return {
            "json_report": json_path,
            "md_report": md_path,
            "report_data": report_dict
        }
