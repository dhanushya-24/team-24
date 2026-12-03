"""
CyberTwinAI Q-Learning Experimental Evaluation Module.
Calculates reproducible empirical metrics for Q-learning RL training and evaluation
on Digital Twin state representations.
"""

import time
import random
import os
import json
from backend.ai.attack_simulator import QAttackAgent

class QLearningEvaluator:
    """
    Experimental evaluation engine for Q-learning agent performance on Digital Twin topologies.
    Separates exploration training (epsilon > 0) from deterministic evaluation (epsilon = 0).
    """

    @staticmethod
    def run_experiment(twin_state, episodes=100, alpha=0.1, gamma=0.9, epsilon=0.2, random_seed=42):
        """
        Executes a reproducible Q-learning experiment and computes empirical metrics.
        """
        if random_seed is not None:
            random.seed(int(random_seed))

        episodes = int(episodes)
        agent = QAttackAgent(twin_state, alpha=alpha, gamma=gamma, epsilon=epsilon)

        t0_train = time.time()
        training_history = agent.train(episodes=episodes)
        training_time = round(time.time() - t0_train, 4)

        # Extract training metrics
        rewards = [h["reward"] for h in training_history]
        steps_list = [h["steps"] for h in training_history]
        successful_episodes = [h for h in training_history if h.get("target_reached")]
        failed_episodes = [h for h in training_history if not h.get("target_reached")]

        successful_steps = [h["steps"] for h in successful_episodes]
        shortest_path = min(successful_steps) if successful_steps else 0
        longest_path = max(successful_steps) if successful_steps else 0

        final_eps = training_history[-1]["exploration_rate"] if training_history else epsilon
        eps_decay = round((epsilon - final_eps) / max(episodes, 1), 5)

        training_success_rate = round((len(successful_episodes) / max(episodes, 1)) * 100, 2)
        avg_reward = round(sum(rewards) / max(len(rewards), 1), 2)
        max_reward = round(max(rewards), 2) if rewards else 0.0
        min_reward = round(min(rewards), 2) if rewards else 0.0
        avg_steps = round(sum(steps_list) / max(len(steps_list), 1), 2)

        # Separate deterministic greedy evaluation (epsilon = 0.0)
        t0_eval = time.time()
        eval_metrics = agent.evaluate_agent(episodes=20)
        eval_time = round(time.time() - t0_eval, 4)

        results = {
            "random_seed": random_seed,
            "hyperparameters": {
                "episodes": episodes,
                "alpha": float(alpha),
                "gamma": float(gamma),
                "initial_epsilon": float(epsilon),
                "final_epsilon": float(final_eps),
                "epsilon_decay": float(eps_decay)
            },
            "training_metrics": {
                "total_episodes": episodes,
                "successful_attack_episodes": len(successful_episodes),
                "failed_attack_episodes": len(failed_episodes),
                "training_success_rate": training_success_rate,
                "average_reward": avg_reward,
                "max_reward": max_reward,
                "min_reward": min_reward,
                "average_steps": avg_steps,
                "shortest_successful_path": shortest_path,
                "longest_successful_path": longest_path,
                "training_time_sec": training_time,
                "rewards_per_episode": rewards
            },
            "evaluation_metrics": {
                "evaluation_episodes": eval_metrics["evaluation_episodes"],
                "evaluation_success_rate": eval_metrics["success_rate"],
                "evaluation_average_reward": eval_metrics["avg_reward"],
                "evaluation_average_steps": eval_metrics["avg_steps"],
                "evaluation_time_sec": eval_time
            }
        }

        # Save result to data/experiments/qlearning_results.json
        exp_dir = os.path.join("data", "experiments")
        os.makedirs(exp_dir, exist_ok=True)
        res_filepath = os.path.join(exp_dir, "qlearning_results.json")
        with open(res_filepath, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2)

        return results
