"""
CyberTwinAI Scalability Evaluation Module.
Generates controlled synthetic Digital Twin networks of varying asset counts (10 to 250)
and measures execution time scaling across twin construction, graph building, reachability, BFS, Dijkstra, and Q-Learning.
"""

import time
import os
import json
import random
from backend.core import DigitalTwinEngine, ReachabilityModel
from backend.knowledge_graph import DigitalTwinKnowledgeGraph
from backend.ai.attack_simulator import QAttackAgent, BaselinePathfinders

class ScalabilityBenchmark:
    """
    Evaluates execution scaling on synthetic Digital Twin topologies.
    NO real network packets or physical network scans are executed.
    """

    SIZES = [10, 25, 50, 100, 250]

    @staticmethod
    def generate_synthetic_twin_state(size=10):
        """Generates synthetic Digital Twin state with N assets."""
        random.seed(42 + size)
        assets = []
        services = []
        vulnerabilities = []

        for i in range(1, size + 1):
            aid = f"AST-SYNTH-{i:03d}"
            sub_id = (i % 5) + 1
            ip = f"192.168.{sub_id}.{i % 250 + 1}"
            dev_type = "Server" if i % 4 == 0 else ("Router" if i == 1 else "Workstation")
            os_name = "Linux Ubuntu 22.04" if i % 2 == 0 else "Windows Server 2022"

            assets.append({
                "asset_id": aid,
                "hostname": f"host-synth-{i:03d}.local",
                "ip_address": ip,
                "mac_address": f"52:54:00:12:{i//256:02x}:{i%256:02x}",
                "device_type": dev_type,
                "os": os_name,
                "status": "Online",
                "importance": "Critical" if dev_type == "Server" else "Moderate",
                "open_ports_count": 2,
                "first_seen": "2026-10-01 00:00:00",
                "last_seen": "2026-10-08 12:00:00",
                "risk_score": round(30.0 + (i % 60), 1),
                "risk_level": "High" if i % 3 == 0 else "Moderate"
            })

            # Add services
            services.append({
                "service_id": f"SRV-{aid}-80",
                "asset_id": aid,
                "port": 80,
                "protocol": "tcp",
                "name": "http",
                "product": "Apache httpd",
                "version": "2.4.41"
            })
            services.append({
                "service_id": f"SRV-{aid}-22",
                "asset_id": aid,
                "port": 22,
                "protocol": "tcp",
                "name": "ssh",
                "product": "OpenSSH",
                "version": "8.2p1"
            })

            # Add vulnerabilities to some nodes
            if i % 3 == 0:
                vulnerabilities.append({
                    "cve_id": f"CVE-2026-SYNTH-{i:04d}",
                    "asset_id": aid,
                    "title": f"Synthetic Vulnerability on Host {i}",
                    "severity": "Critical" if i % 6 == 0 else "High",
                    "cvss": 9.8 if i % 6 == 0 else 7.5,
                    "affected_service": "http",
                    "affected_version": "2.4.41",
                    "hostname": f"host-synth-{i:03d}.local",
                    "ip_address": ip
                })

        return {
            "assets": assets,
            "services": services,
            "vulnerabilities": vulnerabilities,
            "risks": []
        }

    @staticmethod
    def run_benchmark():
        """Runs scalability benchmark across synthetic network sizes."""
        benchmark_results = []

        for size in ScalabilityBenchmark.SIZES:
            # 1. Twin State Construction
            t0 = time.time()
            twin_state = ScalabilityBenchmark.generate_synthetic_twin_state(size)
            t_twin = round(time.time() - t0, 5)

            # 2. Knowledge Graph Construction
            t0 = time.time()
            kg = DigitalTwinKnowledgeGraph(twin_state)
            graph = kg.get_graph()
            t_graph = round(time.time() - t0, 5)

            # 3. Reachability Calculation
            t0 = time.time()
            status, reason, conf = ReachabilityModel.evaluate_reachability(
                twin_state["assets"][0],
                twin_state["assets"][-1]
            )
            t_reach = round(time.time() - t0, 5)

            # 4. BFS Execution Time
            t0 = time.time()
            bfs_res = BaselinePathfinders.run_bfs(twin_state)
            t_bfs = round(time.time() - t0, 5)

            # 5. Dijkstra Execution Time
            t0 = time.time()
            dijkstra_res = BaselinePathfinders.run_dijkstra(twin_state)
            t_dijkstra = round(time.time() - t0, 5)

            # 6. Q-Learning Training & Evaluation Time
            t0_train = time.time()
            agent = QAttackAgent(twin_state)
            agent.train(episodes=30)
            t_ql_train = round(time.time() - t0_train, 5)

            t0_eval = time.time()
            eval_res = agent.evaluate_agent(episodes=5)
            t_ql_eval = round(time.time() - t0_eval, 5)

            entry = {
                "asset_count": size,
                "node_count": graph.number_of_nodes(),
                "edge_count": graph.number_of_edges(),
                "twin_construction_time_sec": t_twin,
                "graph_construction_time_sec": t_graph,
                "reachability_calculation_time_sec": t_reach,
                "bfs_time_sec": t_bfs,
                "dijkstra_time_sec": t_dijkstra,
                "q_learning_training_time_sec": t_ql_train,
                "q_learning_evaluation_time_sec": t_ql_eval,
                "total_benchmark_time_sec": round(t_twin + t_graph + t_reach + t_bfs + t_dijkstra + t_ql_train + t_ql_eval, 4)
            }
            benchmark_results.append(entry)

        # Save to data/experiments/scalability_results.json
        exp_dir = os.path.join("data", "experiments")
        os.makedirs(exp_dir, exist_ok=True)
        res_filepath = os.path.join(exp_dir, "scalability_results.json")
        with open(res_filepath, "w", encoding="utf-8") as f:
            json.dump(benchmark_results, f, indent=2)

        return benchmark_results
