# 🛡️ CyberTwinAI — Experimental Evaluation & Validation Report
*Generated on:* `2026-10-31 12:02:46`

---

## 1. Experimental Setup & Configuration
- **Network Assets Count:** `2`
- **Random Seed:** `42`
- **Q-Learning Parameters:**
  - Episodes: `100`
  - Learning Rate (alpha): `0.1`
  - Discount Factor (gamma): `0.9`
  - Initial Epsilon (epsilon): `0.2`
  - Final Epsilon (epsilon_final): `0.01`

---

## 2. Q-Learning Training & Deterministic Evaluation Results

### Exploration Training (epsilon > 0)
- **Training Success Rate:** `97.0%`
- **Average Reward:** `99.25`
- **Max Reward:** `195.0`
- **Min Reward:** `0.0`
- **Average Steps to Target:** `1.08`
- **Training Time:** `0.005s`

### Deterministic Policy Evaluation (epsilon = 0.0)
- **Evaluation Success Rate:** `100.0%`
- **Evaluation Avg Reward:** `100.0`
- **Evaluation Avg Steps:** `1.0`
- **Evaluation Execution Time:** `0.001s`

---

## 3. Algorithm Comparison Benchmark (BFS vs. Dijkstra vs. Q-Learning)
| Algorithm | Paradigm | Path Length | Exec Time (s) | Target Reached | Metric / Reward |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **BFS (Breadth-First Search)** | Unweighted Shortest Path Discovery | `2` | `0.00499` | `YES` | `1.0` |
| **Dijkstra (Shortest Path)** | Weighted Minimum-Cost Path | `2` | `0.00537` | `YES` | `3.0` |
| **Q-Learning (Reinforcement Learning)** | Sequential Decision-Making Policy | `2` | `0.00432` | `YES` | `100.0` |

> **Research Fairness Context:** BFS and Dijkstra provide fast, exact graph solutions for unweighted and static weighted graphs. Q-Learning models dynamic state transitions (privileges, exploit attempts, defensive controls), learning an adaptive attack policy through interaction with the Digital Twin software model.

---

## 4. Multi-Scenario & What-If Quantitative Defense Evaluation
### Scenario: Flat Unsegmented
- **Assets:** `3` | **Vulnerabilities:** `5` | **Avg Risk:** `61.97`
- **BFS Target Reached:** `YES` | **Q-Learning Success Rate:** `100.0%`
- **What-If Simulations:**
  - Defense `PATCH_VULNERABILITY` on `gateway-router.local` (CVE-2023-38606): Risk `62.0` ➔ `61.1` (Reduction: `-0.9` pts, Broken Paths: `0`)
  - Defense `CLOSE_PORT` on `gateway-router.local` (Port 80): Risk `62.0` ➔ `51.6` (Reduction: `-10.4` pts, Broken Paths: `0`)

### Scenario: Enterprise Standard
- **Assets:** `3` | **Vulnerabilities:** `0` | **Avg Risk:** `4.9`
- **BFS Target Reached:** `NO` | **Q-Learning Success Rate:** `0.0%`
- **What-If Simulations:**
  - Defense `CLOSE_PORT` on `firewall-gateway.local` (Port 80): Risk `4.9` ➔ `4.9` (Reduction: `-0.0` pts, Broken Paths: `0`)

### Scenario: Metasploitable Lab
- **Assets:** `2` | **Vulnerabilities:** `8` | **Avg Risk:** `71.05`
- **BFS Target Reached:** `YES` | **Q-Learning Success Rate:** `100.0%`
- **What-If Simulations:**
  - Defense `PATCH_VULNERABILITY` on `attacker-entry-pc.local` (CVE-2023-38606): Risk `71.0` ➔ `70.0` (Reduction: `-1.0` pts, Broken Paths: `0`)
  - Defense `CLOSE_PORT` on `attacker-entry-pc.local` (Port 80): Risk `71.0` ➔ `59.2` (Reduction: `-11.8` pts, Broken Paths: `0`)

### Scenario: Compromised Workstation
- **Assets:** `2` | **Vulnerabilities:** `1` | **Avg Risk:** `25.8`
- **BFS Target Reached:** `YES` | **Q-Learning Success Rate:** `100.0%`
- **What-If Simulations:**
  - Defense `PATCH_VULNERABILITY` on `finance-pc-04.local` (CVE-2023-28252): Risk `25.8` ➔ `15.1` (Reduction: `-10.7` pts, Broken Paths: `0`)
  - Defense `CLOSE_PORT` on `finance-pc-04.local` (Port 80): Risk `25.8` ➔ `15.1` (Reduction: `-10.7` pts, Broken Paths: `0`)

### Scenario: Zero Trust Segmentation
- **Assets:** `2` | **Vulnerabilities:** `0` | **Avg Risk:** `2.2`
- **BFS Target Reached:** `NO` | **Q-Learning Success Rate:** `0.0%`
- **What-If Simulations:**
  - Defense `CLOSE_PORT` on `app-gateway-01.local` (Port 80): Risk `2.2` ➔ `2.2` (Reduction: `-0.0` pts, Broken Paths: `1`)

---

## 5. Synthetic Network Scalability Benchmark
| Synthetic Network Assets | Nodes | Edges | Graph Const. (s) | BFS Time (s) | Dijkstra Time (s) | Q-Train Time (s) | Total Time (s) |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `10` | `65` | `99` | `0.00613` | `0.009` | `0.01` | `0.00701` | `0.0321` |
| `25` | `160` | `323` | `0.0304` | `0.05849` | `0.05685` | `0.05036` | `0.1981` |
| `50` | `318` | `896` | `0.20228` | `0.25882` | `0.18256` | `0.11119` | `0.7579` |
| `100` | `635` | `2793` | `0.43171` | `0.88765` | `0.88688` | `0.37973` | `2.587` |
| `250` | `1585` | `14483` | `2.77403` | `5.04922` | `5.32461` | `2.90207` | `16.0569` |

---

## 6. Technical Limitations & Disclosures
1. Tabular Q-learning state space grows exponentially with large asset counts; deep reinforcement learning (DQN/PPO) or state abstraction is required for massive networks.
1. Nmap XML ingestion provides periodic state discovery updates rather than real-time continuous packet streaming.
1. CVSS and vulnerability matching models simulated exploitable conditions based on software metadata; the system performs no active socket exploitation.
1. Synthetic scalability networks use simplified subnet models and cannot capture all edge configurations of physical enterprise topologies.
1. Reinforcement learning policy convergence depends on reward function design, exploration decay rate, and network connectivity density.
