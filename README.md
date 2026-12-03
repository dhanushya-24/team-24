# CyberTwinAI: A Cognitive Cybersecurity Digital Twin Platform

[![Python Version](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12-blue.svg)](https://www.python.org/)
[![UI Framework](https://img.shields.io/badge/interface-Streamlit%201.62-red.svg)](https://streamlit.io/)
[![Graph Analytics](https://img.shields.io/badge/graph-NetworkX%203.6-orange.svg)](https://networkx.org/)
[![Cryptographic Guard](https://img.shields.io/badge/crypto-AES--256--GCM-green.svg)](https://cryptography.io/)
[![License](https://img.shields.io/badge/license-Academic%20Evaluation-lightgrey.svg)]()

CyberTwinAI is an offline, research-grade cybersecurity digital twin platform designed for network topology discovery modeling, evidence-based vulnerability assessment, transparent deterministic risk intelligence, and offline reinforcement learning (RL) attack path simulation.

---

## 📌 1. Project Overview & Problem Statement

Modern enterprise networks face rapid configuration shifts and expanding attack surfaces. Conventional static vulnerability scanners report isolated findings without topological context, while active penetration testing on production systems introduces operational hazards, downtime risks, and potential data corruption.

**CyberTwinAI solves this problem by providing a non-destructive digital twin replica of the monitored network.** By ingesting offline Nmap XML scan snapshots or structured configuration files, the platform constructs an in-memory graph representing hosts, subnets, and listening services. Security analysts can evaluate reachability, simulate multi-hop lateral movement using offline Q-learning, benchmark AI traversal against classical shortest-path algorithms (BFS and Dijkstra), and test virtual defensive remediations—all without transmitting a single packet to real infrastructure.

---

## 🎯 2. Objectives & Key Features

- **Ingestion & Data Quality:** Automated Nmap XML parsing with schema validation, 0-byte file detection, host deduplication, and atomic rollback on corrupt data.
- **Digital Twin Modeling:** Graph-theoretic network topology construction using NetworkX, capturing Layer 2/3 reachability boundaries.
- **Evidence-Based Vulnerability Assessment:** Tri-state finding classification (`CONFIRMED`, `POTENTIAL`, `UNVERIFIED`) tied to verified service banners and CPEs.
- **Transparent Risk Scoring:** Bounded $0\text{--}100$ host risk formulation tracing vulnerability severity, port exposure, and critical service factors.
- **Offline AI Attack Simulation:** Multi-agent Q-learning evaluating lateral movement with action masking, distinct endpoints, and structured timelines.
- **Baseline Algorithm Comparison:** Direct benchmarking against Breadth-First Search (BFS) and Dijkstra's algorithm on identical endpoints.
- **Least-Privilege RBAC:** Centralized role enforcement across `ADMIN`, `ANALYST`, and `VIEWER`, with automated data redaction for low-privilege users.
- **Auditable Security & Reporting:** Self-contained executive HTML reports, sanitized CSV finding exports, AES-256-GCM state encryption, and append-only audit trails.

---

## 💻 3. Technology Stack

| Layer | Technology | Version | Purpose in CyberTwinAI |
|---|---|---|---|
| **Language** | Python | 3.10 / 3.11 / 3.12 (Tested on 3.12.5) | Core platform logic, state modeling, and simulations |
| **Frontend / Dashboard** | Streamlit | $\ge 1.28.0$ (Installed: 1.62.0) | Interactive SOC dashboard, controls, and session routing |
| **Data Processing** | Pandas | $\ge 2.0.0$ (Installed: 3.0.5) | Tabular asset, vulnerability, and risk data transformations |
| **Data Visualization** | Plotly | $\ge 5.17.0$ (Installed: 7.0.0) | Risk distribution charts, convergence curves, and topology graphs |
| **Graph Modeling** | NetworkX | $\ge 3.0$ (Installed: 3.6.1) | Digital twin topology graph, BFS, and Dijkstra pathfinding |
| **Cryptography** | Cryptography | $\ge 41.0.0$ (Installed: 50.0.2) | AES-256-GCM authenticated encryption for state snapshots |
| **Persistence** | SQLite / MongoDB | Built-in / PyMongo $\ge 4.0.0$ | Relational history and document stores with automatic SQLite fallback |
| **Testing** | Unittest | Standard Library | Automated unit, regression, and cross-feature integration test suite |

---

## 🏛️ 4. System Architecture

```
                                  [ Nmap XML Scans / Demo Fixtures ]
                                                  │
                                                  ▼
                                       ┌───────────────────────┐
                                       │  Nmap Parser & Schema │
                                       │   Validation Layer    │
                                       └──────────┬────────────┘
                                                  │
                                                  ▼
       ┌────────────────────────┐      ┌───────────────────────┐      ┌────────────────────────┐
       │   Evidence-Based CVE   │◄────┤  Digital Twin Engine  ├─────►│  Transparent Bounded  │
       │    Matching Engine     │      │ (Graph & Asset State) │      │  Risk Intelligence    │
       └────────────────────────┘      └──────────┬────────────┘      └────────────────────────┘
                                                  │
                   ┌──────────────────────────────┴──────────────────────────────┐
                   ▼                                                             ▼
       ┌────────────────────────┐                                    ┌────────────────────────┐
       │ Offline AI Simulation  │                                    │ Centralized Role-Based │
       │  (Q-Learning & Baselines)                                   │ Access Control (RBAC)  │
       └────────────────────────┘                                    └────────────────────────┘
                   │                                                             │
                   ▼                                                             ▼
       ┌────────────────────────┐                                    ┌────────────────────────┐
       │ Executive HTML Reports │                                    │  Security Trust Layer  │
       │ & Sanitized CSV Export │                                    │  (AES-GCM & Audit Log) │
       └────────────────────────┘                                    └────────────────────────┘
```

The system comprises nine loosely coupled modules orchestrated by [`backend/core.py`](file:///C:/Users/dhanu/.gemini/antigravity/scratch/CyberTwinAI/backend/core.py):
1. **Parser & Ingestion (`backend/nmap_parser.py`):** Ingests and validates network telemetry.
2. **Topology & Graph Manager (`backend/topology.py`):** Maintains the NetworkX directed graph.
3. **Vulnerability Matcher (`backend/vulnerability_matcher.py`):** Performs evidence-based CVE correlation.
4. **Risk Intelligence (`backend/core.py`):** Calculates multi-factor deterministic risk scores.
5. **Attack Simulator (`backend/ai/attack_simulator.py`):** Houses the Q-learning agent and baseline pathfinders.
6. **Scenario Presets (`backend/scenarios.py`):** Provides 6 offline reproducible network topologies (including Routed Subnet Pivot).
7. **RBAC & Data Protection (`backend/security/`):** Manages role policies, redaction, and audit logging.
8. **Relational Storage (`backend/db_sqlite.py`):** Manages local persistence for scan snapshots.
9. **Dashboard (`app.py` & `backend/styles.css`):** Multi-page high-contrast SOC dark theme UI.

---

## 📡 5. Nmap Ingestion & Digital Twin Construction

The ingestion pipeline converts unstructured network discovery files into a connected digital twin:
1. **Validation & Sanitation:** Inspects input files for non-zero byte size, valid XML syntax, and required root `<nmaprun>` attributes.
2. **Atomic Rollback:** If validation fails, any in-flight state mutations are aborted and the existing digital twin state is preserved unchanged.
3. **Entity Extraction:** Hosts (`<host>`), IP addresses (`<address>`), MAC hardware addresses, open ports (`<port>`), and service banners (`<service name="..." product="..." version="...">`) are parsed.
4. **Topology Synthesis:** Nodes are initialized with unique IDs (`asset:AST-...`, `subnet:...`). Directed edges represent subnet connectivity and hosted services.

---

## 🔍 6. Vulnerability Matching & Risk Assessment

### Tri-State Finding Classification
- **CONFIRMED:** Matches where both the software product and the exact vulnerable version (or version range) are confirmed by service banners (e.g. `vsftpd 2.3.4` $\to$ CVE-2011-2523).
- **POTENTIAL:** Matches where product names align but version evidence is ambiguous or absent. Labeled as `"Audit Required"`.
- **UNVERIFIED:** Catalog rules where conditions are unmet; excluded from actionable attack risk.

### Deterministic Risk Formulation
Host risk is calculated on an auditable, bounded $0\text{--}100$ scale:
$$\text{Host Risk} = \min\left(100.0, (\text{VulnPts} + \text{PortExposurePts} + \text{CritServicePts}) \times \text{Importance} \times \text{Confidence} \times \text{Reachability}\right)$$
- **$\text{VulnPts}$ (Max 55.0):** Derived from highest CVSS score. Confirmed findings receive full $5.5\times$ weight; Potential findings receive 50% weight ($2.75\times$).
- **$\text{PortExposurePts}$ (Max 15.0):** $\min(\text{OpenPorts} \times 3.5, 15.0)$.
- **$\text{CritServicePts}$ (+15.0):** Added if sensitive ports (21, 22, 23, 445, 3389, 3306, 6667) are listening.
- **Multipliers:** Asset Criticality ($0.85\times$ to $1.25\times$), Reachability ($0.1\times$ to $1.0\times$), and Confidence ($0.0$ to $1.0$).

---

## 🤖 7. Q-Learning Simulation & Baseline Algorithms

### Reinforcement Learning Agent
- **State Representation:** Host location in topology and current privilege level (`NONE`, `USER`, `ROOT`).
- **Action Space:** `DISCOVER`, `EXPLOIT_SERVICE`, `PIVOT_LATERAL`, `PRIVILEGE_ESCALATE`, `STOP`.
- **Action Masking:** Prevents invalid actions (e.g., escalating privilege on a node without prior access).
- **Deterministic Endpoints:** Enforces strictly distinct, validated entry and target nodes.
- **Terminal States:** Categorized into `VALID_PATH_FOUND`, `NO_TOPOLOGICAL_PATH`, `AGENT_BUDGET_EXHAUSTED`, or `INVALID_CONFIGURATION`.

### Algorithmic Baselines
- **Breadth-First Search (BFS):** Computes unweighted minimum topological hop count.
- **Dijkstra's Algorithm:** Minimizes cumulative link resistance across weighted edges.
- **Q-Learning:** Maximizes learned cumulative reward, modeling multi-stage privilege accumulation.

---

## 🔒 8. RBAC & Data Protection

CyberTwinAI implements least-privilege role boundaries enforced at the backend:
- **`ADMIN`:** Full system control. Can import scans, load scenarios, configure encryption, and view raw unredacted data.
- **`ANALYST`:** Investigative authority. Can view topologies, execute attack simulations, run What-If defenses, and export reports. State-changing imports are locked.
- **`VIEWER`:** Executive/compliance review. Read-only access to summarized dashboards. Sensitive IP and MAC addresses are automatically sanitized (`10.0.X.X (Redacted)`). Execution buttons are locked.

---

## 🚀 9. Installation & Execution Instructions

### Prerequisites
- Python 3.10, 3.11, or 3.12 (Tested on Python 3.12.5).
- Git.

### Setup Steps
```bash
# 1. Clone repository
git clone https://github.com/dhanush-67/CyberTwinAI.git
cd CyberTwinAI

# 2. Create and activate virtual environment
# On Windows PowerShell:
python -m venv venv
.\venv\Scripts\Activate.ps1

# On Linux / macOS:
python3 -m venv venv
source venv/bin/activate

# 3. Install dependencies
pip install --upgrade pip
pip install -r requirements.txt

# 4. Launch the application
streamlit run app.py
```
Open your browser at `http://localhost:8501`.

---

## 🧪 10. Test Commands & Verified Results

All automated tests use Python's built-in `unittest` runner:

### Run Phase 9 Integration Suite (8 Tests)
```powershell
.\venv\Scripts\python -m unittest tests/test_final_integration_phase9.py
```
**Actual Output:**
```text
........
----------------------------------------------------------------------
Ran 8 tests in 5.069s

OK
```

### Run Multi-Phase Regression Suite (34 Tests)
```powershell
.\venv\Scripts\python -m unittest tests/test_final_integration_phase9.py tests/test_attack_simulation_phase8.py tests/test_nmap_reliability_phase7.py tests/test_rbac_enforcement_phase6.py tests/test_reports_and_export_phase4.py
```
**Actual Output:**
```text
..................................
----------------------------------------------------------------------
Ran 34 tests in 28.856s

OK
```

---

## ⚠️ 11. Limitations & Future Scope

### Current Limitations
1. **Passive Banner Fingerprinting:** Service version matching depends on Nmap banner strings and CPEs. OS-level backported security patches that preserve the upstream version string cannot be identified without authenticated host package audits.
2. **Topological Layer 2/3 Scope:** Reachability is modeled across subnet boundaries. Host-based firewalls (e.g. Windows Defender, local iptables rules) outside the twin model are not dynamically probed.
3. **Offline In-Memory Simulation:** The RL attack simulator operates strictly on the digital twin graph. No real-world network packets or offensive payloads are transmitted.

### Future Scope
- **Active Credentialed Auditing:** Ingesting authenticated Linux/Windows software manifests (deb, rpm, MSI) to resolve backported patches.
- **Deep Reinforcement Learning:** Extending discrete Q-tables to Deep Q-Networks (DQN) for complex networks exceeding 5,000 nodes.
- **Automated SIEM / SOAR Ingestion:** Integrating streaming syslog/CEF events to dynamically update host states in real time.
- **Cloud Infrastructure Mapping:** Native AWS/Azure VPC resource parsing via Terraform state or AWS Config.
