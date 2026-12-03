# CyberTwinAI — Academic Figure Specifications & Architectural Diagrams

This document specifies six architectural, procedural, and visual figures designed for academic papers, project reports, thesis chapters, and presentation slides. Each specification reflects the actual implementation in CyberTwinAI, adhering to strict technical boundaries (e.g. offline execution, in-memory graph models, zero live attack sockets).

---

## FIG 1 — CyberTwinAI Overall System Architecture

### 1. Purpose & Caption
- **Caption:** *Figure 1: Modular architecture of the CyberTwinAI cognitive cybersecurity digital twin platform, showing decoupled data ingestion, graph-theoretic twin construction, reinforcement learning simulation, role-based access control, and reporting layers.*
- **Academic Purpose:** Serves as the primary system block diagram illustrating how external telemetry files, in-memory processing engines, and user-facing presentation layers interact through defined APIs.

### 2. Main Components & Workflow Stages
- **Data Ingestion Tier:** Nmap XML parser, JSON schema validator, duplicate merger, and atomic rollback guard.
- **Core Digital Twin Tier:** Directed NetworkX graph engine, Layer 2/3 reachability evaluator, asset-service state store, and SQLite relational persistence.
- **Intelligence & Analytics Tier:**
  - *Evidence-Based Vulnerability Matcher:* Tri-state classifier (`CONFIRMED`, `POTENTIAL`, `UNVERIFIED`).
  - *Transparent Risk Calculator:* Bounded 0–100 deterministic risk engine.
  - *Offline Attack Simulator:* Q-learning agent, BFS pathfinder, Dijkstra algorithm, and What-If counterfactual engine.
- **Security & Governance Tier:** Centralized RBAC manager, data minimization/redaction filter (`TopologyProtector`), AES-256-GCM crypto manager, and append-only audit logger (`AuditLogger`).
- **Presentation Tier:** Streamlit SOC dashboard, interactive Plotly visualizers, and HTML/CSV exporters.

### 3. Diagrammatic Flow & Relationships
```
[ Nmap XML Scans / JSON Datasets ]
               │
               ▼
┌──────────────────────────────┐
│  Ingestion & Data Quality    │  <-- Schema Validation, 0-Byte Guard, Atomic Rollback
└──────────────┬───────────────┘
               │
               ▼
┌──────────────────────────────┐
│  Digital Twin Engine (Graph) │  <-- In-Memory NetworkX Directed Graph (L2/L3 Topology)
└──────┬───────────────┬───────┘
       │               │
       ▼               ▼
┌──────────────┐┌──────────────┐
│ Tri-State    ││ Bounded Risk │
│ CVE Matcher  ││ Engine (0-100│
└──────┬───────┘└──────┬───────┘
       │               │
       └───────┬───────┘
               ▼
┌──────────────────────────────┐
│ Offline AI Attack Simulator  │  <-- Q-Learning, BFS, Dijkstra (Strictly In-Memory)
└──────────────┬───────────────┘
               │
               ▼
┌──────────────────────────────┐
│ Security & RBAC Guard Layer  │  <-- Least-Privilege Enforcement & Data Redaction
└──────────────┬───────────────┘
               │
               ▼
┌──────────────────────────────┐
│ Streamlit SOC UI & Exporters │  <-- Dark Dashboard, HTML Reports & Sanitized CSVs
└──────────────────────────────┘
```

### 4. Important Labels & Design Guidelines
- **Labels:** `Offline Input`, `In-Memory Graph`, `Tri-State Classification`, `Deterministic 0-100 Risk`, `Zero-Socket AI Simulation`, `RBAC Filter`, `Role-Sanitized Output`.
- **Layout:** Vertical layered stack with unidirectional data flow from top (ingestion) to bottom (presentation).
- **Implementation Checks:** Ensure the AI simulator is labeled *strictly offline/in-memory*—no live exploitation or external network communication takes place.

---

## FIG 2 — Network Data Ingestion and Digital Twin Construction

### 1. Purpose & Caption
- **Caption:** *Figure 2: Procedural pipeline for Nmap XML scan parsing, data validation, entity reconciliation, and NetworkX digital twin graph construction with atomic rollback protection.*
- **Academic Purpose:** Explains how raw scanner artifacts are converted into structured graph representations while maintaining data integrity.

### 2. Main Components & Workflow Stages
1. **Input Intake:** User triggers upload of `data/scan.xml` or custom XML file.
2. **Phase 1 Validation:** 
   - 0-byte file check (`os.path.getsize > 0`).
   - Well-formed XML syntax check (`ET.parse`).
   - Schema verification (root element must be `<nmaprun>`).
3. **Rollback Decision:**
   - *If invalid:* Raise validation exception, abort import transaction, restore previous twin state, log failure.
   - *If valid:* Proceed with parsing.
4. **Entity Extraction:**
   - Extract `<host>` elements, IPv4/IPv6 addresses, MAC addresses, and hostnames.
   - Extract `<port>` numbers, protocols (TCP/UDP), states (Open/Closed), service names, products, and banner version strings.
5. **Entity Deduplication:** Match on IP/MAC to merge duplicate host records into standardized asset objects (`AST-IP...`).
6. **Graph Construction:**
   - Instantiate NetworkX `DiGraph`.
   - Add asset nodes (`asset:AST-...`) with attributes (importance, OS, status).
   - Add service nodes (`service:...`) and link to parent hosts via `HOSTS_SERVICE` edges.
   - Connect assets to subnet nodes (`subnet:...`) via `CONNECTS_TO` edges based on CIDR membership.
7. **Persistence:** Commit updated digital twin state to SQLite (`data/cybertwin.db`) and bump version (`twin_version += 1`).

### 3. Diagrammatic Flow & Relationships
```
[ Raw Nmap XML Scan File ]
            │
            ▼
┌───────────────────────────┐
│ File & Syntax Validation  │
└───────────┬───────────────┘
            │
    Is Valid XML & Schema?
      ├── NO ──► [ Abort Transaction & Trigger Atomic State Rollback ]
      │
     YES
      │
      ▼
┌───────────────────────────┐
│ Host & Service Parsing    │
└───────────┬───────────────┘
            │
            ▼
┌───────────────────────────┐
│ Entity Deduplication      │ (Merge duplicate IPs, preserve port arrays)
└───────────┬───────────────┘
            │
            ▼
┌───────────────────────────┐
│ NetworkX Graph Assembly   │ (Asset Nodes, Service Nodes, Subnet Edges)
└───────────┬───────────────┘
            │
            ▼
┌───────────────────────────┐
│ Version Bump & SQLite DB  │ (twin_version += 1, update twin_state)
└───────────────────────────┘
```

### 4. Important Labels & Design Guidelines
- **Labels:** `0-Byte Guard`, `Syntax Check`, `Schema Guard`, `Atomic Rollback`, `Host Extraction`, `Banner Parsing`, `Subnet Inference`, `Version Bump`.
- **Layout:** Decision flowchart with a branch for error-handling and atomic rollback.

---

## FIG 3 — Vulnerability Matching and Risk Assessment Workflow

### 1. Purpose & Caption
- **Caption:** *Figure 3: Evidence-based vulnerability correlation and deterministic bounded risk formulation workflow, highlighting the tri-state matching logic and multi-factor host scoring mechanism.*
- **Academic Purpose:** Demonstrates how the digital twin moves beyond simple port counting to evidence-backed CVE matching and transparent, auditable risk calculations.

### 2. Main Components & Workflow Stages
- **Input:** Extracted services with port, protocol, product name, and version string.
- **Vulnerability Correlation Logic:**
  - *Condition 1:* Service name/product matches catalog rule AND version string satisfies vulnerable version comparison $\to$ **`CONFIRMED`** finding (full CVSS weight).
  - *Condition 2:* Service product matches catalog rule BUT version banner is missing, generic, or ambiguous $\to$ **`POTENTIAL`** finding (50% CVSS weight, labeled "Audit Required").
  - *Condition 3:* Catalog rule evaluated but specific prerequisites not satisfied $\to$ **`UNVERIFIED`** (0 points, excluded from actionable risk).
- **Deterministic Risk Scoring Pipeline:**
  - Accumulate Vulnerability Points: $5.5 \times \text{CVSS}_{\max}$ for confirmed findings; $2.75 \times \text{CVSS}_{\max}$ for potential findings (capped at 55.0 pts).
  - Accumulate Port Exposure Points: $\min(\text{OpenPorts} \times 3.5, 15.0\text{ pts})$.
  - Accumulate Critical Service Points: $+15.0\text{ pts}$ if sensitive administrative ports (21, 22, 23, 445, 3389, 3306, 6667) are active.
  - Multipliers: Multiply base points by Asset Criticality ($0.85\times$ to $1.25\times$), Reachability Weight ($0.1\times$ to $1.0\times$), and Confidence factor ($0.0$ to $1.0$).
  - Boundary: Clamp result to $[0.0, 100.0]$.

### 3. Diagrammatic Flow & Relationships
```
[ Discovered Service Banners & CPEs ]
                 │
                 ▼
┌──────────────────────────────────────┐
│  Evidence-Based CVE Rule Matcher     │
└──────────────┬───────────────────────┘
               │
   ┌───────────┼───────────┐
   ▼           ▼           ▼
CONFIRMED   POTENTIAL   UNVERIFIED
 (Exact      (Banner     (Excluded)
 Version)   Ambiguous)
   │           │           │
   ▼           ▼           ▼
[Full CVSS] [50% CVSS]  [0 Points]
   │           │
   └─────┬─────┘
         ▼
┌──────────────────────────────────────┐
│  Base Vulnerability Points (Max 55)  │
└────────────────┬─────────────────────┘
                 │
                 ▼
┌──────────────────────────────────────┐
│  + Port Exposure Points (Max 15)     │
│  + Critical Service Points (+15)     │
└────────────────┬─────────────────────┘
                 │
                 ▼
┌──────────────────────────────────────┐
│  Apply Multipliers:                  │
│  × Asset Criticality (0.85 - 1.25)   │
│  × Reachability Weight (0.1 - 1.0)   │
│  × Confidence Factor (0.0 - 1.0)     │
└────────────────┬─────────────────────┘
                 │
                 ▼
┌──────────────────────────────────────┐
│  Bound to [0.0 - 100.0] Host Risk    │
└──────────────────────────────────────┘
```

### 4. Important Labels & Design Guidelines
- **Labels:** `Product Banner`, `CVE Rule`, `Exact Version Check`, `Confirmed (5.5x)`, `Potential (2.75x)`, `Open Port Weight`, `Critical Ports`, `Deterministic Bounding`.
- **Layout:** Two-tier horizontal diagram: top tier depicts tri-state matching; bottom tier depicts mathematical risk accumulation.

---

## FIG 4 — Q-Learning Simulation Workflow

### 1. Purpose & Caption
- **Caption:** *Figure 4: Offline Q-learning attack simulation workflow showing endpoint validation, state-action space definition, action masking, reward shaping, and comparative benchmarking against BFS and Dijkstra.*
- **Academic Purpose:** Explains the reinforcement learning mechanics, action masking rules, and algorithmic baseline comparisons.

### 2. Main Components & Workflow Stages
1. **Endpoint Initialization:** User selects Entry Host and Target Host from graph nodes.
2. **Validation Guard:** Checks that entry and target are distinct ($E \neq T$) and exist in topology. Rejects identical nodes immediately.
3. **State & Action Modeling:**
   - *State:* Tuple of $(\text{Current Host}, \text{Privilege Level} \in \{\text{NONE}, \text{USER}, \text{ROOT}\})$.
   - *Action Space:* `DISCOVER`, `EXPLOIT_SERVICE`, `PIVOT_LATERAL`, `PRIVILEGE_ESCALATE`, `STOP`.
4. **Action Masking:** Masks illegal transitions (e.g. pivoting without reachability, escalating without initial user privilege).
5. **Bellman Q-Value Update:**
   $$Q(s, a) \leftarrow Q(s, a) + \alpha \left[ r + \gamma \max_{a'} Q(s', a') - Q(s, a) \right]$$
6. **Episode Termination & Evaluation:**
   - Checks termination: Target breached, budget exhausted, or invalid state.
   - Evaluates policy deterministically ($\epsilon = 0$) over test episodes.
   - Outputs outcome category (`VALID_PATH_FOUND`, `NO_TOPOLOGICAL_PATH`, `AGENT_BUDGET_EXHAUSTED`, `INVALID_CONFIGURATION`).
7. **Algorithmic Baseline Benchmarking:**
   - Runs BFS for shortest topological hop-count.
   - Runs Dijkstra for minimum weighted edge traversal cost.
   - Contrasts BFS Hop Count, Dijkstra Path Cost, and Q-learning Learned Reward on identical endpoints.

### 3. Diagrammatic Flow & Relationships
```
[ Topology Graph & Selected Endpoints (Entry != Target) ]
                           │
                           ▼
             ┌───────────────────────────┐
             │ Distinct Endpoint Guard   │
             └─────────────┬─────────────┘
                           │
                           ▼
             ┌───────────────────────────┐
             │ State-Action Initialization│
             └─────────────┬─────────────┘
                           │
             ┌─────────────┴─────────────┐
             ▼                           ▼
┌─────────────────────────┐ ┌─────────────────────────┐
│ Q-Learning RL Training  │ │ Baseline Graph Searches │
│ - Action Masking        │ │ - BFS (Hop Count)       │
│ - Bellman Updates       │ │ - Dijkstra (Link Cost)  │
│ - Multi-Stage Privileges│ └────────────┬────────────┘
└────────────┬────────────┘              │
             │                           │
             ▼                           ▼
┌─────────────────────────┐ ┌─────────────────────────┐
│ Deterministic Eval      │ │ Algorithmic Metric      │
│ (Epsilon = 0 Exploitation)│ Integration (Hop vs Cost)│
└────────────┬────────────┘ └────────────┬────────────┘
             │                           │
             └─────────────┬─────────────┘
                           ▼
             ┌───────────────────────────┐
             │ Multi-Metric Comparison   │
             │ & Timeline Visualization  │
             └───────────────────────────┘
```

### 4. Important Labels & Design Guidelines
- **Labels:** `Endpoint Guard`, `Action Masking`, `Bellman Value Iteration`, `Epsilon Greedy`, `BFS Hop Count`, `Dijkstra Weighted Cost`, `Cumulative Reward`.
- **Layout:** Split-flow architecture running RL learning on the left and deterministic graph search on the right, merging into a unified comparative dashboard.

---

## FIG 5 — CyberTwinAI Dashboard Overview

### 1. Purpose & Caption
- **Caption:** *Figure 5: Functional wireframe layout of the CyberTwinAI Streamlit SOC dashboard, highlighting the multi-role navigation sidebar, top telemetry provenance banner, KPI summary cards, interactive graph views, and report download controls.*
- **Academic Purpose:** Serves as a UI reference diagram illustrating the information hierarchy, role-based controls, and analytical visualization panels.

### 2. Main Components & Layout Panes
- **Left Sidebar:**
  - Brand header (`🛡️ CyberTwin`).
  - Role switcher dropdown (`ADMIN`, `ANALYST`, `VIEWER`) with active capabilities expander.
  - Page navigation radio group (`OVERVIEW`, `ASSETS`, `VULNERABILITIES`, `RISK`, `AI ATTACK SIMULATION`, `REPORTS`, etc.).
  - Scenario topology preset dropdown.
  - Data Mode selector (`Demo (Synthetic)` vs. `Scan Import (XML)`).
  - System status panel with twin version and refresh controls.
- **Top Header:**
  - Application title and subtitle.
  - Data Provenance Badge (`🧪 DEMO (SYNTHETIC)` vs. `📡 REAL SCAN (XML)`).
  - System status pill (`● System Online`).
- **Main Operational Area (Dynamic per Page):**
  - *Overview:* 6-column KPI metric cards (Total Assets, Online Assets, Open Ports, Services, Vulnerabilities, Average Risk).
  - *Visual Analytics:* Asset risk bar chart and vulnerability severity donut chart.
  - *Simulation Interface:* Endpoint selectors, hyperparameter sliders, simulation execution buttons, timeline cards, and convergence plots.
  - *Report Downloads:* Role-aware HTML and CSV download buttons with technical limitation disclosures.

### 3. Wireframe Layout Diagram
```
┌─────────────────┬──────────────────────────────────────────────────────────────┐
│ 🛡️ CyberTwin    │  CyberTwin — Cybersecurity Digital Twin     [DEMO/REAL BADGE]│
│ Digital Twin    │  Network Asset Monitoring & AI Attack Simulation             │
├─────────────────┼──────────────────────────────────────────────────────────────┤
│ 👤 Role: ADMIN  │ ┌───────┐ ┌───────┐ ┌───────┐ ┌───────┐ ┌───────┐ ┌────────┐ │
│ 📍 Navigate:    │ │Assets │ │Online │ │Ports  │ │Svcs   │ │Vulns  │ │Avg Risk│ │
│  • OVERVIEW     │ │  3    │ │  3    │ │  4    │ │  4    │ │  2    │ │ 42.5   │ │
│  • ASSETS       │ └───────┘ └───────┘ └───────┘ └───────┘ └───────┘ └────────┘ │
│  • VULNS        │                                                              │
│  • RISK         │ ┌───────────────────────────┐  ┌───────────────────────────┐ │
│  • SIMULATION   │ │   Asset Risk Distribution │  │   Vulnerability Severity  │ │
│  • REPORTS      │ │   (Interactive Bar Chart) │  │   (Interactive Donut)     │ │
│                 │ └───────────────────────────┘  └───────────────────────────┘ │
│ 🌐 Scenario     │                                                              │
│ ⚙️ Data Mode    │ ┌──────────────────────────────────────────────────────────┐ │
│ 📡 System Info  │ │   Evidence Table / Simulation Timeline / Download Area   │ │
│ (Twin v1)       │ └──────────────────────────────────────────────────────────┘ │
└─────────────────┴──────────────────────────────────────────────────────────────┘
```

### 4. Important Labels & Design Guidelines
- **Labels:** `Sidebar Brand`, `Role Selector`, `Mode Badge`, `KPI Metric Row`, `Analytics Viewport`, `Timeline Area`.
- **Layout:** Two-column split layout (narrow left sidebar, wide responsive main body) reflecting Streamlit's architecture.

---

## FIG 6 — Functional Testing Workflow

### 1. Purpose & Caption
- **Caption:** *Figure 6: Multi-tiered automated validation framework of CyberTwinAI, spanning compilation checks, unit tests, regression suites, and cross-feature integration testing.*
- **Academic Purpose:** Documents the verification methodology that ensures reproducible test results and data consistency.

### 2. Main Components & Workflow Stages
1. **Compilation Layer:** Static syntax check across all Python modules using `py_compile`.
2. **Unit Testing Layer:**
   - XML parsing and schema validation tests (`test_nmap_reliability_phase7.py`).
   - Vulnerability matching and rule accuracy tests (`test_vuln_accuracy_regression.py`).
   - Deterministic risk calculation and factor tracing tests (`test_cybertwin.py`).
3. **Simulation & Algorithm Testing Layer:**
   - Endpoint distinctness and validation tests (`test_simulation_endpoints_and_actions.py`).
   - Action masking and privilege transition tests.
   - Multi-scenario benchmark reproducibility tests (`test_simulation_benchmarks.py`).
4. **Security & RBAC Enforcement Layer:**
   - Multi-role permission matrix tests (`test_rbac_matrix.py`, `test_rbac_enforcement_phase6.py`).
   - Data minimization and IP redaction verification (`TopologyProtector`).
   - AES-256-GCM authenticated encryption and audit log tests (`test_security_trust_layer.py`).
5. **Phase 9 End-to-End Integration Layer (`test_final_integration_phase9.py`):**
   - Full lifecycle test: Demo baseline $\to$ Scan ingestion $\to$ Atomic rollback on corruption $\to$ RBAC permission boundaries $\to$ Role-redacted CSV/HTML export $\to$ Offline attack simulation execution.

### 3. Diagrammatic Flow & Relationships
```
[ CyberTwinAI Source Modules ]
              │
              ▼
┌─────────────────────────────┐
│ 1. Syntax & Compilation     │  --> py_compile (app.py, core.py, simulator.py)
└─────────────┬───────────────┘
              │
              ▼
┌─────────────────────────────┐
│ 2. Unit Testing Layer       │  --> Nmap Parser, CVE Matcher, Risk Formulas
└─────────────┬───────────────┘
              │
              ▼
┌─────────────────────────────┐
│ 3. Algorithmic Simulation   │  --> Distinct Endpoints, Action Masking, BFS/Dijkstra
└─────────────┬───────────────┘
              │
              ▼
┌─────────────────────────────┐
│ 4. Security & RBAC Suite    │  --> Role Enforcement, IP Redaction, AES-GCM
└─────────────┬───────────────┘
              │
              ▼
┌─────────────────────────────┐
│ 5. End-to-End Integration   │  --> Full User Journey, Rollback, Role-Aware Export
└─────────────┬───────────────┘
              │
              ▼
┌─────────────────────────────┐
│ 34 Passing Regression Tests │  --> Zero Regressions, Validated Test Logs
└─────────────────────────────┘
```

### 4. Important Labels & Design Guidelines
- **Labels:** `Syntax Gate`, `Component Unit Tests`, `Algorithmic Benchmarks`, `RBAC Enforcement`, `End-to-End Integration`, `34 Verified Tests`.
- **Layout:** Vertical funnel progression showing how code passes from static compilation down to full integration testing.
