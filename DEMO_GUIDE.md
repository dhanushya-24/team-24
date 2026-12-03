# CyberTwinAI — Demonstration & Evaluation Guide

This guide provides a step-by-step walkthrough for demonstrating CyberTwinAI during an academic review, viva, or technical evaluation. It uses controls, filenames, and scenarios that exist directly within the codebase.

---

## 📋 1. Prerequisites & Launch Instructions

### Prerequisites
- Python 3.10, 3.11, or 3.12 (Tested on Python 3.12.5)
- Standard modern web browser (Chrome, Edge, Firefox)

### Launch Commands

**On Windows (PowerShell):**
```powershell
# Navigate to the project root directory
cd C:\Users\dhanu\.gemini\antigravity\scratch\CyberTwinAI

# Activate the virtual environment
.\venv\Scripts\Activate.ps1

# Launch the Streamlit application
streamlit run app.py
```

**On Linux / macOS:**
```bash
cd /path/to/CyberTwinAI
source venv/bin/activate
streamlit run app.py
```

The application will start and automatically open in your default browser at:
**`http://localhost:8501`**

---

## 🖥️ 2. Recommended Demonstration Walkthrough

### Step 1: Default Overview & Synthetic Baseline
1. In the sidebar, verify the active role is set to **`ADMIN`** (the default).
2. Look at the top banner and header badge:
   - Notice the purple badge: **`🧪 DEMO (SYNTHETIC)`**.
   - Notice the info banner: *"Synthetic Demo Environment Active: Monitored topology is generated from offline synthetic demo data (`data/demo_data.json`). Real network telemetry is not active."*
3. Observe the KPI cards on the **OVERVIEW** page:
   - **Total Assets:** `3`
   - **Online Assets:** `3`
   - **Open Ports:** `4`
   - **Services:** `4`
   - **Vulnerabilities:** Count of detected demo CVEs.
   - **Average Risk:** Average risk score across the 3 assets.
4. Scroll down to review the **Asset Risk Score Overview** bar chart and **Vulnerability Severity Distribution** donut chart.

---

### Step 2: Nmap XML Scan Ingestion & Data Quality
1. In the sidebar under **⚙️ Data Mode**, select **`Scan Import (XML)`**.
2. Set the dropdown parameters:
   - **Source:** `Nmap XML Scan`
   - **File:** `data/scan.xml` (contains actual scanned Metasploitable2 and Ubuntu host records)
   - **Replace (not merge):** Checked
3. Click the **📥 Import** button in the sidebar.
4. **Expected Outcome:**
   - The app refreshes.
   - The top banner switches to green: **`📡 Real Scan Import Mode Active`** (`data/scan.xml`).
   - The header badge switches to cyan: **`📡 REAL SCAN (XML)`**.
5. In the sidebar under **📍 Navigate**, click **`ASSETS`**:
   - Inspect the **Nmap Scan Import Summary** card:
     - **Mode:** `REPLACE MODE`
     - **Assets Imported:** `2` hosts (`AST-19216856101` and `AST-19216856102`)
     - **Open Ports / Services:** `24` services discovered
     - **Confirmed Vulnerabilities:** `3` confirmed findings
     - **Potential Vulnerabilities:** `1` candidate finding
   - Inspect the asset table below showing IP addresses, open port lists, and hostnames.

---

### Step 3: Evidence-Based Vulnerability Assessment
1. In the sidebar under **📍 Navigate**, click **`VULNERABILITIES`**.
2. Review the top KPI cards:
   - **Confirmed Findings:** Findings verified by exact product and version banner matches.
   - **Potential (Unverified Version):** Findings requiring local patch verification.
   - **Critical CVSS / High CVSS:** Severity breakdowns.
3. Use the **🔍 Analyst Finding Filters**:
   - Set **Status Filter** to `CONFIRMED`.
   - Observe `vsftpd 2.3.4` (CVE-2011-2523, CVSS 9.8 Critical).
   - Expand the finding to review the **Matching Evidence**: shows that the service banner explicitly confirmed version `2.3.4`, which contains the known backdoor.
   - Set **Status Filter** to `POTENTIAL`.
   - Observe findings tagged with *"Audit Required: Version evidence ambiguous or absent."*

---

### Step 4: Transparent Risk Intelligence Engine
1. In the sidebar under **📍 Navigate**, click **`RISK`**.
2. Review the **Deterministic Risk Formula** disclosure:
   $$\text{Risk} = \min(100.0, (\text{VulnPts} + \text{PortExposurePts} + \text{CritServicePts}) \times \text{Importance} \times \text{Confidence} \times \text{Reachability})$$
3. Expand the card for host `metasploitable.local` (`AST-19216856101`):
   - Review contributing factors:
     - Vulnerability Points (derived from confirmed CVEs)
     - Port Exposure Points (open port count multiplier)
     - Critical Service Points (presence of listening administrative services)
     - Asset Criticality Multiplier
     - Reachability Weight

---

### Step 5: Offline AI Attack Simulation
1. In the sidebar under **📍 Navigate**, click **`AI ATTACK SIMULATION`**.
2. Notice the top badge: **`STRICTLY LOCAL SIMULATION`** (0 external sockets).
3. Under **🎯 Simulation Endpoints Configuration**:
   - **Entry Point:** Select `AST-19216856101 (metasploitable.local)`
   - **Target Asset:** Select `AST-19216856102 (ubuntu-workstation.local)`
   - Notice the green checkmark: *"✓ Valid Simulation Configuration: Distinct entry and target endpoints selected."*
4. Under **⚙️ Q-Learning Hyperparameters**:
   - Set **Training Episodes:** `50` (or `20` for instant execution)
   - Leave Alpha (`0.1`), Gamma (`0.9`), and Epsilon (`0.2`) at defaults.
5. Click **⚡ Execute AI Attack Simulation**.
6. **Expected Outcome:**
   - Training runs offline in memory.
   - A success message displays duration and evaluated success rate.
   - The **Simulation Timeline** populates step-by-step:
     - `SIMULATED_INITIAL_ACCESS`
     - `PIVOT_LATERAL` / `EXPLOIT_SERVICE`
     - `PRIVILEGE_ESCALATE`
     - Notice each card displays the `is_simulated = True` indicator.
   - The **Convergence Trajectory** and **Learned Q-Table & Policy Matrix** are rendered below.

---

### Step 6: Comparative Baseline Pathfinding (RL vs. BFS vs. Dijkstra)
1. On the same **AI ATTACK SIMULATION** page, scroll down to **⚖️ Section F: Baseline Pathfinding Evaluation**.
2. Click **📊 Run Single-Topology Algorithm Comparison**.
3. **Expected Outcome:**
   - Three side-by-side comparative cards appear:
     - **Breadth-First Search (BFS):** Displays shortest **Hop Count** and unweighted traversal path.
     - **Dijkstra's Algorithm:** Displays **Weighted Path Cost** based on link difficulty.
     - **Q-Learning Agent (RL):** Displays **Learned Cumulative Reward** incorporating multi-stage privilege escalation states.
   - Explanatory footnotes highlight that RL reward and graph path cost measure fundamentally different security objectives.

---

### Step 7: Topology Scenarios Switcher
1. In the sidebar under **🌐 Scenario**, select **`Segmented Subnet Topology`**.
2. The digital twin transitions to a multi-subnet topology separating DMZ servers from an isolated internal corporate database.
3. Return to **AI ATTACK SIMULATION**:
   - Set the entry to the DMZ web host and target to the isolated database host.
   - Click **Run Single-Topology Algorithm Comparison**.
   - Observe that BFS, Dijkstra, and Q-learning honestly report **BLOCKED / NO PATH ❌** due to network isolation.

---

### Step 8: RBAC & Data Redaction Verification
1. In the sidebar, change **👤 Role** from `ADMIN` to **`VIEWER`**.
2. **Observe UI Restrictions:**
   - Scenario selection and Data Mode controls are now locked/disabled.
   - Red notice indicates: *"Mode: Locked · Requires ADMIN"*.
   - A purple **`👁️ VIEWER`** role badge appears with a permissions summary.
3. In the sidebar under **📍 Navigate**, notice restricted pages (`ATTACK PATHS`, `DEFENSIVE ENGINE`, `SECURITY & TRUST LAYER`) are hidden from navigation.
4. Click **`ASSETS`**:
   - All IP addresses in the table are sanitized to: **`10.0.X.X (Redacted)`**.
   - MAC addresses display: **`XX:XX:XX:XX:XX:XX (Redacted)`**.
   - Hostnames display: **`Monitored Host #1`**, etc.
5. Click **`AI ATTACK SIMULATION`**:
   - The **Execute AI Attack Simulation** button is disabled.
   - An explanatory caption informs the user: *"🔒 Simulation execution and state mutation are restricted for VIEWER."*

---

### Step 9: Report Generation & Export
1. In the sidebar under **📍 Navigate**, click **`REPORTS`** (still as `VIEWER`).
2. Notice the **Run Full Research Evaluation** button is locked: *"🔒 Running automated research evaluations requires ANALYST or ADMIN role."*
3. Click **📊 Download Vulnerability Findings (CSV)**:
   - Open the downloaded CSV file in Excel or a text editor.
   - Confirm that the `ip_address` column contains `10.0.X.X (Redacted)`.
4. Switch **👤 Role** back to **`ADMIN`** in the sidebar.
5. On the **REPORTS** page, re-download **📊 Download Vulnerability Findings (CSV)**:
   - Open the new CSV file.
   - Confirm unredacted IP addresses (`192.168.56.101`, `192.168.56.102`) are present.
6. Click **📄 Download Executive Assessment Report (HTML)**:
   - Open the downloaded `.html` report in your browser.
   - Verify it contains the executive summary, asset inventory, confirmed CVEs, and the complete technical methodology and limitations disclosure.

---

## 🛠️ 3. Troubleshooting & FAQ

| Issue / Symptom | Root Cause | Solution |
|---|---|---|
| `ModuleNotFoundError` on launch | Virtual environment is not activated. | Run `.\venv\Scripts\Activate.ps1` (Windows) or `source venv/bin/activate` (Linux/Mac) before running Streamlit. |
| Port 8501 is already in use | Another Streamlit instance is running. | Run `streamlit run app.py --server.port 8502` to use an alternate port. |
| Scan import button does nothing | Current role is set to `VIEWER` or `ANALYST`. | Switch role to `ADMIN` in the sidebar. State-changing imports require admin authority. |
| Simulation reports "Select distinct endpoints" | Entry and target dropdowns point to the same asset ID. | Select two distinct assets from the dropdown menus. |
| SQLite database locked error | Background test or concurrent thread holds file handle. | Restart the Streamlit server; the app will recover gracefully from `data/cybertwin.db`. |
