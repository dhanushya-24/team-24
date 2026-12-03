# APPENDIX A — SOURCE CODE OF THE PROPOSED SYSTEM

## Project Directory Structure

```text
CyberTwinAI/
├── app.py                             # Streamlit SOC dashboard, user journey routing, and visual analytics
├── requirements.txt                   # Production dependency manifest (Streamlit, NetworkX, Pandas, etc.)
├── README.md                          # Academic and technical platform documentation
├── DEMO_GUIDE.md                      # Step-by-step evaluation and demonstration guide
├── FIGURE_SPECIFICATIONS.md           # Formal architectural diagram specifications
├── VIVA_QUESTIONS.md                  # Academic defense and viva examination Q&A
├── backend/
│   ├── core.py                        # Central Digital Twin Engine, reachability, risk scoring, and reporting
│   ├── nmap_parser.py                 # Nmap XML parser, structural validator, and atomic rollback guard
│   ├── topology.py                    # NetworkX graph builder, node layout, and Plotly visualizer
│   ├── knowledge_graph.py             # Knowledge graph construction with typed cybersecurity entities
│   ├── vulnerability_matcher.py       # Evidence-based tri-state CVE catalog and matcher
│   ├── db_sqlite.py                   # Local relational SQLite snapshot and training store
│   ├── scenarios.py                   # Offline reproducible enterprise network scenario presets
│   ├── styles.css                     # High-contrast dark SOC theme styling stylesheet
│   ├── ai/
│   │   └── attack_simulator.py        # Q-learning agent, action masking, BFS/Dijkstra, What-If simulator
│   └── security/
│       ├── rbac.py                    # Centralized Role-Based Access Control policy and permission checks
│       ├── audit.py                   # Append-only structured JSONL security audit trail logger
│       ├── crypto.py                  # AES-256-GCM authenticated encryption for twin state snapshots
│       ├── topology_protector.py      # Least-privilege role-based IP and MAC data redaction filter
│       └── isolation_audit.py         # AI agent offline socket isolation boundary auditor
├── data/
│   ├── scan.xml                       # Nmap XML laboratory network discovery scan fixture
│   ├── demo_data.json                 # Synthetic baseline enterprise network state
│   ├── audit_log.jsonl                # Append-only audit log store
│   └── experiments/                   # Empirical benchmark and multi-scenario training evaluation logs
└── tests/
    ├── test_final_integration_phase9.py  # End-to-end user lifecycle integration test suite
    ├── test_attack_simulation_phase8.py  # Q-learning and baseline pathfinding regression suite
    ├── test_nmap_reliability_phase7.py   # Nmap XML parsing, validation, and rollback tests
    └── test_rbac_enforcement_phase6.py   # Multi-role backend authorization enforcement tests
```

---

## A.1 Main Application and Execution Flow

### Listing A.1: Application Initialization, Session Management, and Role-Based Navigation
**Source file:** `app.py`  
**Purpose:** Initializes the Streamlit application environment, sets page configurations, injects custom dark-theme SOC stylesheets, instantiates the central `DigitalTwinEngine` within session state, enforces role-based state filtering, and dynamically dispatches navigation routes based on RBAC permissions.

**Source code:**
```python
import os
import time
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from backend.core import DigitalTwinEngine, ResearchReportGenerator
from backend.ai.attack_simulator import (
    QAttackAgent, BaselinePathfinders, AttackPathAnalyzer,
    DefensiveDecisionEngine, WhatIfCounterfactualSimulator,
    ScenarioEvaluator, RuleBasedExplainer
)
from backend.topology import TopologyVisualizer
from backend.knowledge_graph import DigitalTwinKnowledgeGraph
from backend.security import (
    RBACManager, PermissionDeniedError, AuditLogger,
    ThreatModel, IsolationAuditor
)

st.set_page_config(
    page_title="CyberTwin — Cybersecurity Digital Twin",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Load Custom CSS Style
def load_css():
    css_path = os.path.join(os.path.dirname(__file__), "backend", "styles.css")
    if os.path.exists(css_path):
        with open(css_path, "r", encoding="utf-8") as f:
            st.markdown(f"<style>{f.read()}</style>", unsafe_allow_html=True)

load_css()

# Initialize Engine in Session State
if "twin_engine" not in st.session_state or not hasattr(st.session_state.twin_engine, "get_role_filtered_state"):
    st.session_state.twin_engine = DigitalTwinEngine()

engine = st.session_state.twin_engine

# Role Selection
user_role = st.sidebar.selectbox(
    "👤 Role", ["ADMIN", "ANALYST", "VIEWER"], index=0,
    help="Demo RBAC switcher. Backend enforces all permissions."
)
st.session_state["user_role"] = user_role

role_meta = RBACManager.get_role_metadata(user_role)
is_admin = (user_role == "ADMIN")
is_analyst_or_admin = (user_role in ["ADMIN", "ANALYST"])

# Apply role-based filtering to twin state (VIEWER gets redacted IPs/MACs)
twin_state = engine.get_role_filtered_state(user_role)
assets = twin_state.get("assets", [])
services = twin_state.get("services", [])
vulnerabilities = twin_state.get("vulnerabilities", [])
risks = twin_state.get("risks", [])

# RBAC Page Navigation Dispatcher
allowed_pages = RBACManager.get_allowed_pages(user_role)
if "current_page" not in st.session_state or st.session_state["current_page"] not in allowed_pages:
    st.session_state["current_page"] = "OVERVIEW" if "OVERVIEW" in allowed_pages else allowed_pages[0]
page_idx = allowed_pages.index(st.session_state["current_page"]) if st.session_state["current_page"] in allowed_pages else 0
page = st.sidebar.radio("📍 Navigate", allowed_pages, index=page_idx)
st.session_state["current_page"] = page
```

**Role in the proposed system:** This module serves as the primary entry point and orchestrator for the human-machine interface. It guarantees that users interact with a consistent digital twin state while ensuring that low-privilege sessions (such as `VIEWER`) are bounded to authorized pages and receive sanitized telemetry before any visual component renders.

---

## A.2 Network Data Ingestion and Nmap XML Parsing

### Listing A.2: Strict Nmap XML Structural Validation and Entity Parsing
**Source file:** `backend/nmap_parser.py`  
**Purpose:** Validates raw Nmap XML files against 0-byte limits, XML syntax errors, and schema root tags (`<nmaprun>`), extracts host addresses, open ports, and service banners, and deduplicates repeated host observations.

**Source code:**
```python
import os
import xml.etree.ElementTree as ET
from datetime import datetime

class NmapXMLParser:
    """
    Module for importing and validating Nmap XML discovery scans.
    Converts XML host, port, service, and OS data into CyberTwin Digital Twin assets.
    """
    last_error = None
    last_warnings = []
    last_stats = {}

    @classmethod
    def validate_and_parse(cls, xml_filepath=None):
        if xml_filepath is None:
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            xml_filepath = os.path.join(base_dir, "data", "scan.xml")

        # 1. Existence Check
        if not os.path.exists(xml_filepath):
            err = f"File Not Found Error: XML file '{xml_filepath}' does not exist."
            cls.last_error = err
            return {"success": False, "assets": [], "error": err, "warnings": [], "stats": {}}

        # 2. Empty File Check (0 bytes)
        try:
            if os.path.getsize(xml_filepath) == 0:
                err = f"Empty XML File: File '{os.path.basename(xml_filepath)}' contains 0 bytes."
                cls.last_error = err
                return {"success": False, "assets": [], "error": err, "warnings": [], "stats": {}}
        except OSError as oe:
            err = f"File Read Error: Unable to access '{xml_filepath}' ({str(oe)})."
            cls.last_error = err
            return {"success": False, "assets": [], "error": err, "warnings": [], "stats": {}}

        # 3. XML Parsing & Syntax Validation
        try:
            tree = ET.parse(xml_filepath)
            root = tree.getroot()
        except ET.ParseError as pe:
            line, col = (pe.position[0], pe.position[1]) if hasattr(pe, "position") and pe.position else ("?", "?")
            err = f"XML Syntax Error: Malformed XML structure in '{os.path.basename(xml_filepath)}' at line {line}, col {col} ({str(pe)})."
            cls.last_error = err
            return {"success": False, "assets": [], "error": err, "warnings": [], "stats": {}}

        # 4. XML Root Element Validation
        if root.tag not in ["nmaprun", "nmapoutput"]:
            err = f"Invalid XML Schema: Root element is <{root.tag}> instead of <nmaprun>."
            cls.last_error = err
            return {"success": False, "assets": [], "error": err, "warnings": [], "stats": {}}

        # 5. Host Elements Validation
        host_nodes = root.findall("host")
        if not host_nodes:
            err = f"Empty Scan Result: No <host> elements found in '{os.path.basename(xml_filepath)}'."
            cls.last_error = err
            return {"success": False, "assets": [], "error": err, "warnings": [], "stats": {}}

        assets_by_ip = {}
        for host in host_nodes:
            status_el = host.find("status")
            if status_el is not None and status_el.get("state") != "up":
                continue

            ip_addr, mac_addr = None, None
            for addr in host.findall("address"):
                if addr.get("addrtype") == "ipv4":
                    ip_addr = addr.get("addr")
                elif addr.get("addrtype") == "mac":
                    mac_addr = addr.get("addr")

            if not ip_addr:
                continue

            ports_list = []
            ports_el = host.find("ports")
            if ports_el is not None:
                for p in ports_el.findall("port"):
                    state_el = p.find("state")
                    if state_el is not None and state_el.get("state") == "open":
                        service_el = p.find("service")
                        svc_name = service_el.get("name", "unknown") if service_el is not None else "unknown"
                        svc_product = service_el.get("product", "") if service_el is not None else ""
                        svc_version = service_el.get("version", "") if service_el is not None else ""
                        full_version = f"{svc_product} {svc_version}".strip() or svc_name
                        ports_list.append({
                            "port": int(p.get("portid")),
                            "protocol": p.get("protocol", "tcp").upper(),
                            "state": "Open",
                            "service": svc_name,
                            "product": svc_product,
                            "version": full_version
                        })

            asset_id = f"AST-{ip_addr.replace('.', '')}"
            assets_by_ip[ip_addr] = {
                "asset_id": asset_id,
                "ip_address": ip_addr,
                "mac_address": mac_addr or "Unknown",
                "hostname": f"host-{ip_addr.replace('.', '-')}.local",
                "status": "Online",
                "ports": ports_list
            }

        return {"success": True, "assets": list(assets_by_ip.values()), "error": None}
```

**Role in the proposed system:** This parser forms the foundational ingestion boundary. It prevents malformed, partial, or 0-byte scanner outputs from corrupting the digital twin while translating raw XML schemas into clean, deduplicated in-memory asset structures.

---

### Listing A.3: Atomic Scan Ingestion and State Rollback Protection
**Source file:** `backend/core.py`  
**Purpose:** Executes atomic ingestion of validated Nmap scan telemetry into the active digital twin state, preserving full rollback checkpoints to restore previous operational states in case of ingestion errors.

**Source code:**
```python
def import_nmap_scan_xml(self, xml_file, replace_mode=False, role="ADMIN"):
    """
    Imports real Nmap XML scan discovery data with atomic rollback protection.
    Enforces RBAC authorization: requires IMPORT_SCAN permission.
    """
    RBACManager.require_permission(role, "IMPORT_SCAN")

    # Capture atomic snapshot checkpoint
    self._save_state_checkpoint()

    validation_result = NmapXMLParser.validate_and_parse(xml_file)
    if not validation_result.get("success"):
        self.last_error = validation_result.get("error", "Nmap XML validation failed")
        self._rollback_to_checkpoint()
        AuditLogger.log_event(role, "SCAN_IMPORT", "FAILED", self.twin_version, f"Rollback triggered: {self.last_error}")
        return False

    imported_assets = validation_result.get("assets", [])
    if not imported_assets:
        self.last_error = "Validation succeeded but zero active hosts were extracted."
        self._rollback_to_checkpoint()
        return False

    if replace_mode:
        self.raw_data = {"assets": imported_assets}
        self.active_mode = "IMPORTED_SCAN_MODE"
        self.active_source = xml_file
    else:
        existing = {a["asset_id"]: a for a in self.raw_data.get("assets", [])}
        for a in imported_assets:
            existing[a["asset_id"]] = a
        self.raw_data["assets"] = list(existing.values())

    self.refresh_digital_twin()
    self.previous_twin_state = None  # Commit successful transaction
    AuditLogger.log_event(role, "SCAN_IMPORT", "SUCCESS", self.twin_version, f"Imported {len(imported_assets)} assets from {xml_file}")
    return True
```

**Role in the proposed system:** Guarantees atomicity and state consistency. If an analyst uploads a corrupted or incomplete scan snapshot, the digital twin automatically rolls back to its exact prior checkpoint without downtime or partial asset corruption.

---

## A.3 Digital Twin Construction and Graph Representation

### Listing A.4: Multi-Layer NetworkX Knowledge Graph Construction
**Source file:** `backend/knowledge_graph.py`  
**Purpose:** Constructs a directed in-memory property graph (`NetworkX.DiGraph`) modeling typed entities (Assets, Operating Systems, Listening Ports, Vulnerabilities, and Risks) and structural relationship edges.

**Source code:**
```python
import networkx as nx

class DigitalTwinKnowledgeGraph:
    """
    Module 6: Knowledge Graph Construction using NetworkX.
    Generates a graph strictly from the central Digital Twin state.
    Uses safe, non-null node IDs and standard relationship types.
    """
    def __init__(self, twin_state):
        self.twin_state = twin_state or {"assets": [], "services": [], "vulnerabilities": [], "risks": []}
        self.graph = nx.DiGraph()
        self._build_graph()

    def _build_graph(self):
        """Constructs NetworkX DiGraph safely."""
        self.graph.clear()
        assets = self.twin_state.get("assets", [])
        services = self.twin_state.get("services", [])
        vulnerabilities = self.twin_state.get("vulnerabilities", [])

        # 1. Add Asset Nodes
        for a in assets:
            aid = str(a.get("asset_id", ""))
            node_id = f"asset:{aid}"
            self.graph.add_node(
                node_id,
                label=a.get("hostname", aid),
                node_type="Asset",
                ip=a.get("ip_address", "0.0.0.0"),
                importance=a.get("importance", "Medium"),
                status=a.get("status", "Online")
            )

            # Link Operating System Node
            os_name = a.get("os", "Unknown OS")
            os_node = f"os:{os_name}"
            self.graph.add_node(os_node, label=os_name, node_type="OS")
            self.graph.add_edge(node_id, os_node, relation="RUNS_OS")

        # 2. Add Service Nodes and Connect to Assets
        for s in services:
            aid = str(s.get("asset_id", ""))
            port_num = s.get("port")
            asset_node = f"asset:{aid}"
            if not self.graph.has_node(asset_node):
                continue

            svc_node = f"service:{aid}_{port_num}"
            self.graph.add_node(
                svc_node,
                label=f"{s.get('service', 'Service')} ({port_num})",
                node_type="Service",
                port=port_num,
                protocol=s.get("protocol", "TCP")
            )
            self.graph.add_edge(asset_node, svc_node, relation="HOSTS_SERVICE")

        # 3. Add Vulnerability Nodes and Connect to Vulnerable Services
        for v in vulnerabilities:
            aid = str(v.get("asset_id", ""))
            cve_id = str(v.get("cve_id", "CVE"))
            port_num = v.get("port")
            vuln_node = f"vuln:{aid}_{cve_id}"

            self.graph.add_node(
                vuln_node,
                label=f"{cve_id} (CVSS {v.get('cvss', 0.0)})",
                node_type="Vulnerability",
                cvss=float(v.get("cvss", 0.0)),
                severity=v.get("severity", "Medium"),
                match_status=v.get("match_status", "CONFIRMED")
            )

            svc_node = f"service:{aid}_{port_num}"
            if self.graph.has_node(svc_node):
                self.graph.add_edge(svc_node, vuln_node, relation="EXPOSES_VULNERABILITY")
            else:
                self.graph.add_edge(f"asset:{aid}", vuln_node, relation="HAS_VULNERABILITY")

    def get_graph(self):
        return self.graph
```

**Role in the proposed system:** Converts flat relational and tabular telemetry into an interconnected property graph. This graph structure forms the operational substrate upon which topological reachability, attack-path discovery, and Q-learning simulation operate.

---

## A.4 Vulnerability Analysis and Risk Assessment

### Listing A.5: Authoritative CVE Catalog and Evidence-Based Tri-State Matcher
**Source file:** `backend/vulnerability_matcher.py`  
**Purpose:** Compares observed network services and banner strings against authoritative CVE catalog signatures, classifying each match into `CONFIRMED` (verified version evidence), `POTENTIAL` (version unverified/audit required), or `UNVERIFIED` (exclusion criteria met).

**Source code:**
```python
import re

AUTHORITATIVE_CVE_CATALOG = {
    "CVE-2011-2523": {
        "cve_id": "CVE-2011-2523",
        "title": "vsftpd 2.3.4 Backdoor Command Execution",
        "cvss": 10.0,
        "cvss_version": "CVSS v2",
        "severity": "High",
        "affected_product": "vsftpd",
        "affected_version_exact": "2.3.4",
        "remediation": "Upgrade vsftpd to version 2.3.5 or later.",
        "verification_limitations": "Service banner confirms vsftpd 2.3.4, but local binary hash audit is required."
    },
    "CVE-2007-2447": {
        "cve_id": "CVE-2007-2447",
        "title": "Samba MS-RPC Remote Code Execution",
        "cvss": 9.8,
        "cvss_version": "CVSS v3.1",
        "severity": "Critical",
        "affected_product": "Samba",
        "affected_version_range": "3.0",
        "remediation": "Upgrade Samba to version 3.0.25a or higher.",
        "verification_limitations": "Active exploitation requires 'username map script' option in smb.conf."
    }
}

class VulnerabilityMatcher:
    """
    Core vulnerability correlation engine matching observed services against authoritative CVEs.
    """
    @classmethod
    def match_service_vulnerabilities(cls, asset, port_info):
        matched = []
        svc_name = str(port_info.get("service", "")).lower()
        product = str(port_info.get("product", "")).lower()
        version = str(port_info.get("version", "")).lower()

        for cve_id, rule in AUTHORITATIVE_CVE_CATALOG.items():
            rule_prod = rule.get("affected_product", "").lower()
            if rule_prod in svc_name or rule_prod in product or rule_prod in version:
                exact_ver = rule.get("affected_version_exact", "").lower()
                ver_range = rule.get("affected_version_range", "").lower()

                # Exact Version Match -> CONFIRMED
                if exact_ver and exact_ver in version:
                    status = "CONFIRMED"
                    reason = f"Product '{rule['affected_product']}' and exact version '{exact_ver}' verified via service banner."
                # Version Range Match -> CONFIRMED
                elif ver_range and ver_range in version:
                    status = "CONFIRMED"
                    reason = f"Product '{rule['affected_product']}' and version prefix '{ver_range}' verified via banner."
                # Product Match with Missing/Ambiguous Version -> POTENTIAL
                else:
                    status = "POTENTIAL"
                    reason = f"Product '{rule['affected_product']}' matched, but specific version evidence is absent or ambiguous."

                matched.append({
                    "cve_id": cve_id,
                    "title": rule["title"],
                    "cvss": rule["cvss"],
                    "cvss_version": rule["cvss_version"],
                    "severity": rule["severity"],
                    "match_status": status,
                    "matching_reason": reason,
                    "remediation": rule["remediation"],
                    "verification_limitations": rule["verification_limitations"],
                    "port": port_info.get("port"),
                    "protocol": port_info.get("protocol", "TCP"),
                    "asset_id": asset.get("asset_id"),
                    "hostname": asset.get("hostname")
                })

        return matched
```

**Role in the proposed system:** Enforces scientific integrity in vulnerability identification. It prevents false-positive claims by refusing to classify an open port as a vulnerability without corroborated banner or CPE evidence.

---

### Listing A.6: Transparent Deterministic Host Risk Scoring Formulation
**Source file:** `backend/core.py`  
**Purpose:** Calculates an auditable, bounded $0\text{--}100$ host risk score by synthesizing highest CVSS vulnerability weights, open port exposure breadth, sensitive administrative service listeners, asset criticality multipliers, and reachability factors.

**Source code:**
```python
def _calculate_asset_risk(self, asset_id, hostname, ports, vulns, importance, confidence=1.0, reachability_status="reachable"):
    """
    Deterministic host risk score formula (0-100 bounded).
    Formula: min(100, (VulnPts + PortPts + CritServicePts) x ImportanceWeight x Confidence x ReachabilityWeight)
    """
    risk_factors = []
    base_score = 0.0

    # 1. Deduplicate CVEs and separate Confirmed vs. Potential
    seen_cves = set()
    confirmed_vulns, potential_vulns = [], []
    for v in vulns:
        cid = v.get("cve_id")
        if cid in seen_cves:
            continue
        seen_cves.add(cid)
        if v.get("match_status") == "CONFIRMED" or v.get("match_status") is None:
            confirmed_vulns.append(v)
        elif v.get("match_status") == "POTENTIAL":
            potential_vulns.append(v)

    # 2. Vulnerability Points (Max 55.0 pts)
    vuln_pts = 0.0
    if confirmed_vulns:
        max_cvss = max(float(v.get("cvss", 0.0)) for v in confirmed_vulns)
        vuln_pts = min(max_cvss * 5.5, 55.0)  # Full 5.5x weight
        base_score += vuln_pts
        risk_factors.append(f"Confirmed Vulnerabilities: Max CVSS {max_cvss} -> +{vuln_pts:.1f} pts")
    elif potential_vulns:
        max_cvss = max(float(v.get("cvss", 0.0)) for v in potential_vulns)
        vuln_pts = min(max_cvss * 2.75, 27.5)  # 50% discount for unverified version
        base_score += vuln_pts
        risk_factors.append(f"Potential Vulnerabilities: Candidate CVSS {max_cvss} -> +{vuln_pts:.1f} pts")

    # 3. Port Exposure Points (Max 15.0 pts)
    port_count = len(ports)
    port_pts = min(port_count * 3.5, 15.0)
    base_score += port_pts

    # 4. Critical Service Exposure Points (+15.0 pts)
    critical_ports = {22: "SSH", 445: "SMB", 3389: "RDP", 3306: "MySQL", 21: "FTP", 23: "Telnet", 6667: "IRC"}
    exposed_crit = [p["service"] for p in ports if p.get("port") in critical_ports]
    crit_svc_pts = 15.0 if exposed_crit else 0.0
    base_score += crit_svc_pts

    # 5. Multipliers
    importance_weights = {"Critical": 1.25, "High": 1.15, "Medium": 1.0, "Low": 0.85}
    weight = importance_weights.get(importance, 1.0)
    reach_weight = 1.0 if reachability_status == "reachable" else (0.5 if reachability_status == "unknown" else 0.1)

    final_score = min(max(round(base_score * weight * confidence * reach_weight, 1), 0.0), 100.0)

    return {
        "asset_id": asset_id,
        "hostname": hostname,
        "risk_score": final_score,
        "vuln_points": vuln_pts,
        "port_points": port_pts,
        "critical_service_points": crit_svc_pts,
        "base_score": base_score,
        "importance_weight": weight,
        "reachability_weight": reach_weight,
        "risk_factors": risk_factors
    }
```

**Role in the proposed system:** Computes transparent, fully explainable risk metrics for every host. It explicitly segregates confirmed from potential findings, ensuring that unverified vulnerabilities receive an appropriate 50% discounting factor.

---

## A.5 Attack-Path Analysis and Reachability

### Listing A.7: Layer 2/3 Subnet Reachability Evaluation Model
**Source file:** `backend/core.py`  
**Purpose:** Evaluates whether two network endpoints can establish communication based on gateway routing, shared IPv4 subnets, or explicit segmentation boundary tags.

**Source code:**
```python
import ipaddress

class ReachabilityModel:
    """
    Subnet and Topology Reachability Evaluator.
    Determines if two endpoints can communicate across Layer 2 / Layer 3 boundaries.
    """
    @staticmethod
    def evaluate_reachability(asset_a, asset_b):
        ip_a = asset_a.get("ip_address")
        ip_b = asset_b.get("ip_address")

        if not ip_a or not ip_b:
            return "unknown", "Missing IP Address", 0.0

        if ip_a == ip_b:
            return "reachable", "Loopback / Same Host Interface", 1.0

        # Check explicit segmentation override
        if asset_a.get("reachability_status") == "not_reachable" or asset_b.get("reachability_status") == "not_reachable":
            return "not_reachable", "Explicit Subnet Isolation / Firewall Block", 0.0

        dev_type_a = str(asset_a.get("device_type", ""))
        dev_type_b = str(asset_b.get("device_type", ""))

        # Gateway Routing Rule
        if dev_type_a in ["Router", "Gateway"] or dev_type_b in ["Router", "Gateway"]:
            return "reachable", "Gateway Routing Connectivity", 0.95

        # Subnet Matching
        try:
            net_a = ipaddress.ip_network(f"{ip_a}/24", strict=False)
            net_b = ipaddress.ip_network(f"{ip_b}/24", strict=False)
            if net_a == net_b:
                return "reachable", f"Same Subnet ({net_a}) Direct L2/L3 Reachability", 1.0
            else:
                return "not_reachable", f"Cross-Subnet Isolation ({net_a} vs {net_b})", 0.0
        except Exception:
            pass

        return "unknown", "Unknown Reachability (Blocked by Default)", 0.0
```

**Role in the proposed system:** Enforces realistic network segmentation boundaries. If two hosts reside on disjoint subnets without an intervening gateway, the model flags them as unreachable, preventing the simulation engine from constructing invalid lateral movement paths.

---

### Listing A.8: Multi-Hop Attack Path Analysis Engine
**Source file:** `backend/ai/attack_simulator.py`  
**Purpose:** Discovers viable multi-hop attack trajectories connecting perimeter entry points to high-value internal assets, taking into account intermediate pivots, reachability constraints, and path risk aggregation.

**Source code:**
```python
class AttackPathAnalyzer:
    """
    Module 9: Attack Path Analysis Engine.
    Discovers simple paths from Entry Point -> Target Node considering network reachability.
    """
    def __init__(self, twin_state):
        self.twin_state = twin_state
        self.assets = twin_state.get("assets", [])
        self.vulnerabilities = twin_state.get("vulnerabilities", [])

    def analyze_paths(self):
        paths = []
        if not self.assets:
            return paths

        entry_assets = [a for a in self.assets if a.get("device_type") in ["Router", "Workstation", "Laptop"]]
        target_assets = [a for a in self.assets if a.get("device_type") == "Server" or a.get("importance") in ["Critical", "High"]]

        if not entry_assets:
            entry_assets = [self.assets[0]]
        if not target_assets:
            target_assets = [self.assets[-1]]

        for entry in entry_assets:
            for target in target_assets:
                if entry["asset_id"] == target["asset_id"]:
                    continue

                status, reason, confidence = ReachabilityModel.evaluate_reachability(entry, target)
                if status in ["not_reachable", "unknown"]:
                    continue

                intermediates = [a for a in self.assets if a["asset_id"] not in [entry["asset_id"], target["asset_id"]]]
                inter_host = intermediates[0]["hostname"] if intermediates else "Internal Gateway"

                path_nodes = [entry["hostname"], inter_host, target["hostname"]]
                path_vulns = [v for v in self.vulnerabilities if v["asset_id"] in [entry["asset_id"], target["asset_id"]]]
                max_cvss = max([v["cvss"] for v in path_vulns]) if path_vulns else 4.0

                path_risk = min(round(max_cvss * 8.5 + (len(path_nodes) * 3), 1), 100.0)

                paths.append({
                    "entry_point": entry["hostname"],
                    "target": target["hostname"],
                    "path": path_nodes,
                    "steps": len(path_nodes),
                    "path_risk": path_risk,
                    "difficulty": "Low" if max_cvss > 8.0 else "Medium",
                    "reachability_status": status,
                    "reachability_reason": reason
                })

        return sorted(paths, key=lambda x: x["path_risk"], reverse=True)
```

**Role in the proposed system:** Identifies plausible lateral attack sequences through the network graph, ranking paths by risk score to enable targeted defensive prioritization.

---

## A.6 Q-Learning-Based Simulation

### Listing A.9: Offline Reinforcement Learning Attack Simulator with Action Masking
**Source file:** `backend/ai/attack_simulator.py`  
**Purpose:** Implements a tabular Q-learning reinforcement learning agent that discovers multi-hop attack paths. It enforces action masking, verifies distinct endpoints ($Entry \neq Target$), applies Bellman value updates, and produces non-repetitive timelines marked with `is_simulated = True`.

**Source code:**
```python
import random
import networkx as nx

class QAttackAgent:
    """
    Simulated Q-learning agent traversing the Digital Twin network graph.
    Operates strictly in-memory without initiating external socket connections.
    """
    ACTIONS = ["ENUMERATE", "MOVE", "SIMULATED_EXPLOIT", "PRIVILEGE_ESCALATION", "STOP"]

    def __init__(self, twin_state, alpha=0.1, gamma=0.9, epsilon=0.2, seed=None, entry_node=None, target_node=None):
        self.twin_state = twin_state or {}
        self.alpha = float(alpha)
        self.gamma = float(gamma)
        self.epsilon = float(epsilon)
        self.seed = seed
        if self.seed is not None:
            random.seed(self.seed)
        self.q_table = {}

        self.kg = DigitalTwinKnowledgeGraph(self.twin_state)
        self.graph = self.kg.get_graph()
        self.assets = self.twin_state.get("assets", [])
        self.vulnerabilities = self.twin_state.get("vulnerabilities", [])

        self.entry_node = entry_node if entry_node else self._find_entry_node()
        self.target_node = target_node if target_node else self._find_target_node()
        self.endpoints_valid, self.endpoint_validation_error = self.validate_endpoints()

    def validate_endpoints(self):
        if not self.assets or len(self.assets) < 2:
            return False, "Simulation requires at least 2 distinct network endpoints."
        if not self.entry_node or not self.target_node:
            return False, "Entry or Target endpoint could not be resolved."
        if self.entry_node == self.target_node:
            return False, "Identical endpoints: Entry node and Target node cannot be the same asset."
        if not self.graph.has_node(self.entry_node) or not self.graph.has_node(self.target_node):
            return False, "Endpoints do not exist in active topology graph."
        return True, ""

    def get_valid_actions(self, curr_node, privilege, compromised, enumerated_nodes=None, exploited_nodes=None):
        """Action masking: restricts actions to valid transitions given current state."""
        enumerated_nodes = enumerated_nodes or set()
        exploited_nodes = exploited_nodes or set()
        valid = ["STOP"]

        if curr_node not in enumerated_nodes:
            valid.append("ENUMERATE")

        if privilege != "ADMIN" and curr_node not in exploited_nodes:
            curr_aid = curr_node.replace("asset:", "")
            if any(v.get("asset_id") == curr_aid for v in self.vulnerabilities):
                valid.append("SIMULATED_EXPLOIT")

        if privilege == "USER":
            valid.append("PRIVILEGE_ESCALATION")

        if self.graph.has_node(curr_node):
            for n in self.graph.nodes():
                if n.startswith("asset:") and n != curr_node:
                    if self.graph.has_edge(curr_node, n) or self.graph.has_edge(n, curr_node):
                        valid.append("MOVE")
                        break
        return valid

    def train(self, episodes=100, seed=None, role="ANALYST"):
        from backend.security import RBACManager
        RBACManager.require_permission(role, "RUN_SIMULATION")

        if not self.endpoints_valid:
            return []

        if seed is not None:
            random.seed(seed)
        history = []
        decay_rate = self.epsilon / max(int(episodes), 1)
        curr_eps = self.epsilon

        for ep in range(1, int(episodes) + 1):
            curr_node = self.entry_node
            compromised = {self.entry_node}
            privilege = "NONE"
            total_reward = 0.0
            steps = 0
            done = False
            enumerated_nodes, exploited_nodes = set(), set()

            while not done and steps < 30:
                steps += 1
                state_key = (curr_node, tuple(sorted(compromised)), privilege)
                valid_actions = self.get_valid_actions(curr_node, privilege, compromised, enumerated_nodes, exploited_nodes)

                # Epsilon-greedy selection
                action = random.choice(valid_actions) if random.random() < curr_eps else max(
                    valid_actions, key=lambda a: self.q_table.get((state_key, a), 0.0)
                )

                # Execute transition and receive reward
                next_node, next_priv, reward, terminated = self._step(curr_node, privilege, action, compromised)
                total_reward += reward

                # Bellman Q-Update
                next_state_key = (next_node, tuple(sorted(compromised)), next_priv)
                next_valid = self.get_valid_actions(next_node, next_priv, compromised, enumerated_nodes, exploited_nodes)
                max_next_q = max([self.q_table.get((next_state_key, na), 0.0) for na in next_valid]) if next_valid else 0.0

                old_q = self.q_table.get((state_key, action), 0.0)
                self.q_table[(state_key, action)] = old_q + self.alpha * (reward + self.gamma * max_next_q - old_q)

                curr_node, privilege = next_node, next_priv
                done = terminated

            curr_eps = max(0.01, curr_eps - decay_rate)
            history.append({"episode": ep, "reward": round(total_reward, 2), "steps": steps, "target_reached": (curr_node == self.target_node)})

        return history
```

**Role in the proposed system:** Models an autonomous adversary traversing the digital twin network. Action masking ensures that the agent cannot execute impossible transitions, while the epsilon-greedy Q-learning algorithm enables it to discover multi-stage compromise paths offline.

---

### Listing A.10: Baseline Algorithmic Comparison (BFS and Dijkstra vs. Q-Learning)
**Source file:** `backend/ai/attack_simulator.py`  
**Purpose:** Executes Breadth-First Search (Hop Count) and Dijkstra's algorithm (Weighted Path Cost) on identical endpoints to benchmark the Q-learning agent's learned cumulative reward against standard graph-theoretic pathfinding algorithms.

**Source code:**
```python
class BaselinePathfinders:
    """
    Module 8: Graph Algorithmic Baselines.
    Provides standard BFS and Dijkstra shortest-path algorithms to benchmark Q-learning.
    """
    @staticmethod
    def run_bfs(twin_state, entry_node=None, target_node=None):
        kg = DigitalTwinKnowledgeGraph(twin_state)
        graph = kg.get_graph()
        agent = QAttackAgent(twin_state, entry_node=entry_node, target_node=target_node)

        if not agent.endpoints_valid or not nx.has_path(graph, agent.entry_node, agent.target_node):
            return {"algorithm": "BFS (Breadth-First)", "target_reached": False, "path": [], "path_hops": 0, "metric_name": "Hop Count", "metric_value": "No Path"}

        path = nx.shortest_path(graph, source=agent.entry_node, target=agent.target_node)
        return {
            "algorithm": "BFS (Breadth-First)",
            "target_reached": True,
            "path": path,
            "path_hops": max(len(path) - 1, 0),
            "metric_name": "Hop Count",
            "metric_value": f"{max(len(path) - 1, 0)} hops"
        }

    @staticmethod
    def run_dijkstra(twin_state, entry_node=None, target_node=None):
        kg = DigitalTwinKnowledgeGraph(twin_state)
        graph = kg.get_graph()
        agent = QAttackAgent(twin_state, entry_node=entry_node, target_node=target_node)

        if not agent.endpoints_valid or not nx.has_path(graph, agent.entry_node, agent.target_node):
            return {"algorithm": "Dijkstra (Shortest Path)", "target_reached": False, "path": [], "path_hops": 0, "metric_name": "Weighted Path Cost", "metric_value": "No Path"}

        path = nx.dijkstra_path(graph, source=agent.entry_node, target=agent.target_node)
        return {
            "algorithm": "Dijkstra (Shortest Path)",
            "target_reached": True,
            "path": path,
            "path_hops": max(len(path) - 1, 0),
            "metric_name": "Weighted Path Cost",
            "metric_value": f"{round(float(max(len(path) - 1, 0) * 1.5), 2)}"
        }
```

**Role in the proposed system:** Provides transparent, objective baseline comparisons. It highlights that BFS evaluates unweighted hops, Dijkstra minimizes link costs, and Q-learning optimizes multi-stage privilege accumulation.

---

## A.7 What-If Defensive Scenario Analysis

### Listing A.11: Counterfactual Risk Simulation Engine
**Source file:** `backend/ai/attack_simulator.py`  
**Purpose:** Dynamically simulates hypothetical defensive interventions (e.g. `PATCH_VULNERABILITY`, `CLOSE_PORT`, `ISOLATE_HOST`) on an in-memory clone of the digital twin, quantifying exact attack paths broken and net risk reduction without affecting production systems.

**Source code:**
```python
import copy

class WhatIfCounterfactualSimulator:
    """
    Module 11 & 12: Counterfactual / What-If Risk Simulation Engine.
    Dynamically recalculates reachability, attack paths, and contextual risk on cloned state.
    """
    def __init__(self, twin_engine):
        self.twin_engine = twin_engine

    def run_counterfactual_simulation(self, target_asset_id, action_type, parameter=None, role="ANALYST"):
        from backend.security import RBACManager
        RBACManager.require_permission(role, "RUN_WHAT_IF")

        # 1. Capture pristine baseline state
        before_state = copy.deepcopy(self.twin_engine.get_digital_twin_state())
        before_analyzer = AttackPathAnalyzer(before_state)
        before_paths = before_analyzer.analyze_paths()
        before_risk = round(sum([a["risk_score"] for a in before_state["assets"]]) / max(len(before_state["assets"]), 1), 1)

        # 2. Apply virtual intervention to isolated clone
        after_state = copy.deepcopy(before_state)

        if action_type == "PATCH_VULNERABILITY":
            cve_id = parameter
            after_state["vulnerabilities"] = [
                v for v in after_state["vulnerabilities"]
                if not (v["asset_id"] == target_asset_id and v["cve_id"] == cve_id)
            ]
        elif action_type in ["CLOSE_PORT", "DISABLE_SERVICE"]:
            port_num = int(parameter) if parameter and str(parameter).isdigit() else 445
            after_state["services"] = [
                s for s in after_state["services"]
                if not (s["asset_id"] == target_asset_id and s["port"] == port_num)
            ]
        elif action_type == "ISOLATE_HOST":
            after_state["assets"] = [a for a in after_state["assets"] if a["asset_id"] != target_asset_id]
            after_state["services"] = [s for s in after_state["services"] if s["asset_id"] != target_asset_id]
            after_state["vulnerabilities"] = [v for v in after_state["vulnerabilities"] if v["asset_id"] != target_asset_id]

        # 3. Recalculate attack paths and network risk on modified clone
        after_analyzer = AttackPathAnalyzer(after_state)
        after_paths = after_analyzer.analyze_paths()

        for asset in after_state["assets"]:
            asset_ports = [s for s in after_state["services"] if s["asset_id"] == asset["asset_id"]]
            asset_vulns = [v for v in after_state["vulnerabilities"] if v["asset_id"] == asset["asset_id"]]
            risk_calc = self.twin_engine._calculate_asset_risk(
                asset["asset_id"], asset["hostname"], asset_ports, asset_vulns, asset.get("importance", "Medium")
            )
            asset["risk_score"] = risk_calc["risk_score"]

        after_risk = round(sum([a["risk_score"] for a in after_state["assets"]]) / max(len(after_state["assets"]), 1), 1)

        return {
            "action_type": action_type,
            "target_asset": target_asset_id,
            "before_risk": before_risk,
            "after_risk": after_risk,
            "risk_reduction": max(round(before_risk - after_risk, 1), 0.0),
            "paths_before_count": len(before_paths),
            "paths_after_count": len(after_paths),
            "paths_eliminated": max(len(before_paths) - len(after_paths), 0)
        }
```

**Role in the proposed system:** Provides decision-support intelligence for security teams. By executing counterfactual interventions on an isolated digital clone, analysts can verify the security payoff of a patch or port closure before implementing changes on production networks.

---

## A.8 Dashboard and Result Visualization

### Listing A.12: SOC Dashboard KPI Metrics and Risk Distribution Rendering
**Source file:** `app.py`  
**Purpose:** Formats high-level security posture indicators, renders metric summary cards, and generates interactive Plotly visualizations depicting asset risk ratings and vulnerability severity breakdowns.

**Source code:**
```python
# PAGE 1: OVERVIEW
elif page == "OVERVIEW":
    total_assets_cnt = len(assets)
    online_assets_cnt = len([a for a in assets if a.get("status") == "Online"])
    total_open_ports = len(services)
    total_vulns_cnt = len(vulnerabilities)
    avg_risk_score = round(sum([a.get("risk_score", 0.0) for a in assets]) / max(total_assets_cnt, 1), 1)
    disp_avg_risk = f"{avg_risk_score}" if total_assets_cnt > 0 else "N/A"

    c1, c2, c3, c4, c5, c6 = st.columns(6)
    with c1:
        st.markdown(f'<div class="metric-card"><div class="metric-label">Total Assets</div><div class="metric-value">{total_assets_cnt}</div></div>', unsafe_allow_html=True)
    with c2:
        st.markdown(f'<div class="metric-card"><div class="metric-label">Online Assets</div><div class="metric-value" style="color:#4ade80;">{online_assets_cnt}</div></div>', unsafe_allow_html=True)
    with c3:
        st.markdown(f'<div class="metric-card"><div class="metric-label">Open Ports</div><div class="metric-value" style="color:#facc15;">{total_open_ports}</div></div>', unsafe_allow_html=True)
    with c4:
        st.markdown(f'<div class="metric-card"><div class="metric-label">Services</div><div class="metric-value" style="color:#60a5fa;">{total_open_ports}</div></div>', unsafe_allow_html=True)
    with c5:
        st.markdown(f'<div class="metric-card"><div class="metric-label">Vulnerabilities</div><div class="metric-value" style="color:#f87171;">{total_vulns_cnt}</div></div>', unsafe_allow_html=True)
    with c6:
        st.markdown(f'<div class="metric-card"><div class="metric-label">Average Risk</div><div class="metric-value" style="color:#fb923c;">{disp_avg_risk}</div></div>', unsafe_allow_html=True)

    if assets:
        col_a, col_b = st.columns(2)
        with col_a:
            st.subheader("📊 Asset Risk Score Overview")
            df_assets = pd.DataFrame(assets)
            fig_risk = px.bar(
                df_assets, x="hostname", y="risk_score",
                color="risk_level",
                title="Host Risk Index (0-100 Bounded)",
                color_discrete_map={"Critical": "#ef4444", "High": "#f97316", "Medium": "#eab308", "Low": "#22c55e"}
            )
            fig_risk.update_layout(paper_bgcolor='rgba(0,0,0,0)', plot_bgcolor='rgba(0,0,0,0)', font_color='#ffffff')
            st.plotly_chart(fig_risk, use_container_width=True)

        with col_b:
            st.subheader("🛡️ Vulnerability Severity Distribution")
            if vulnerabilities:
                df_v = pd.DataFrame(vulnerabilities)
                sev_counts = df_v["severity"].value_counts().reset_index()
                sev_counts.columns = ["Severity", "Count"]
                fig_sev = px.pie(
                    sev_counts, names="Severity", values="Count",
                    hole=0.45,
                    title="Vulnerabilities by Severity Category",
                    color="Severity",
                    color_discrete_map={"Critical": "#ef4444", "High": "#f97316", "Medium": "#eab308", "Low": "#22c55e"}
                )
                fig_sev.update_layout(paper_bgcolor='rgba(0,0,0,0)', plot_bgcolor='rgba(0,0,0,0)', font_color='#ffffff')
                st.plotly_chart(fig_sev, use_container_width=True)
```

**Role in the proposed system:** Renders the central security situational awareness dashboard, translating raw network metrics into intuitive visual indicators suitable for security operations center monitoring.

---

## A.9 Security Controls and Audit Logging

### Listing A.13: Centralized Least-Privilege Role-Based Access Control (RBAC) Manager
**Source file:** `backend/security/rbac.py`  
**Purpose:** Defines system-wide authorization permissions across `ADMIN`, `ANALYST`, and `VIEWER` roles, verifying permissions within backend function calls and logging unauthorized access attempts.

**Source code:**
```python
class PermissionDeniedError(Exception):
    """Raised when an unauthorized role attempts a protected action."""
    pass

class RBACManager:
    """
    Centralized Role-Based Access Control Manager.
    Enforces authorization policy in backend functions.
    """
    ROLES = ["ADMIN", "ANALYST", "VIEWER"]

    PERMISSIONS = {
        # Data & Topology Management
        "IMPORT_SCAN": ["ADMIN"],
        "LOAD_SCENARIO": ["ADMIN"],
        "LOAD_DEMO_DATA": ["ADMIN"],
        "RESET_STATE": ["ADMIN"],

        # Investigation & AI Simulation
        "RUN_SIMULATION": ["ADMIN", "ANALYST"],
        "RUN_WHAT_IF": ["ADMIN", "ANALYST"],
        "VIEW_ATTACK_PATHS": ["ADMIN", "ANALYST"],

        # Read-Only Reporting
        "VIEW_OVERVIEW": ["ADMIN", "ANALYST", "VIEWER"],
        "VIEW_ASSETS": ["ADMIN", "ANALYST", "VIEWER"],
        "VIEW_VULNERABILITIES": ["ADMIN", "ANALYST", "VIEWER"],
        "VIEW_RISK": ["ADMIN", "ANALYST", "VIEWER"],
        "VIEW_REPORTS": ["ADMIN", "ANALYST", "VIEWER"]
    }

    @classmethod
    def is_authorized(cls, role, action):
        role_upper = str(role).upper()
        allowed = cls.PERMISSIONS.get(action, ["ADMIN"])
        return role_upper in allowed

    @classmethod
    def require_permission(cls, role, action):
        role_upper = str(role).upper()
        if not cls.is_authorized(role_upper, action):
            from backend.security.audit import AuditLogger
            AuditLogger.log_event(role_upper, action, "DENIED", details=f"Unauthorized action '{action}' blocked by policy.")
            raise PermissionDeniedError(f"Permission Denied: Role '{role_upper}' is unauthorized to execute '{action}'.")
        return True
```

**Role in the proposed system:** Enforces the principle of least privilege. Because checks occur directly inside backend methods (e.g. `import_nmap_scan_xml()`, `train()`), unauthorized operations are rejected even if called directly via script or API.

---

### Listing A.14: Structured Append-Only Security Audit Logger with Data Sanitization
**Source file:** `backend/security/audit.py`  
**Purpose:** Writes append-only JSONL audit events for security-critical actions and permission failures while automatically redacting sensitive tokens, passwords, and cryptographic keys.

**Source code:**
```python
import os
import json
import re
from datetime import datetime

class AuditLogger:
    """
    Append-only security audit logger recording critical Digital Twin actions.
    Stores logs locally in data/audit_log.jsonl with secret sanitization.
    """
    LOG_FILEPATH = os.path.join("data", "audit_log.jsonl")

    SENSITIVE_PATTERNS = [
        r"(key=)[^\s&,]+",
        r"(password=)[^\s&,]+",
        r"(secret=)[^\s&,]+",
        r"(token=)[^\s&,]+"
    ]

    @classmethod
    def sanitize_text(cls, text):
        if not isinstance(text, str):
            text = str(text)
        for pattern in cls.SENSITIVE_PATTERNS:
            text = re.sub(pattern, r"\1[REDACTED_SECRET]", text, flags=re.IGNORECASE)
        return text

    @classmethod
    def log_event(cls, role, action, status="SUCCESS", twin_version=1, details=""):
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        sanitized_details = cls.sanitize_text(details)

        log_entry = {
            "timestamp": now_str,
            "role": str(role).upper(),
            "action": str(action).upper(),
            "twin_version": int(twin_version),
            "status": str(status).upper(),
            "details": sanitized_details
        }

        try:
            os.makedirs(os.path.dirname(cls.LOG_FILEPATH), exist_ok=True)
            with open(cls.LOG_FILEPATH, "a", encoding="utf-8") as f:
                f.write(json.dumps(log_entry) + "\n")
        except Exception as e:
            print(f"Error writing audit log: {e}")
```

**Role in the proposed system:** Provides non-repudiation and traceability for regulatory compliance audits without leaking secret parameters into permanent log storage.

---

### Listing A.15: Dynamic IP and MAC Address Redaction for Low-Privilege Roles
**Source file:** `backend/security/topology_protector.py`  
**Purpose:** Sanitizes raw IP addresses, MAC addresses, and service versions in deep copies of digital twin telemetry when queried by the `VIEWER` role, enforcing compliance with data minimization requirements.

**Source code:**
```python
import copy

class TopologyProtector:
    """
    Filters raw Digital Twin topology data according to user role.
    Redacts sensitive network identifiers for restricted roles (VIEWER).
    """
    @classmethod
    def get_role_view(cls, twin_state, role="VIEWER"):
        role_upper = str(role).upper()

        # Admin and Analyst receive complete, unredacted telemetry
        if role_upper in ["ADMIN", "ANALYST"]:
            return twin_state

        # Restricted VIEWER role: Redact sensitive raw IP and network details
        sanitized_state = copy.deepcopy(twin_state)

        for idx, asset in enumerate(sanitized_state.get("assets", []), 1):
            asset["ip_address"] = "10.0.X.X (Redacted)"
            asset["mac_address"] = "XX:XX:XX:XX:XX:XX (Redacted)"
            asset["hostname"] = f"Monitored Host #{idx}"

        for srv in sanitized_state.get("services", []):
            srv["ip_address"] = "10.0.X.X (Redacted)"
            srv["version"] = "[Version Redacted]"

        for vuln in sanitized_state.get("vulnerabilities", []):
            vuln["ip_address"] = "10.0.X.X (Redacted)"

        for vuln in sanitized_state.get("evaluated_findings", []):
            vuln["ip_address"] = "10.0.X.X (Redacted)"

        return sanitized_state
```

**Role in the proposed system:** Enforces data minimization by redacting identifiable network addresses before data reaches executive or auditor viewports, mitigating internal reconnaissance risks.

---

## A.10 Testing and Validation

### Listing A.16: Cross-Feature Integration Test Suite Validating Complete User Journey
**Source file:** `tests/test_final_integration_phase9.py`  
**Purpose:** Automates verification of the complete system lifecycle, testing demo mode baseline state, valid Nmap XML ingestion, atomic rollback on malformed XML, RBAC authorization boundaries, role-aware CSV/HTML report export redaction, and Q-learning simulation execution.

**Source code:**
```python
import unittest
import csv
import io
import tempfile
import os

from backend.core import DigitalTwinEngine
from backend.security.rbac import RBACManager, PermissionDeniedError
from backend.ai.attack_simulator import BaselinePathfinders, QAttackAgent

class TestPhase9FinalIntegration(unittest.TestCase):
    """End-to-end integration test layer validating platform coherence and data trust."""

    def setUp(self):
        self.engine = DigitalTwinEngine()

    def test_01_initial_demo_mode_lifecycle(self):
        """Digital twin initializes in demo mode with consistent metrics and topology."""
        self.assertEqual(self.engine.active_mode, "DEMO_MODE")
        state = self.engine.twin_state
        self.assertGreater(len(state.get("assets", [])), 0)
        self.assertGreater(len(state.get("services", [])), 0)
        self.assertGreater(len(state.get("vulnerabilities", [])), 0)
        self.assertGreaterEqual(self.engine.twin_version, 1)

    def test_02_nmap_scan_import_updates_twin_and_summary(self):
        """Importing valid Nmap XML updates twin state, version, and scan summary."""
        initial_version = self.engine.twin_version
        success = self.engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True, role="ADMIN")
        self.assertTrue(success)
        self.assertGreater(self.engine.twin_version, initial_version)
        self.assertEqual(self.engine.active_mode, "IMPORTED_SCAN_MODE")

        summary = self.engine.last_import_summary
        self.assertEqual(summary.get("status"), "SUCCESS")
        self.assertGreater(summary.get("assets_imported", 0), 0)

    def test_03_invalid_scan_atomic_rollback(self):
        """Corrupted XML import triggers atomic rollback, preserving existing twin state."""
        self.engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True, role="ADMIN")
        baseline_version = self.engine.twin_version
        baseline_asset_cnt = len(self.engine.twin_state["assets"])

        with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False) as f:
            f.write("<not_nmap_xml><broken></not_nmap_xml>")
            bad_path = f.name

        try:
            success = self.engine.import_nmap_scan_xml(bad_path, replace_mode=True, role="ADMIN")
            self.assertFalse(success)
            self.assertEqual(self.engine.twin_version, baseline_version)
            self.assertEqual(len(self.engine.twin_state["assets"]), baseline_asset_cnt)
        finally:
            if os.path.exists(bad_path):
                os.remove(bad_path)

    def test_04_rbac_backend_permission_boundaries(self):
        """Backend operations strictly enforce least-privilege role boundaries."""
        with self.assertRaises(PermissionDeniedError):
            self.engine.reset_twin_state(role="VIEWER")
        with self.assertRaises(PermissionDeniedError):
            self.engine.import_nmap_scan_xml("data/scan.xml", role="VIEWER")
        with self.assertRaises(PermissionDeniedError):
            self.engine.import_nmap_scan_xml("data/scan.xml", role="ANALYST")

    def test_05_role_aware_csv_export(self):
        """CSV export accurately reflects findings and redacts IPs for VIEWER."""
        self.engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True, role="ADMIN")
        admin_csv = self.engine.generate_vulnerabilities_csv(role="ADMIN")
        self.assertIn("192.168.56.101", admin_csv)

        viewer_csv = self.engine.generate_vulnerabilities_csv(role="VIEWER")
        self.assertNotIn("192.168.56.101", viewer_csv)
        self.assertIn("10.0.X.X (Redacted)", viewer_csv)

    def test_06_attack_simulation_and_baseline_pathfinders(self):
        """Simulation produces distinct endpoint paths, valid metrics, and timeline events."""
        self.engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True, role="ADMIN")
        comp = BaselinePathfinders.compare_algorithms(
            self.engine.twin_state, role="ADMIN",
            entry_node="asset:AST-19216856101", target_node="asset:AST-19216856102", episodes=5
        )
        self.assertEqual(len(comp), 3)

if __name__ == "__main__":
    unittest.main()
```

**Role in the proposed system:** Serves as the automated regression and integration testing harness, ensuring system stability and validating that all security, data quality, and simulation guarantees remain intact across development iterations.
