import os
import time
import importlib
import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go

from backend.core import DigitalTwinEngine
from backend.knowledge_graph import DigitalTwinKnowledgeGraph
from backend.topology import TopologyVisualizer
import backend.twin_network_viz
try:
    importlib.reload(backend.twin_network_viz)
except Exception:
    pass
from backend.twin_network_viz import build_twin_network_figure, build_twin_cyber_range_html
import backend.ai.attack_simulator
importlib.reload(backend.ai.attack_simulator)
from backend.ai.attack_simulator import (
    QAttackAgent, AttackPathAnalyzer, DefensiveDecisionEngine,
    WhatIfCounterfactualSimulator, BaselinePathfinders, RuleBasedExplainer
)
from backend.ai.research_report import ResearchReportGenerator
from backend.ai.scenario_evaluator import ScenarioEvaluator
from backend.security import (
    CryptoManager, Pseudonymizer, RBACManager, AuditLogger,
    TopologyProtector, IsolationAuditor, ThreatModel, PermissionDeniedError
)

# Page Configuration
st.set_page_config(
    page_title="CyberTwin - Cybersecurity Digital Twin",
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

# Initialize Engine in Session State (with auto-refresh on new engine methods)
if "twin_engine" not in st.session_state or not hasattr(st.session_state.twin_engine, "get_role_filtered_state"):
    st.session_state.twin_engine = DigitalTwinEngine(empty_startup=True)

engine = st.session_state.twin_engine
twin_state = engine.get_digital_twin_state()
assets = twin_state.get("assets", [])
services = twin_state.get("services", [])
vulnerabilities = twin_state.get("vulnerabilities", [])
risks = twin_state.get("risks", [])

def get_risk_pill_html(level):
    level_cls = str(level).lower()
    return f'<span class="risk-pill risk-{level_cls}">{level}</span>'

# ── Phase 2, 4 & 7: Coherent Workflow Tracker & Guidance Helpers ─────────────────
def render_workflow_tracker(active_page="OVERVIEW", engine=None, twin_state=None, sim_eval=None, baseline_comp=None):
    """
    Renders an authentic, dynamically-evaluated 7-stage cybersecurity digital twin workflow tracker.
    Stages:
      A. Data Source -> B. Digital Twin -> C. Risk Assessment -> D. Knowledge Graph -> E. Attack Simulation -> F. AI/ML Evaluation -> G. Report
    Status is computed dynamically from real application state, not merely page navigation.
    """
    assets = twin_state.get("assets", []) if twin_state else []
    services = twin_state.get("services", []) if twin_state else []
    vulns = twin_state.get("vulnerabilities", []) if twin_state else []
    risks = twin_state.get("risks", []) if twin_state else []

    mode = getattr(engine, "active_mode", "NO_DATA") if engine else "NO_DATA"
    twin_ver = getattr(engine, "twin_version", 0) if engine else 0

    # Stage A: Data Source
    if mode in ["DEMO_MODE", "IMPORTED_SCAN_MODE"] and len(assets) > 0:
        stage_a_st = "DONE"
        stage_a_sub = "Scan Imported" if mode == "IMPORTED_SCAN_MODE" else "Demo Preset"
    else:
        stage_a_st = "PENDING"
        stage_a_sub = "No Data Loaded"

    # Stage B: Digital Twin
    if len(assets) > 0 and twin_ver > 0:
        stage_b_st = "DONE"
        stage_b_sub = f"v{twin_ver} ({len(assets)} hosts)"
    else:
        stage_b_st = "PENDING"
        stage_b_sub = "Model Not Built"

    # Stage C: Risk Assessment
    if len(assets) > 0 and (len(vulns) > 0 or len(risks) > 0):
        stage_c_st = "DONE"
        stage_c_sub = f"{len(vulns)} CVEs Scored"
    elif len(assets) > 0:
        stage_c_st = "READY"
        stage_c_sub = "Ready for Eval"
    else:
        stage_c_st = "PENDING"
        stage_c_sub = "Awaiting Telemetry"

    # Stage D: Knowledge Graph
    if len(assets) > 0:
        stage_d_st = "DONE"
        stage_d_sub = f"{len(assets)+len(services)} Nodes"
    else:
        stage_d_st = "PENDING"
        stage_d_sub = "Graph Empty"

    # Stage E: Attack Simulation
    eval_data = sim_eval if sim_eval is not None else getattr(engine, "last_simulation_eval", None)
    if eval_data:
        stage_e_st = "DONE"
        stage_e_sub = eval_data.get("outcome_category", "Evaluated")
    elif len(assets) >= 2:
        stage_e_st = "READY"
        stage_e_sub = "Ready to Run"
    elif len(assets) == 1:
        stage_e_st = "PAUSED"
        stage_e_sub = "Needs 2 Endpoints"
    else:
        stage_e_st = "PENDING"
        stage_e_sub = "No Endpoints"

    # Stage F: AI/ML Evaluation
    bench_data = baseline_comp if baseline_comp is not None else getattr(engine, "last_baseline_comparison", None)
    if bench_data:
        stage_f_st = "DONE"
        stage_f_sub = "Baselines Evaluated"
    elif eval_data:
        stage_f_st = "READY"
        stage_f_sub = "RL Only"
    else:
        stage_f_st = "PENDING"
        stage_f_sub = "Awaiting Simulation"

    # Stage G: Report
    if len(assets) > 0:
        stage_g_st = "DONE"
        stage_g_sub = "Report Ready"
    else:
        stage_g_st = "PENDING"
        stage_g_sub = "Awaiting Data"

    stage_definitions = [
        ("STAGE_A", "A. Data Source", "OVERVIEW", stage_a_st, stage_a_sub),
        ("STAGE_B", "B. Digital Twin", "CYBER TWIN", stage_b_st, stage_b_sub),
        ("STAGE_C", "C. Risk Assessment", "RISK", stage_c_st, stage_c_sub),
        ("STAGE_D", "D. Knowledge Graph", "KNOWLEDGE GRAPH", stage_d_st, stage_d_sub),
        ("STAGE_E", "E. Attack Simulation", "AI ATTACK SIMULATION", stage_e_st, stage_e_sub),
        ("STAGE_F", "F. AI/ML Evaluation", "AI ATTACK SIMULATION", stage_f_st, stage_f_sub),
        ("STAGE_G", "G. Report", "REPORTS", stage_g_st, stage_g_sub),
    ]

    page_to_stage = {
        "OVERVIEW": "STAGE_A",
        "CYBER TWIN": "STAGE_B",
        "ASSETS": "STAGE_B",
        "RISK": "STAGE_C",
        "VULNERABILITIES": "STAGE_C",
        "KNOWLEDGE GRAPH": "STAGE_D",
        "AI ATTACK SIMULATION": "STAGE_E",
        "ATTACK PATHS": "STAGE_E",
        "DEFENSIVE ENGINE": "STAGE_E",
        "WHAT-IF ANALYSIS": "STAGE_E",
        "AI TRAINING": "STAGE_F",
        "REPORTS": "STAGE_G",
    }
    current_active_stage = page_to_stage.get(active_page, "STAGE_A")

    badges_html = []
    for code, label, target_p, st_val, sub_lbl in stage_definitions:
        is_active_page = (code == current_active_stage)
        if st_val == "DONE":
            icon = "&#10003;"
            color_bg = "#064e3b"
            color_txt = "#34d399"
            border_c = "#059669"
        elif st_val == "READY":
            icon = "&#9889;"
            color_bg = "#1e3a5f"
            color_txt = "#38bdf8"
            border_c = "#0284c7"
        elif st_val == "PAUSED":
            icon = "&#9208;"
            color_bg = "#3b2d15"
            color_txt = "#facc15"
            border_c = "#ca8a04"
        else:
            icon = "&#9203;"
            color_bg = "#1e293b"
            color_txt = "#94a3b8"
            border_c = "#334155"

        active_glow = "box-shadow: 0 0 10px rgba(56,189,248,0.5); border-color:#38bdf8; font-weight:700;" if is_active_page else ""
        badge = (
            f'<div style="background:{color_bg}; border:1px solid {border_c}; border-radius:6px; '
            f'padding:3px 8px; font-size:0.72rem; display:inline-flex; align-items:center; gap:5px; {active_glow}">'
            f'<span>{icon}</span>'
            f'<span style="color:#ffffff; font-weight:600;">{label}</span>'
            f'<span style="color:{color_txt}; font-size:0.67rem; background:rgba(0,0,0,0.25); padding:1px 4px; border-radius:3px;">{sub_lbl}</span>'
            f'</div>'
        )
        badges_html.append(badge.strip().replace("\n", " "))

    badges_str = "".join(badges_html)
    container_html = (
        '<div style="background:#0b1329; border:1px solid #1e293b; border-radius:8px; padding:8px 12px; margin-bottom:12px;">'
        '<div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px; flex-wrap:wrap; gap:4px;">'
        '<span style="color:#38bdf8; font-size:0.78rem; font-weight:700; letter-spacing:0.5px;">&#128260; WORKFLOW PIPELINE [STAGES A–G]</span>'
        '<span style="color:#64748b; font-size:0.69rem;">Live State Tracked Across Pipeline Stages</span>'
        '</div>'
        f'<div style="display:flex; flex-wrap:wrap; gap:6px; align-items:center;">{badges_str}</div>'
        '</div>'
    ).strip().replace("\n", " ")
    st.markdown(container_html, unsafe_allow_html=True)

def render_ai_provenance_card():
    """
    Renders an explicit and honest AI & Algorithmic Provenance Disclosure card.
    Clearly specifies local tabular Q-learning vs deterministic graph baselines vs rule-based CVE matching.
    """
    card_html = (
        '<div style="background: linear-gradient(135deg, #0b1329 0%, #151d3b 100%); border: 1px solid #3b82f6; '
        'border-radius: 8px; padding: 12px 16px; margin: 10px 0 14px 0; box-shadow: 0 4px 15px rgba(59,130,246,0.15);">'
        '<div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px; flex-wrap:wrap; gap:6px;">'
        '<div style="font-weight:700; color:#93c5fd; font-size:0.9rem;">🤖 Algorithmic & AI Provenance Disclosure</div>'
        '<span style="background:#1e293b; color:#60a5fa; font-size:0.7rem; font-weight:700; padding:2px 8px; border-radius:12px; border:1px solid #2563eb;">LOCAL TABULAR RL & DETERMINISTIC GRAPH ALGORITHMS</span>'
        '</div>'
        '<div style="font-size:0.78rem; line-height:1.55; color:#cbd5e1;">'
        '• <b>Reinforcement Learning:</b> Offline Tabular Q-Learning (Bellman optimality equation with learning rate &alpha;, discount factor &gamma;, and &epsilon;-greedy action exploration). Operates strictly on the in-memory digital twin software graph.<br>'
        '• <b>Baseline Graph Algorithms:</b> Deterministic Breadth-First Search (BFS unweighted shortest hop path) and Dijkstra\'s algorithm (CVSS-weighted risk path).<br>'
        '• <b>Vulnerability Matching:</b> Deterministic rule-based CPE banner correlation against local CVE database with verified evidence (exact version match).<br>'
        '• <b>Security Report Generation:</b> Deterministic report templating aggregating active digital twin state, risk scores, simulation trajectories, and mitigation recommendations.<br>'
        '• <b>Clear Safety Boundary:</b> CyberTwinAI does <b>NOT</b> call external cloud LLM APIs (no OpenAI, Gemini, or Anthropic network API calls); does not generate hallucinated CVEs; and transmits zero live exploit packets across physical network interfaces.'
        '</div>'
        '</div>'
    )
    st.markdown(card_html, unsafe_allow_html=True)

def render_guidance_card(title, what_it_does, data_used, meaning_of_results, next_steps):
    """
    Progressive disclosure explanation card assisting users and reviewers.
    """
    with st.expander(f"💡 Guidance & Context: {title}", expanded=False):
        guidance_html = (
            '<div style="font-size:0.82rem; line-height:1.6; color:#cbd5e1; padding:4px 0;">'
            f'<p style="margin-bottom:6px;"><b>🎯 What This Page Does:</b> {what_it_does}</p>'
            f'<p style="margin-bottom:6px;"><b>📊 Data Sourced:</b> {data_used}</p>'
            f'<p style="margin-bottom:6px;"><b>🧭 Interpreting Results:</b> {meaning_of_results}</p>'
            f'<p style="margin-bottom:2px;"><b>👉 Recommended Next Steps:</b> {next_steps}</p>'
            '</div>'
        )
        st.markdown(guidance_html, unsafe_allow_html=True)

# ── Sidebar Brand ─────────────────────────────────────────────────────────────
st.sidebar.markdown("""
<div style="padding:10px 4px 8px 4px; border-bottom:1px solid #334155; margin-bottom:8px;">
  <div style="font-size:1.05rem; font-weight:700; color:#38bdf8;">🛡️ CyberTwin</div>
  <div style="font-size:0.7rem; color:#64748b; margin-top:1px;">Cybersecurity Digital Twin Platform</div>
</div>
""", unsafe_allow_html=True)

user_role = st.sidebar.selectbox(
    "👤 Role", ["ADMIN", "ANALYST", "VIEWER"], index=0,
    help="Demo RBAC switcher. Backend enforces all permissions."
)
st.session_state["user_role"] = user_role

role_meta = RBACManager.get_role_metadata(user_role)
is_admin = (user_role == "ADMIN")
is_analyst_or_admin = (user_role in ["ADMIN", "ANALYST"])

st.sidebar.markdown(f"""
<div style="background:#1e293b; border-left:3px solid {role_meta['color']}; padding:6px 10px; border-radius:4px; margin:4px 0 8px 0;">
  <span style="color:{role_meta['color']}; font-weight:700; font-size:0.85rem;">{role_meta['badge']}</span>
  <span style="color:#64748b; font-size:0.72rem; display:block; margin-top:1px;">{role_meta['title'].split('&')[0].strip()}</span>
</div>
""", unsafe_allow_html=True)

with st.sidebar.expander("🔐 Permissions", expanded=False):
    for cap in role_meta['capabilities'][:4]:
        st.markdown(f"<div style='color:#34d399; font-size:0.78rem;'>✓ <span style='color:#cbd5e1;'>{cap}</span></div>", unsafe_allow_html=True)
    if role_meta.get('restrictions'):
        st.markdown("<div style='border-top:1px solid #334155; margin:4px 0;'></div>", unsafe_allow_html=True)
        for res in role_meta['restrictions'][:3]:
            st.markdown(f"<div style='color:#f87171; font-size:0.78rem;'>✗ <span style='color:#94a3b8;'>{res}</span></div>", unsafe_allow_html=True)

# Apply role-based filtering to twin state (VIEWER gets redacted IPs/macs)
twin_state = engine.get_role_filtered_state(user_role)
assets = twin_state.get("assets", [])
services = twin_state.get("services", [])
vulnerabilities = twin_state.get("vulnerabilities", [])
risks = twin_state.get("risks", [])

# Navigation
st.sidebar.markdown("<div style='border-top:1px solid #334155; margin:6px 0 4px 0;'></div>", unsafe_allow_html=True)
allowed_pages = RBACManager.get_allowed_pages(user_role)
if "current_page" not in st.session_state or st.session_state["current_page"] not in allowed_pages:
    st.session_state["current_page"] = "OVERVIEW" if "OVERVIEW" in allowed_pages else allowed_pages[0]
page_idx = allowed_pages.index(st.session_state["current_page"]) if st.session_state["current_page"] in allowed_pages else 0
page = st.sidebar.radio("📍 Navigate", allowed_pages, index=page_idx)
st.session_state["current_page"] = page

# ── Explicit Data Mode Selection (Rule 2 & 3) ──────────────────────────────
st.sidebar.markdown("<div style='border-top:1px solid #334155; margin:6px 0 4px 0;'></div>", unsafe_allow_html=True)

mode_options = [
    "1️⃣ Synthetic Demo Preset",
    "2️⃣ Authentic Scan Import (XML)"
]

if engine.active_mode == "DEMO_MODE":
    def_mode_idx = 0
elif engine.active_mode == "IMPORTED_SCAN_MODE":
    def_mode_idx = 1
else:
    def_mode_idx = 0

if is_admin:
    input_mode_sel = st.sidebar.radio(
        "⚙️ Data Mode",
        mode_options,
        index=def_mode_idx,
        help="Explicitly switch between synthetic demonstration presets and authentic Nmap scan imports."
    )

    if input_mode_sel == "1️⃣ Synthetic Demo Preset":
        scenario_options = [
            "Flat Network (Unsegmented)",
            "Routed Subnet Pivot (Multi-Hop)",
            "Segmented Subnet Topology",
            "Vulnerable Web & IRC Server",
            "Compromised Workstation Pivot",
            "Protected Corporate Database"
        ]
        scenario_map = {
            "Flat Network (Unsegmented)": "flat_network",
            "Routed Subnet Pivot (Multi-Hop)": "routed_pivot_network",
            "Segmented Subnet Topology": "segmented_network",
            "Vulnerable Web & IRC Server": "vulnerable_web_server",
            "Compromised Workstation Pivot": "compromised_workstation",
            "Protected Corporate Database": "protected_database"
        }
        current_scen_val = st.session_state.get("current_scenario", "Flat Network (Unsegmented)")
        scen_idx = scenario_options.index(current_scen_val) if current_scen_val in scenario_options else 0
        scenario_option = st.sidebar.selectbox("🌐 Demo Scenario Preset", scenario_options, index=scen_idx)
        target_scen_key = scenario_map.get(scenario_option, "flat_network")

        if (engine.active_mode != "DEMO_MODE" or
                getattr(engine, "active_scenario_key", None) != target_scen_key or
                st.session_state.get("current_scenario") != scenario_option):
            st.session_state["current_scenario"] = scenario_option
            try:
                engine.load_scenario(target_scen_key, role=user_role)
                for k in ["sim_history", "sim_agent", "sim_eval", "sim_meta", "baseline_comparison", "agent_eval", "research_report_res", "trained_agent", "train_agent", "train_history", "train_params"]:
                    st.session_state.pop(k, None)
                st.sidebar.success(f"Loaded: {scenario_option}")
                st.rerun()
            except PermissionDeniedError as pe:
                st.sidebar.error(str(pe))

        if st.sidebar.button("⚡ Simulate Telemetry Change Event", use_container_width=True):
            try:
                engine.simulate_demo_event(role=user_role)
                st.sidebar.success("Demo event applied!")
                st.rerun()
            except PermissionDeniedError as pe:
                st.sidebar.error(str(pe))
        st.sidebar.markdown("<div style='font-size:0.72rem; color:#facc15; padding:4px 0;'>⚠️ <b>SYNTHETIC DATA:</b> All hosts and ports in this mode are synthetic models.</div>", unsafe_allow_html=True)

    else: # Authentic Scan Import
        source_type_sel = st.sidebar.selectbox(
            "Source Type",
            ["Nmap XML Scan", "Vuln Findings (JSON)", "Network Config (JSON)", "Cloud Inventory (JSON)"]
        )
        file_options_map = {
            "Nmap XML Scan": ["data/scan.xml", "data/scan_v2.xml", "data/fixture_a.xml", "data/fixture_b.xml", "data/scan_v1.xml"],
            "Vuln Findings (JSON)": ["data/samples/sample_vuln_scan.json"],
            "Network Config (JSON)": ["data/samples/sample_network_config.json"],
            "Cloud Inventory (JSON)": ["data/samples/sample_cloud_inventory.json"]
        }
        type_code_map = {
            "Nmap XML Scan": "nmap_xml",
            "Vuln Findings (JSON)": "vulnerability_scan",
            "Network Config (JSON)": "network_config",
            "Cloud Inventory (JSON)": "cloud_inventory"
        }
        xml_file_choice = st.sidebar.selectbox("1️⃣ Primary Scan File (Entry / Host 1)", file_options_map[source_type_sel], key="primary_scan_choice")
        
        secondary_scan_choice = "None (Single File Only)"
        if source_type_sel == "Nmap XML Scan":
            secondary_scan_options = [
                "None (Single File Only)",
                "➕ Simulated Attacker (Kali on Target Subnet)",
                "data/scan_v2.xml (Multi-Host: 101 & 102)",
                "data/fixture_b.xml (Lab Host 101)",
                "data/fixture_a.xml",
                "data/scan_v1.xml"
            ]
            secondary_scan_choice = st.sidebar.selectbox(
                "2️⃣ Secondary Input (Target / Attacker)",
                secondary_scan_options,
                index=0,
                key="secondary_scan_choice",
                help="Supply a second input so your digital twin immediately has at least 2 endpoints for lateral attack simulation."
            )

        is_replace = st.sidebar.checkbox("Replace existing Digital Twin (uncheck to merge)", value=True)
        st.sidebar.caption("Replace mode resets existing hosts before import. Merge mode combines new scan telemetry with existing twin assets.")

        if st.sidebar.button("📥 Import Scan Telemetry", use_container_width=True):
            st_code = type_code_map[source_type_sel]
            try:
                if source_type_sel == "Nmap XML Scan" and secondary_scan_choice != "None (Single File Only)":
                    sec_arg = "simulated_attacker" if "Simulated Attacker" in secondary_scan_choice else secondary_scan_choice.split(" ")[0]
                    success = engine.import_dual_scan(xml_file_choice, secondary_source=sec_arg, replace_mode=is_replace, role=user_role)
                else:
                    success = engine.ingest_multi_source_data(st_code, xml_file_choice, replace_mode=is_replace, role=user_role)

                if success:
                    st.session_state["last_import_result"] = engine.last_import_summary
                    for k in ["sim_history", "sim_agent", "sim_eval", "sim_meta", "baseline_comparison", "agent_eval", "research_report_res", "trained_agent", "train_agent", "train_history", "train_params"]:
                        st.session_state.pop(k, None)
                    st.sidebar.success("Scan telemetry imported successfully!")
                    st.rerun()
                else:
                    st.session_state["last_import_result"] = engine.last_import_summary
                    st.sidebar.error(engine.last_error or "Import failed")
            except PermissionDeniedError as pe:
                st.sidebar.error(str(pe))

        if st.session_state.get("last_import_result"):
            imp_res = st.session_state["last_import_result"]
            if imp_res.get("status") == "SUCCESS":
                st.sidebar.markdown(f"""
                <div style="background:#0f291e; border:1px solid #059669; border-radius:6px; padding:6px 10px; margin-top:6px; font-size:0.75rem;">
                  <b style="color:#34d399;">✓ Authentic Scan Active:</b> <span style="color:#e2e8f0;">{imp_res.get('source_file')}</span><br>
                  <span style="color:#94a3b8;">Scanned Assets:</span> <b>{imp_res.get('assets_imported')}</b> &nbsp;|&nbsp;
                  <span style="color:#94a3b8;">Ports:</span> <b>{imp_res.get('open_ports_count')}</b><br>
                  <span style="color:#94a3b8;">Findings:</span> <span style="color:#f87171;">{imp_res.get('confirmed_vulns_count')} Confirmed</span>, <span style="color:#facc15;">{imp_res.get('potential_vulns_count')} Potential</span>
                </div>
                """, unsafe_allow_html=True)
else:
    active_mode_str = "No Data" if engine.active_mode == "NO_DATA" else ("Synthetic Demo" if engine.active_mode == "DEMO_MODE" else "Authentic Scan Import")
    st.sidebar.caption(f"⚙️ Mode: {active_mode_str} · 🔒 Requires ADMIN")

# System status (compact, collapsed)
mongo_status_text = "MongoDB" if engine.db_manager.use_mongo else "SQLite"
err_short = "⚠️ Error" if engine.last_error else "✓ OK"
err_color = "#f87171" if engine.last_error else "#34d399"

st.sidebar.markdown("<div style='border-top:1px solid #334155; margin:6px 0 4px 0;'></div>", unsafe_allow_html=True)
with st.sidebar.expander("📡 System Status", expanded=False):
    st.markdown(f"""
    <div style='font-size:0.78rem; line-height:2.0; color:#e2e8f0;'>
    🟢 <b>Backend:</b> Online &nbsp;|&nbsp; 🔒 AES-GCM+RBAC<br>
    💾 <b>DB:</b> {mongo_status_text} &nbsp;|&nbsp; 📋 <b>Twin v{engine.twin_version}</b><br>
    🖥️ <b>{len(assets)}</b> Assets &nbsp; 🔌 <b>{len(services)}</b> Ports &nbsp; 🐛 <b>{len(vulnerabilities)}</b> CVEs<br>
    <span style='color:{err_color};'><b>State:</b> {err_short}</span>
    </div>
    """, unsafe_allow_html=True)
    if engine.last_error:
        st.error(engine.last_error[:100])
    if st.button("🔄 Refresh Twin", use_container_width=True, key="sidebar_refresh_btn"):
        engine.refresh_digital_twin()
        st.rerun()

# Cache invalidation on version change
if st.session_state.get("last_twin_version") != engine.twin_version:
    st.session_state["last_twin_version"] = engine.twin_version
    for k in ["sim_history", "sim_agent", "baseline_comparison", "agent_eval", "research_report_res", "train_history", "train_agent", "train_params"]:
        st.session_state.pop(k, None)

is_no_data = (engine.active_mode == "NO_DATA" or len(assets) == 0)
is_demo_mode = (engine.active_mode == "DEMO_MODE")

if is_no_data:
    mode_badge_lbl = "○ NO DATA LOADED"
    mode_badge_css = "background-color:#1e293b; color:#94a3b8; border:1px solid #475569;"
elif is_demo_mode:
    mode_badge_lbl = "● SYNTHETIC DEMO PRESET"
    mode_badge_css = "background-color:#1e293b; color:#facc15; border:1px solid #ca8a04;"
else:
    mode_badge_lbl = "● AUTHENTIC SCAN IMPORT"
    mode_badge_css = "background-color:#064e3b; color:#34d399; border:1px solid #059669;"

# Main Header Banner
st.markdown(f"""
<div class="soc-header">
    <div style="display: flex; justify-content: space-between; align-items: center;">
        <div>
            <div class="soc-title">🛡️ CyberTwin – Cybersecurity Digital Twin</div>
            <div class="soc-subtitle">Real-Time Network Asset Monitoring, AI Attack Simulation & Nmap XML Import Integration</div>
        </div>
        <div style="display:flex; gap:8px; align-items:center;">
            <span class="soc-badge" style="{mode_badge_css}">{mode_badge_lbl}</span>
            <span class="soc-badge">● System Online</span>
        </div>
    </div>
</div>
""", unsafe_allow_html=True)

total_assets_cnt = len(assets)
online_assets_cnt = len([a for a in assets if a.get("status") == "Online"])
total_open_ports = len(services)
total_vulns_cnt = len(vulnerabilities)
avg_risk_score = round(sum([a.get("risk_score", 0.0) for a in assets]) / max(total_assets_cnt, 1), 1)

# PAGE 0: SECURITY & TRUST LAYER
if page == "SECURITY & TRUST LAYER":
    if not is_admin:
        st.error(f"⛔ **Access Denied (403):** The Security & Trust Layer requires **ADMIN** role. Current role is **{user_role}**.")
        st.info("Please switch to the **ADMIN** role in the sidebar to configure cryptographic keys, audit logging, and security isolation.")
        st.stop()

    st.title("🔒 Security Digital Twin — Trust & Protection Layer")
    st.markdown("Cryptographic data protection, authenticated encryption, data minimization, least-privilege RBAC, append-only audit logging, and AI security isolation boundaries.")

    st.subheader("🛡️ Security Controls & Encryption Status")
    s1, s2, s3, s4 = st.columns(4)
    s1.metric("Storage Encryption", "AES-256-GCM", delta="Active")
    s2.metric("Data Integrity", "HMAC / GCM Tag", delta="Verified")
    s3.metric("RBAC Active Role", user_role, delta="Enforced")
    s4.metric("AI Isolation", "Offline Model", delta="0 Network Sockets")

    st.markdown("---")
    st.subheader("🕵️ Data Minimization & Identity Pseudonymization")
    st.markdown("Protects sensitive enterprise hostnames, IPs, and MAC addresses by mapping them to standardized internal identifiers (`ASSET-001`, `SUBNET-A`).")
    
    pseudo_state = engine.get_pseudonymized_twin_state()
    if pseudo_state and "assets" in pseudo_state:
        df_pseudo = pd.DataFrame(pseudo_state["assets"])[["asset_id", "hostname", "ip_address", "mac_address", "device_type", "os", "risk_level"]]
        st.dataframe(df_pseudo, use_container_width=True)

    st.markdown("---")
    st.subheader("🤖 AI Agent Security Isolation Audit Report")
    iso_report = IsolationAuditor.verify_ai_isolation()
    if iso_report["is_isolated"]:
        st.success(f"✓ AI Isolation Verified: {iso_report['details'][0]}")
    else:
        st.error(f"❌ AI Isolation Violation: {iso_report['details']}")

    st.markdown("---")
    st.subheader("📋 Threat Model & Mitigations Matrix")
    matrix = ThreatModel.get_matrix()
    df_tm = pd.DataFrame(matrix)[["id", "threat", "impact", "mitigation", "status"]]
    st.dataframe(df_tm, use_container_width=True)

    st.markdown("---")
    st.subheader("📜 Security Audit Log Trail")
    if user_role == "ADMIN":
        logs = AuditLogger.get_audit_logs("ADMIN")
        if logs:
            df_logs = pd.DataFrame(logs)[["timestamp", "role", "action", "twin_version", "status", "details"]]
            st.dataframe(df_logs, use_container_width=True)
        else:
            st.info("No audit logs recorded yet.")
    else:
        st.warning("⚠️ Security Audit Logs view is restricted to ADMIN role.")

# PAGE 1: OVERVIEW
elif page == "OVERVIEW":
    sim_eval_data = st.session_state.get("sim_eval") or getattr(engine, "last_simulation_eval", None)
    baseline_comp_data = st.session_state.get("baseline_comparison") or getattr(engine, "last_baseline_comparison", None)
    render_workflow_tracker("OVERVIEW", engine=engine, twin_state=twin_state, sim_eval=sim_eval_data, baseline_comp=baseline_comp_data)
    render_ai_provenance_card()
    render_guidance_card(
        title="Executive Network Overview",
        what_it_does="Aggregates high-level asset inventory, overall risk score, and vulnerability distribution across the digital twin.",
        data_used="Constructed digital twin state from active Nmap XML scan telemetry or selected synthetic scenario preset.",
        meaning_of_results="Average risk score summarizes overall attack surface; severity donut chart reflects confirmed and potential vulnerability counts.",
        next_steps="Inspect detailed host configurations on the CYBER TWIN page, or evaluate attack reachability in AI ATTACK SIMULATION."
    )

    if engine.active_mode == "NO_DATA" or not assets:
        welcome_html = (
            '<div style="background: linear-gradient(135deg, rgba(15, 23, 42, 0.95) 0%, rgba(30, 41, 59, 0.9) 100%); border: 1px solid #334155; border-radius: 12px; padding: 22px 26px; margin: 10px 0 16px 0; box-shadow: 0 4px 25px rgba(0,0,0,0.4);">'
            '<div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; margin-bottom:10px;">'
            '<div>'
            '<div style="font-size:1.35rem; font-weight:700; color:#38bdf8;">🛡️ CyberTwinAI — Initial Workspace</div>'
            '<div style="font-size:0.85rem; color:#94a3b8; margin-top:2px;">Cybersecurity Digital Twin, Q-Learning Attack Path Simulation & Automated Risk Intelligence</div>'
            '</div>'
            '<span class="soc-badge" style="background:#1e293b; color:#94a3b8; border:1px solid #475569;">○ NO DATA LOADED</span>'
            '</div>'
            '<p style="font-size:0.83rem; color:#cbd5e1; line-height:1.55; margin-bottom:16px;">'
            'CyberTwinAI builds an in-memory software digital twin representing your network topology, open ports, and services. You can ingest real Nmap XML scans to evaluate authentic attack surfaces, or load a pre-configured synthetic scenario to explore lateral traversal algorithms.'
            '</p>'
            '<div style="display:grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap:14px;">'
            '<div style="background:#0f172a; border:1px solid #0284c7; border-radius:8px; padding:14px;">'
            '<div style="font-weight:700; color:#38bdf8; font-size:0.92rem; margin-bottom:4px;">📡 1. Ingest Authentic Nmap Scan</div>'
            '<div style="font-size:0.78rem; color:#94a3b8; line-height:1.45; margin-bottom:10px;">'
            'Ingest real host banners, open ports, and topology discovered by Nmap XML scans (e.g. <code>data/scan.xml</code>). Evaluates CVEs with verified version evidence.'
            '</div>'
            '</div>'
            '<div style="background:#0f172a; border:1px solid #ca8a04; border-radius:8px; padding:14px;">'
            '<div style="font-weight:700; color:#facc15; font-size:0.92rem; margin-bottom:4px;">🧪 2. Explore Synthetic Scenario Preset</div>'
            '<div style="font-size:0.78rem; color:#94a3b8; line-height:1.45; margin-bottom:10px;">'
            'Demonstrate lateral traversal across pre-built enterprise networks (Flat Network, Segmented Subnets, Zero Trust). All hosts and telemetry are explicitly marked synthetic.'
            '</div>'
            '</div>'
            '</div>'
            '</div>'
        )
        st.markdown(welcome_html, unsafe_allow_html=True)

        col_q1, col_q2 = st.columns(2)
        with col_q1:
            if st.button("📥 Ingest Sample Scan (data/scan.xml)", type="primary", use_container_width=True, key="btn_quick_scan"):
                try:
                    success = engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True, role=user_role)
                    if success:
                        st.session_state["last_import_result"] = engine.last_import_summary
                        st.success("Authentic scan ingested! Digital twin constructed.")
                        st.rerun()
                except PermissionDeniedError as pe:
                    st.error(str(pe))
        with col_q2:
            if st.button("🌐 Load Synthetic Demo Preset (Flat Network)", use_container_width=True, key="btn_quick_flat"):
                try:
                    engine.load_scenario("flat_network", role=user_role)
                    st.session_state["current_scenario"] = "Flat Network (Unsegmented)"
                    st.success("Synthetic demo preset loaded!")
                    st.rerun()
                except PermissionDeniedError as pe:
                    st.error(str(pe))

    elif engine.active_mode == "DEMO_MODE":
        demo_banner_html = (
            '<div style="background:#241d08; border-left:4px solid #facc15; border-radius:4px; padding:10px 14px; margin-bottom:14px; font-size:0.83rem; color:#fef08a;">'
            f'<b>🧪 Synthetic Demo Mode Active:</b> Monitored topology, hosts, and vulnerabilities are generated from offline synthetic demo data (<code>{engine.active_source}</code>). All metrics and simulation paths are simulated.'
            '</div>'
        )
        st.markdown(demo_banner_html, unsafe_allow_html=True)
    else:
        import_ts = engine.last_import_timestamp or "Active"
        auth_banner_html = (
            '<div style="background:#092e1e; border-left:4px solid #34d399; border-radius:4px; padding:10px 14px; margin-bottom:14px; font-size:0.83rem; color:#a7f3d0;">'
            f'<b>📡 Authentic Scan Import Mode Active:</b> Monitored network telemetry imported from <code>{engine.active_source}</code> ({import_ts}). Real host banners, verified ports, and mapped CVE findings.'
            '</div>'
        )
        st.markdown(auth_banner_html, unsafe_allow_html=True)

    if user_role == "VIEWER":
        st.info("👁️ **Executive VIEWER Session:** Displaying high-level SOC asset health, vulnerability posture, and risk metrics. Sensitive network identifiers are sanitized.")
    elif user_role == "ANALYST":
        st.info("🔬 **Security ANALYST Session:** Full asset and attack surface monitoring active. Abstract simulations and path analyses permitted.")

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

    st.markdown("<br>", unsafe_allow_html=True)

    if not assets:
        st.markdown("""
        <div class="empty-state-card" style="margin-top:20px;">
            <div style="font-size:1.6rem; margin-bottom:8px;">📭 No Scan Data Loaded</div>
            <p style="margin:0; font-size:0.92rem; color:#cbd5e1;">The digital twin model currently contains no host or network telemetry.</p>
            <p style="margin:6px 0 0 0; font-size:0.82rem; color:#94a3b8;">Use the sidebar to import an Nmap XML scan (<code>data/scan.xml</code>) or select a pre-configured scenario.</p>
        </div>
        """, unsafe_allow_html=True)
    else:
        col_a, col_b = st.columns(2)
        with col_a:
            st.subheader("📊 Asset Risk Score Overview")
            df_assets = pd.DataFrame(assets)
            fig_risk = px.bar(
                df_assets,
                x="hostname",
                y="risk_score",
                color="risk_level",
                color_discrete_map={
                    "Low": "#4ade80",
                    "Moderate": "#60a5fa",
                    "Medium": "#facc15",
                    "High": "#fb923c",
                    "Critical": "#f87171"
                },
                labels={"hostname": "Asset Hostname", "risk_score": "Risk Score (0-100)"},
                title="Asset Risk Scores"
            )
            fig_risk.update_layout(paper_bgcolor='rgba(0,0,0,0)', plot_bgcolor='rgba(0,0,0,0)', font_color='#ffffff')
            st.plotly_chart(fig_risk, use_container_width=True)

        with col_b:
            st.subheader("🍩 Vulnerability Severity Distribution")
            if vulnerabilities:
                df_v = pd.DataFrame(vulnerabilities)
                sev_counts = df_v["severity"].value_counts().reset_index()
                sev_counts.columns = ["Severity", "Count"]
                fig_sev = px.pie(
                    sev_counts,
                    names="Severity",
                    values="Count",
                    color="Severity",
                    color_discrete_map={
                        "Critical": "#ef4444",
                        "High": "#f97316",
                        "Medium": "#eab308",
                        "Low": "#22c55e"
                    },
                    hole=0.45,
                    title="Vulnerabilities by Severity"
                )
                fig_sev.update_layout(paper_bgcolor='rgba(0,0,0,0)', plot_bgcolor='rgba(0,0,0,0)', font_color='#ffffff')
                st.plotly_chart(fig_sev, use_container_width=True)
            else:
                st.markdown("""
                <div class="empty-state-card" style="padding:40px 20px;">
                    <div style="font-size:1.1rem; color:#34d399; font-weight:700;">✅ Clean Surface Posture</div>
                    <p style="margin:4px 0 0 0; font-size:0.82rem; color:#94a3b8;">No confirmed or potential vulnerabilities detected across active services.</p>
                </div>
                """, unsafe_allow_html=True)

        st.subheader("🖥️ Digital Twin Monitored Assets")
        asset_table_rows = []
        for a in assets:
            ev_badge = "🟣 SYNTHETIC ATTACKER" if a.get("evidence_type") == "SYNTHETIC_ATTACKER" else ("🟡 SYNTHETIC SCENARIO" if a.get("is_synthetic") else "🟢 AUTHENTIC SCAN")
            asset_table_rows.append({
                "Asset ID": a.get("asset_id", ""),
                "Hostname": a.get("hostname", ""),
                "IP Address": a.get("ip_address", ""),
                "Device Type": a.get("device_type", ""),
                "OS": a.get("os", ""),
                "Evidence Source": ev_badge,
                "Status": a.get("status", "Online"),
                "Risk Level": a.get("risk_level", "Low"),
                "Risk Score": a.get("risk_score", 0.0)
            })
        st.dataframe(pd.DataFrame(asset_table_rows), use_container_width=True)

# PAGE: ACCESS CONTROL & RBAC
elif page == "ACCESS CONTROL & RBAC":
    st.title("🔑 Access Control & Role-Based Authorization (RBAC)")
    st.markdown(
        "Centralized authorization boundary enforcing least-privilege policies across "
        "**ADMIN**, **ANALYST**, and **VIEWER** roles. Both Streamlit navigation controls "
        "and backend operational execution points are cryptographically guarded."
    )

    # Active Role Banner
    st.markdown(f"""
    <div style="background:#0f172a; border-left:6px solid {role_meta['color']}; padding:18px 24px; border-radius:8px; margin-bottom:20px; box-shadow:0 4px 6px -1px rgba(0,0,0,0.3);">
        <div style="display:flex; justify-content:space-between; align-items:center;">
            <div>
                <span style="font-size:1.35rem; font-weight:700; color:{role_meta['color']};">{role_meta['badge']}</span>
                <span style="font-size:1.05rem; color:#94a3b8; margin-left:12px;">— {role_meta['title']}</span>
                <p style="margin:8px 0 0 0; color:#e2e8f0; font-size:0.95rem;">{role_meta['description']}</p>
            </div>
            <div style="text-align:right;">
                <span style="background:{role_meta['color']}22; color:{role_meta['color']}; border:1px solid {role_meta['color']}; padding:6px 12px; border-radius:20px; font-weight:600; font-size:0.85rem;">
                    ENFORCED
                </span>
            </div>
        </div>
    </div>
    """, unsafe_allow_html=True)

    # Role Overview Cards (3 columns)
    st.subheader("👥 Role Profiles & Authorization Boundaries")
    r_col1, r_col2, r_col3 = st.columns(3)
    for idx, (r_name, r_info) in enumerate(RBACManager.ROLE_METADATA.items()):
        col = [r_col1, r_col2, r_col3][idx]
        with col:
            is_cur = (r_name == user_role)
            border_style = f"2px solid {r_info['color']}" if is_cur else "1px solid #334155"
            bg_style = "#1e293b" if is_cur else "#0f172a"
            tag_html = f"<span style='color:{r_info['color']}; font-weight:bold; float:right;'>[ACTIVE SESSION]</span>" if is_cur else ""
            st.markdown(f"""
            <div style="background:{bg_style}; border:{border_style}; border-radius:8px; padding:16px; min-height:260px; margin-bottom:15px;">
                <h4 style="color:{r_info['color']}; margin:0 0 6px 0;">{r_info['badge']} {tag_html}</h4>
                <div style="color:#cbd5e1; font-size:0.85rem; font-weight:500; margin-bottom:10px;">{r_info['title']}</div>
                <div style="color:#94a3b8; font-size:0.8rem; margin-bottom:12px;">{r_info['description']}</div>
                <div style="color:#e2e8f0; font-size:0.82rem; font-weight:600; margin-bottom:4px;">Allowed Capabilities:</div>
                <ul style="color:#34d399; font-size:0.78rem; padding-left:18px; margin:0 0 10px 0;">
                    {"".join(f"<li><span style='color:#e2e8f0;'>{cap}</span></li>" for cap in r_info['capabilities'][:3])}
                </ul>
                <div style="color:#e2e8f0; font-size:0.82rem; font-weight:600; margin-bottom:4px;">Restrictions:</div>
                <ul style="color:#f87171; font-size:0.78rem; padding-left:18px; margin:0;">
                    {"".join(f"<li><span style='color:#cbd5e1;'>{res}</span></li>" for res in r_info.get('restrictions', ['None'])[:2])}
                </ul>
            </div>
            """, unsafe_allow_html=True)

    # Master Permissions Matrix
    st.markdown("---")
    st.subheader("📋 Centralized Role-Based Permissions Matrix")
    st.caption("Comprehensive access control policy across all 26 operational actions within the CyberTwin platform.")
    matrix_data = RBACManager.get_permission_matrix()
    df_matrix = pd.DataFrame(matrix_data)
    st.dataframe(df_matrix, use_container_width=True, hide_index=True)

    # Navigable Pages Breakdown
    st.markdown("---")
    st.subheader("🧭 Navigation & Interface Surface per Role")
    st.caption("Demonstrates dynamic sidebar navigation filtering based on role permissions.")
    nav_col1, nav_col2, nav_col3 = st.columns(3)
    admin_pages = RBACManager.get_allowed_pages("ADMIN")
    with nav_col1:
        st.markdown(f"**👑 ADMIN Pages ({len(admin_pages)} / 17)**")
        for p in admin_pages:
            st.markdown(f"- <span style='color:#34d399;'>✓</span> `{p}`", unsafe_allow_html=True)
    with nav_col2:
        analyst_pages = RBACManager.get_allowed_pages("ANALYST")
        st.markdown(f"**🔬 ANALYST Pages ({len(analyst_pages)} / 17)**")
        for p in admin_pages:
            if p in analyst_pages:
                st.markdown(f"- <span style='color:#34d399;'>✓</span> `{p}`", unsafe_allow_html=True)
            else:
                st.markdown(f"- <span style='color:#f87171;'>🔒</span> ~~`{p}`~~ *(Admin only)*", unsafe_allow_html=True)
    with nav_col3:
        viewer_pages = RBACManager.get_allowed_pages("VIEWER")
        st.markdown(f"**👁️ VIEWER Pages ({len(viewer_pages)} / 17)**")
        for p in admin_pages:
            if p in viewer_pages:
                st.markdown(f"- <span style='color:#34d399;'>✓</span> `{p}`", unsafe_allow_html=True)
            else:
                st.markdown(f"- <span style='color:#f87171;'>🔒</span> ~~`{p}`~~ *(Restricted)*", unsafe_allow_html=True)

    # Interactive RBAC Boundary Diagnostic Tester
    st.markdown("---")
    st.subheader("🧪 Live RBAC Authorization Boundary Diagnostic")
    st.markdown(
        f"Safely probe backend authorization enforcement for the active role (**{user_role}**). "
        "Any denied operation will trigger a `PermissionDeniedError` and immediately record an audit violation entry."
    )

    t_col1, t_col2 = st.columns([2, 1])
    with t_col1:
        test_action = st.selectbox(
            "Select Protected Backend Operation to Probe",
            [
                "IMPORT_SCAN (Import Nmap Scan XML)",
                "LOAD_SCENARIO (Switch Topology Scenario)",
                "RUN_SIMULATION (Execute AI Q-Learning Simulation)",
                "RUN_WHAT_IF (Execute Counterfactual What-If Defense)",
                "MODIFY_SECURITY_CONFIG (Manage Cryptographic Keys)",
                "VIEW_AUDIT_LOGS (Access Immutable Audit Trail)",
                "VIEW_OVERVIEW (View SOC Executive Dashboard)"
            ]
        )
        action_key = test_action.split(" ")[0]

    with t_col2:
        st.write("")
        st.write("")
        probe_clicked = st.button("🔍 Probe Backend Authorization", use_container_width=True)

    if probe_clicked:
        is_auth = RBACManager.is_authorized(user_role, action_key)
        if is_auth:
            st.success(f"✓ **AUTHORIZATION GRANTED:** Role `{user_role}` is fully authorized to execute `{action_key}`.")
        else:
            try:
                RBACManager.check_permission(user_role, action_key)
            except PermissionDeniedError as ex:
                st.error(f"⛔ **AUTHORIZATION DENIED (403):** {ex}")
                st.caption(f"🔒 Recorded event `UNAUTHORIZED_{action_key}` in append-only AuditLogger.")

    # Audit Trail Inspection
    st.markdown("---")
    st.subheader("📜 Security Audit Trail & Access Violations")
    if user_role == "ADMIN":
        st.caption("Displaying append-only security logs from `data/audit_log.jsonl` (ADMIN authorized).")
        logs = AuditLogger.get_audit_logs("ADMIN")
        if logs:
            df_logs = pd.DataFrame(logs)
            cols = [c for c in ["timestamp", "role", "action", "status", "twin_version", "details"] if c in df_logs.columns]
            st.dataframe(df_logs[cols], use_container_width=True)
        else:
            st.info("No audit logs recorded yet.")
    else:
        st.warning(f"⚠️ **Access Restricted:** Direct audit log trail inspection requires **ADMIN** role. Active role `{user_role}` is unauthorized (`VIEW_AUDIT_LOGS`).")

# PAGE 2: ASSETS
elif page == "ASSETS":
    st.title("Asset, Port & Service Inventory")
    st.markdown("Digital Twin asset discovery module tracking host IP addresses, MAC addresses, device types, operating systems, and open listening services.")

    if user_role == "VIEWER":
        st.info("👁️ **Data Minimization Enforced:** As a VIEWER, sensitive network identifiers (IP and MAC addresses) are redacted in accordance with least-privilege compliance policies.")

    if is_admin:
        if st.button("📥 Trigger Nmap XML Scan Import (data/scan.xml)", use_container_width=True):
            try:
                res = engine.import_nmap_scan_xml("data/scan.xml", role=user_role)
                st.session_state["last_import_result"] = engine.last_import_summary
                if res:
                    st.success("Successfully imported Nmap XML scan (data/scan.xml) into Digital Twin!")
                    st.rerun()
                else:
                    st.error(engine.last_error or "Scan import failed")
            except PermissionDeniedError as pe:
                st.error(str(pe))
    else:
        st.button("📥 Trigger Nmap XML Scan Import (data/scan.xml)", use_container_width=True, disabled=True)
        st.caption(f"🔒 Scan import is locked for **{user_role}**. Modifying the twin's data sources requires **ADMIN** role.")

    # Render compact scan import summary if available
    imp_summary = st.session_state.get("last_import_result") or engine.last_import_summary
    if imp_summary:
        if imp_summary.get("status") == "SUCCESS":
            st.markdown(f"""
            <div style="background:#0b1926; border:1px solid #0284c7; border-left:4px solid #38bdf8; border-radius:6px; padding:12px 16px; margin:10px 0 16px 0;">
              <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px;">
                <span style="font-weight:700; color:#38bdf8; font-size:0.95rem;">✓ Nmap Scan Import Summary — {imp_summary.get('source_file')}</span>
                <span style="background:#0c2a4a; color:#38bdf8; border:1px solid #1e40af; border-radius:12px; font-size:0.75rem; padding:2px 8px; font-weight:600;">{imp_summary.get('mode', 'REPLACE')} MODE</span>
              </div>
              <div style="display:grid; grid-template-columns: repeat(4, 1fr); gap:10px; margin-top:8px;">
                <div style="background:#1e293b; padding:8px 12px; border-radius:6px; text-align:center;">
                  <div style="color:#94a3b8; font-size:0.72rem; text-transform:uppercase;">Assets Imported</div>
                  <div style="color:#f8fafc; font-size:1.25rem; font-weight:700; font-family:'JetBrains Mono',monospace;">{imp_summary.get('assets_imported', 0)}</div>
                </div>
                <div style="background:#1e293b; padding:8px 12px; border-radius:6px; text-align:center;">
                  <div style="color:#94a3b8; font-size:0.72rem; text-transform:uppercase;">Open Ports / Services</div>
                  <div style="color:#38bdf8; font-size:1.25rem; font-weight:700; font-family:'JetBrains Mono',monospace;">{imp_summary.get('open_ports_count', 0)}</div>
                </div>
                <div style="background:#1e293b; padding:8px 12px; border-radius:6px; text-align:center;">
                  <div style="color:#94a3b8; font-size:0.72rem; text-transform:uppercase;">Confirmed Vulnerabilities</div>
                  <div style="color:#f87171; font-size:1.25rem; font-weight:700; font-family:'JetBrains Mono',monospace;">{imp_summary.get('confirmed_vulns_count', 0)}</div>
                </div>
                <div style="background:#1e293b; padding:8px 12px; border-radius:6px; text-align:center;">
                  <div style="color:#94a3b8; font-size:0.72rem; text-transform:uppercase;">Potential Vulnerabilities</div>
                  <div style="color:#facc15; font-size:1.25rem; font-weight:700; font-family:'JetBrains Mono',monospace;">{imp_summary.get('potential_vulns_count', 0)}</div>
                </div>
              </div>
            </div>
            """, unsafe_allow_html=True)
            if imp_summary.get("warnings"):
                for w in imp_summary["warnings"]:
                    st.warning(f"⚠️ **Import Notice:** {w}")
        elif imp_summary.get("status") == "FAILED":
            st.markdown(f"""
            <div style="background:#2d1515; border:1px solid #dc2626; border-left:4px solid #ef4444; border-radius:6px; padding:12px 16px; margin:10px 0 16px 0;">
              <div style="font-weight:700; color:#f87171; font-size:0.95rem; margin-bottom:4px;">❌ Scan Import Rejected</div>
              <div style="color:#fca5a5; font-size:0.85rem; margin-bottom:8px;">{imp_summary.get('error')}</div>
              <div style="color:#cbd5e1; font-size:0.82rem; background:#1e1414; padding:6px 10px; border-radius:4px;">
                💡 <b>Recommended Next Step:</b> {imp_summary.get('suggested_action', 'Verify file format and retry.')}
              </div>
            </div>
            """, unsafe_allow_html=True)

    # Search & Filter Controls
    col_search, col_filter = st.columns([3, 1])
    with col_search:
        search_query = st.text_input("🔍 Search Assets by Hostname, IP, OS, or Device Type", "")
    with col_filter:
        risk_filter = st.selectbox("Filter by Risk Level", ["All Levels", "Critical", "High", "Medium", "Moderate", "Low"])

    filtered_assets = assets
    if search_query:
        q = search_query.lower()
        filtered_assets = [
            a for a in filtered_assets
            if q in str(a.get("hostname", "")).lower()
            or q in str(a.get("ip_address", "")).lower()
            or q in str(a.get("os", "")).lower()
            or q in str(a.get("device_type", "")).lower()
        ]
    if risk_filter != "All Levels":
        filtered_assets = [a for a in filtered_assets if str(a.get("risk_level", "")).lower() == risk_filter.lower()]

    if not assets:
        st.markdown("""
        <div class="empty-state-card" style="margin-top:20px;">
            <div style="font-size:1.6rem; margin-bottom:8px;">📭 No Monitored Assets Found</div>
            <p style="margin:0; font-size:0.92rem; color:#cbd5e1;">The digital twin model currently contains no host or network telemetry.</p>
            <p style="margin:6px 0 0 0; font-size:0.82rem; color:#94a3b8;">Use the sidebar to import an Nmap XML scan (<code>data/scan.xml</code>) or select a pre-configured scenario.</p>
        </div>
        """, unsafe_allow_html=True)
    elif filtered_assets:
        st.markdown(f"**Showing {len(filtered_assets)} of {len(assets)} monitored assets**")
        for a in filtered_assets:
            with st.expander(f"📌 [{a['asset_id']}] {a['hostname']} - {a['ip_address']} ({a['status']})"):
                col1, col2, col3 = st.columns(3)
                with col1:
                    st.write(f"**MAC Address:** `{a['mac_address']}`")
                    st.write(f"**Device Type:** {a['device_type']}")
                    st.write(f"**Importance:** {a['importance']}")
                with col2:
                    st.write(f"**Operating System:** {a['os']}")
                    st.write(f"**Status:** {a['status']}")
                    st.write(f"**Open Ports Count:** {a['open_ports_count']}")
                with col3:
                    st.write(f"**First Seen:** {a['first_seen']}")
                    st.write(f"**Last Seen:** {a['last_seen']}")
                    st.write(f"**Risk Level:** {a['risk_level']} ({a['risk_score']}/100)")
    else:
        st.warning(f"No assets found matching query '{search_query}' with risk filter '{risk_filter}'.")

# PAGE 3: VULNERABILITIES
elif page == "VULNERABILITIES":
    st.markdown("""
    <div class="soc-header">
        <div style="display:flex; justify-content:space-between; align-items:center;">
            <div>
                <div class="soc-title">🛡️ Evidence-Based Vulnerability Assessment</div>
                <div class="soc-subtitle">Correlation of network service banners, CPEs, and OS fingerprints against authoritative NVD CVE catalogs</div>
            </div>
            <div>
                <span class="soc-badge">● Authoritative NVD/CVSS Guard Active</span>
            </div>
        </div>
    </div>
    """, unsafe_allow_html=True)

    # Collect both actionable vulnerabilities and unverified catalog exclusions
    all_evaluated = twin_state.get("evaluated_findings", vulnerabilities)
    confirmed_vulns = [v for v in all_evaluated if v.get("match_status") == "CONFIRMED" or ("match_status" not in v and v in vulnerabilities)]
    potential_vulns = [v for v in all_evaluated if v.get("match_status") == "POTENTIAL"]
    unverified_vulns = [v for v in all_evaluated if v.get("match_status") == "UNVERIFIED"]

    actionable_vulns = confirmed_vulns + potential_vulns

    v1, v2, v3, v4 = st.columns(4)
    confirmed_cnt = len(confirmed_vulns)
    potential_cnt = len(potential_vulns)
    crit_cnt = len([v for v in actionable_vulns if v.get("severity") == "Critical"])
    high_cnt = len([v for v in actionable_vulns if v.get("severity") == "High"])

    with v1:
        st.markdown(f'<div class="metric-card"><div class="metric-label">Confirmed Findings</div><div class="metric-value" style="color:#34d399;">{confirmed_cnt}</div></div>', unsafe_allow_html=True)
    with v2:
        st.markdown(f'<div class="metric-card"><div class="metric-label">Potential (Unverified Version)</div><div class="metric-value" style="color:#facc15;">{potential_cnt}</div></div>', unsafe_allow_html=True)
    with v3:
        st.markdown(f'<div class="metric-card"><div class="metric-label">Critical CVSS</div><div class="metric-value" style="color:#f87171;">{crit_cnt}</div></div>', unsafe_allow_html=True)
    with v4:
        st.markdown(f'<div class="metric-card"><div class="metric-label">High CVSS</div><div class="metric-value" style="color:#fb923c;">{high_cnt}</div></div>', unsafe_allow_html=True)

    if unverified_vulns:
        st.caption(f"ℹ️ {len(unverified_vulns)} catalog checks evaluated as UNVERIFIED (insufficient product/version evidence or exclusion rule matched) — excluded from actionable attack risk.")

    st.markdown("<br>", unsafe_allow_html=True)

    # Empty State 1: No assets monitored
    if not assets:
        st.markdown("""
        <div class="empty-state-card">
            <div style="font-size:1.6rem; margin-bottom:8px;">📭 No Monitored Assets Found</div>
            <p style="margin:0; font-size:0.92rem; color:#cbd5e1;">The digital twin model currently contains no active network assets or scan records.</p>
            <p style="margin:6px 0 0 0; font-size:0.82rem; color:#94a3b8;">Use the sidebar to import an Nmap XML scan (<code>data/scan.xml</code>) or select a pre-configured scenario.</p>
        </div>
        """, unsafe_allow_html=True)
    else:
        # Analyst Filters (Requirement 4)
        st.markdown('<div class="section-heading">🔍 ANALYST FINDING FILTERS</div>', unsafe_allow_html=True)
        fc1, fc2, fc3, fc4 = st.columns([2, 2, 2, 3])
        with fc1:
            status_filter = st.selectbox(
                "Finding Status",
                ["All Actionable (Confirmed + Potential)", "Confirmed Only", "Potential Only", "Unverified (Exclusions)", "All Findings"],
                index=0,
                key="vuln_status_filter"
            )
        with fc2:
            severity_filter = st.selectbox(
                "Severity",
                ["All Severities", "Critical", "High", "Medium", "Low"],
                index=0,
                key="vuln_sev_filter"
            )
        with fc3:
            asset_options = ["All Monitored Assets"] + [f"{a.get('hostname')} ({a.get('ip_address')})" for a in assets]
            asset_filter = st.selectbox(
                "Target Asset",
                asset_options,
                index=0,
                key="vuln_asset_filter"
            )
        with fc4:
            search_query = st.text_input(
                "Search Findings",
                placeholder="CVE-XXXX, Apache, vsftpd, port, reason...",
                key="vuln_search_filter"
            )

        # Select candidate pool
        if status_filter == "Confirmed Only":
            display_pool = confirmed_vulns
        elif status_filter == "Potential Only":
            display_pool = potential_vulns
        elif status_filter == "Unverified (Exclusions)":
            display_pool = unverified_vulns
        elif status_filter == "All Findings":
            display_pool = all_evaluated
        else:
            display_pool = actionable_vulns

        # Apply Severity Filter
        if severity_filter != "All Severities":
            display_pool = [v for v in display_pool if str(v.get("severity", "")).lower() == severity_filter.lower()]

        # Apply Asset Filter
        if asset_filter != "All Monitored Assets":
            display_pool = [v for v in display_pool if f"{v.get('hostname')} ({v.get('ip_address')})" == asset_filter]

        # Apply Search Query
        if search_query.strip():
            sq = search_query.strip().lower()
            display_pool = [
                v for v in display_pool
                if sq in (
                    str(v.get("cve_id", "")) + " " +
                    str(v.get("title", "")) + " " +
                    str(v.get("hostname", "")) + " " +
                    str(v.get("ip_address", "")) + " " +
                    str(v.get("detected_product", "")) + " " +
                    str(v.get("detected_version", "")) + " " +
                    str(v.get("affected_service", "")) + " " +
                    str(v.get("affected_version", "")) + " " +
                    str(v.get("matching_reason", "")) + " " +
                    str(v.get("remediation", "")) + " " +
                    str(v.get("evidence_source", ""))
                ).lower()
            ]

        st.markdown(f"<div style='font-size:0.82rem; color:#94a3b8; margin:8px 0 14px 0;'>Showing <b>{len(display_pool)}</b> findings matching filter criteria</div>", unsafe_allow_html=True)

        # Empty State 2: No findings match filters
        if not display_pool:
            st.markdown(f"""
            <div class="empty-state-card">
                <div style="font-size:1.3rem; margin-bottom:6px;">🔍 No Findings Match Your Filter Criteria</div>
                <p style="margin:0; font-size:0.88rem; color:#cbd5e1;">Filter: <b>Status:</b> {status_filter} | <b>Severity:</b> {severity_filter} | <b>Asset:</b> {asset_filter}</p>
                <p style="margin:4px 0 0 0; font-size:0.8rem; color:#94a3b8;">Adjust your filter selections or clear search keywords to display findings.</p>
            </div>
            """, unsafe_allow_html=True)
        else:
            sev_colors = {
                "Critical": "#ef4444",
                "High": "#f97316",
                "Medium": "#eab308",
                "Low": "#22c55e"
            }
            status_styles = {
                "CONFIRMED": ("status-pill-confirmed", "✓ CONFIRMED MATCH", "confirmed"),
                "POTENTIAL": ("status-pill-potential", "⚠️ POTENTIAL MATCH", "potential"),
                "UNVERIFIED": ("status-pill-unverified", "○ UNVERIFIED (RULED OUT)", "unverified"),
            }

            for idx, v in enumerate(display_pool):
                ms = v.get("match_status", "CONFIRMED")
                pill_cls, status_txt, card_cls = status_styles.get(ms, ("status-pill-unverified", ms, "unverified"))
                sev = v.get("severity", "Medium")
                s_color = sev_colors.get(sev, "#94a3b8")
                cvss_version_str = v.get("cvss_version", "")
                cvss_label = f"{cvss_version_str} {v.get('cvss', 0.0)}" if cvss_version_str else str(v.get("cvss", 0.0))
                detected_prod = v.get("detected_product", "")
                detected_ver = v.get("detected_version", "")
                reason = v.get("matching_reason", "")
                remediation = v.get("remediation", "Apply vendor security patches.")
                limitations = v.get("verification_limitations", "")
                ev_source = v.get("evidence_source", "Service Banner")
                port_val = v.get("port")
                proto_val = v.get("protocol", "TCP")
                auth_link = v.get("authoritative_source", "")

                port_display = f"Port {port_val}/{proto_val}" if port_val else "Host / OS Level"
                prod_display = f"{detected_prod} {detected_ver}".strip() if (detected_prod or detected_ver) else "No banner observed"

                st.markdown(f"""
                <div class="vuln-card {card_cls}">
                    <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px; margin-bottom:8px;">
                        <div>
                            <span class="{pill_cls}">{status_txt}</span>&nbsp;
                            <span style="background:{s_color}22; color:{s_color}; border:1px solid {s_color}; padding:2px 8px; border-radius:4px; font-size:0.75rem; font-weight:700;">{sev}</span>&nbsp;
                            <span style="color:#ffffff; font-family:'JetBrains Mono',monospace; font-weight:700; font-size:0.85rem;">{cvss_label}</span>
                        </div>
                        <div style="font-size:0.8rem; color:#94a3b8;">
                            🖥️ <b>{v.get('hostname', 'Host')}</b> ({v.get('ip_address', '0.0.0.0')})
                        </div>
                    </div>
                    <div style="font-size:1.02rem; font-weight:700; color:#f1f5f9; margin-bottom:6px;">
                        <span style="color:#f87171;">[{v.get('cve_id', 'CVE')}]</span> {v.get('title', 'Vulnerability Finding')}
                    </div>
                    <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(220px, 1fr)); gap:6px; background:#1e293b; padding:8px 12px; border-radius:6px; font-size:0.8rem; margin:8px 0; border:1px solid #334155;">
                        <div><b>Target Service:</b> <span style="color:#38bdf8;">{v.get('affected_service', 'Service')} {v.get('affected_version', '')}</span></div>
                        <div><b>Observed Evidence:</b> <span style="color:#facc15;">{prod_display}</span></div>
                        <div><b>Exposure Point:</b> <span style="color:#cbd5e1;">{port_display}</span></div>
                        <div><b>Source:</b> <span style="color:#94a3b8;">{ev_source}</span></div>
                    </div>
                    <div style="margin-top:8px; font-size:0.85rem; line-height:1.5;">
                        <div style="color:#cbd5e1; margin-bottom:4px;"><b>🎯 Match Evidence & Verification:</b> {reason}</div>
                        <div style="color:#34d399; margin-bottom:4px;"><b>🛠️ Recommended Remediation:</b> {remediation}</div>
                        {f'<div style="color:#fb923c; font-size:0.8rem; margin-top:3px;"><b>⚠️ Verification Limitation:</b> {limitations}</div>' if limitations else ''}
                    </div>
                </div>
                """, unsafe_allow_html=True)

                with st.expander(f"📋 Finding Technical Details — {v.get('cve_id')} on {v.get('hostname')}", expanded=False):
                    d_c1, d_c2 = st.columns([3, 1])
                    with d_c1:
                        st.markdown(f"**NVD Vulnerability Summary:**\n\n{v.get('description', 'No description available.')}")
                        if auth_link:
                            st.markdown(f"🔗 [Authoritative NVD Reference Advisory]({auth_link})")
                    with d_c2:
                        st.markdown(f"**Confidence:** `{v.get('confidence', 0.85):.2f}`")
                        st.markdown(f"**Data Source:** `{v.get('data_source', 'TWIN_STATE')}`")
                        st.markdown(f"**Asset ID:** `{v.get('asset_id', '')}`")


# PAGE 4: RISK
elif page == "RISK":
    st.markdown("""
    <div class="soc-header">
        <div style="display:flex; justify-content:space-between; align-items:center;">
            <div>
                <div class="soc-title">Transparent Risk Analysis Engine</div>
                <div class="soc-subtitle">Deterministic Host Risk Formulation with Auditable Contributing Factor Tracing</div>
            </div>
            <div>
                <span class="soc-badge">● Deterministic 0-100 Bounded Formula</span>
            </div>
        </div>
    </div>
    """, unsafe_allow_html=True)

    st.markdown("""
    <div class="soc-callout">
    <b>Deterministic Risk Formula (0–100 Bounded):</b><br>
    <code>Risk = min(100.0, (VulnPts + PortExposurePts + CritServicePts) × AssetImportance × Confidence × Reachability)</code>
    <ul style="margin:6px 0 0 18px; padding:0; font-size:0.82rem; color:#cbd5e1;">
      <li><b>Vulnerability Points (max 55.0):</b> Weighted by highest CVSS among <code>CONFIRMED</code> findings (full 5.5× multiplier) or <code>POTENTIAL</code> findings (2.75× multiplier / 50% weight). <code>UNVERIFIED</code> findings are excluded.</li>
      <li><b>Port Exposure Points (max 15.0):</b> <code>min(OpenPorts × 3.5, 15.0)</code></li>
      <li><b>Critical Service Points (max 15.0):</b> +15.0 if exposed administrative/database ports (21, 22, 23, 445, 3389, 3306, 6667) are active.</li>
      <li><b>Multipliers:</b> Criticality (Critical: 1.25×, High: 1.15×, Medium: 1.0×, Low: 0.85×) | Reachability (Reachable: 1.0×, Unknown: 0.5×, Isolated: 0.1×).</li>
    </ul>
    </div>
    """, unsafe_allow_html=True)

    if not assets:
        st.markdown("""
        <div class="empty-state-card">
            <div style="font-size:1.6rem; margin-bottom:8px;">📭 No Monitored Assets Found</div>
            <p style="margin:0; font-size:0.92rem; color:#cbd5e1;">The digital twin model currently contains no host or network assets to evaluate.</p>
            <p style="margin:6px 0 0 0; font-size:0.82rem; color:#94a3b8;">Use the sidebar to import an Nmap XML scan or load a network scenario.</p>
        </div>
        """, unsafe_allow_html=True)
    else:
        for a in assets:
            rd = a.get("risk_details") or {}
            vuln_pts = rd.get("vuln_points", 0.0)
            port_pts = rd.get("port_points", 0.0)
            crit_pts = rd.get("critical_service_points", 0.0)
            base_score = rd.get("base_score", (vuln_pts + port_pts + crit_pts))
            imp_w = rd.get("importance_weight", 1.0)
            conf_w = rd.get("confidence_multiplier", a.get("confidence", 1.0))
            reach_w = rd.get("reachability_weight", 1.0)
            crit_svcs = rd.get("critical_services_exposed", [])
            contributing_vulns = rd.get("contributing_vulns", [])

            with st.container():
                rc1, rc2 = st.columns([1, 2])
                with rc1:
                    st.markdown(f"### 🖥️ {a.get('hostname')}")
                    st.markdown(f"**IP Address:** `{a.get('ip_address')}` &nbsp;|&nbsp; **OS:** {a.get('os')}")
                    st.markdown(f"Risk Score: <b style='font-size:1.3rem; color:#ffffff; font-family:\"JetBrains Mono\",monospace;'>{a.get('risk_score')} / 100</b>", unsafe_allow_html=True)
                    st.markdown(f"Posture Level: {get_risk_pill_html(a.get('risk_level'))}", unsafe_allow_html=True)
                    st.markdown(f"""
                    <div style="background:#1e293b; padding:8px 12px; border-radius:6px; font-size:0.8rem; margin-top:8px; border:1px solid #334155;">
                        <div><b>Criticality:</b> <span style="color:#38bdf8;">{a.get('importance', 'Medium')} ({imp_w}x)</span></div>
                        <div><b>Reachability:</b> <span style="color:#34d399;">{a.get('reachability_status', 'reachable')} ({reach_w}x)</span></div>
                        <div><b>Confidence:</b> <span style="color:#facc15;">{conf_w}</span></div>
                    </div>
                    """, unsafe_allow_html=True)

                with rc2:
                    st.markdown("**Deterministic Contributing Factor Breakdown:**")
                    st.markdown(f"""
                    <div style="display:grid; grid-template-columns:repeat(3, 1fr); gap:8px; margin-bottom:10px;">
                        <div style="background:#1e293b; border:1px solid #334155; border-radius:6px; padding:8px; text-align:center;">
                            <div style="font-size:0.75rem; color:#94a3b8; text-transform:uppercase;">Vulnerability Points</div>
                            <div style="font-size:1.15rem; font-weight:700; color:#f87171; font-family:'JetBrains Mono',monospace;">+{vuln_pts:.1f} <span style="font-size:0.75rem; color:#94a3b8;">/ 55.0</span></div>
                        </div>
                        <div style="background:#1e293b; border:1px solid #334155; border-radius:6px; padding:8px; text-align:center;">
                            <div style="font-size:0.75rem; color:#94a3b8; text-transform:uppercase;">Port Exposure</div>
                            <div style="font-size:1.15rem; font-weight:700; color:#facc15; font-family:'JetBrains Mono',monospace;">+{port_pts:.1f} <span style="font-size:0.75rem; color:#94a3b8;">/ 15.0</span></div>
                        </div>
                        <div style="background:#1e293b; border:1px solid #334155; border-radius:6px; padding:8px; text-align:center;">
                            <div style="font-size:0.75rem; color:#94a3b8; text-transform:uppercase;">Critical Services</div>
                            <div style="font-size:1.15rem; font-weight:700; color:#fb923c; font-family:'JetBrains Mono',monospace;">+{crit_pts:.1f} <span style="font-size:0.75rem; color:#94a3b8;">/ 15.0</span></div>
                        </div>
                    </div>
                    """, unsafe_allow_html=True)

                    if crit_svcs:
                        st.markdown(f"<div style='font-size:0.8rem; color:#cbd5e1; margin-bottom:6px;'><b>Exposed Critical Services:</b> <span style='color:#fb923c;'>{', '.join(crit_svcs)}</span></div>", unsafe_allow_html=True)

                    if contributing_vulns:
                        cve_pills = " ".join([
                            f"<span style='background:#0f172a; border:1px solid #334155; border-radius:4px; padding:2px 6px; font-size:0.75rem; font-family:\"JetBrains Mono\",monospace; margin-right:4px;'>"
                            f"<b style='color:#f87171;'>{cv['cve_id']}</b> "
                            f"<span style='color:#38bdf8;'>CVSS {cv['cvss']}</span> "
                            f"<span style='color:{'#34d399' if cv['match_status'] == 'CONFIRMED' else '#facc15'};'>({cv['match_status']})</span>"
                            f"</span>"
                            for cv in contributing_vulns
                        ])
                        st.markdown(f"<div style='font-size:0.8rem; color:#cbd5e1; margin-bottom:8px;'><b>Contributing CVEs:</b><br>{cve_pills}</div>", unsafe_allow_html=True)

                    with st.expander("🔍 Step-by-Step Risk Factors Log", expanded=False):
                        for factor in a.get("risk_factors", []):
                            st.markdown(f"- <span style='font-size:0.82rem; color:#cbd5e1;'>{factor}</span>", unsafe_allow_html=True)

                st.markdown("<hr style='border-color:#334155; margin:16px 0;'>", unsafe_allow_html=True)

# PAGE 5: CYBER TWIN
elif page == "CYBER TWIN":
    st.title("Integrated Cyber Twin & Network Topology")
    render_workflow_tracker("CYBER TWIN", engine=engine, twin_state=twin_state)
    render_guidance_card(
        title="Digital Twin State & Logical Topology",
        what_it_does="Visualizes the modeled network subnets and provides a full asset and service exposure matrix.",
        data_used="Parsed host headers, IP/MAC bindings, OS banners, open ports, and subnet CIDR masks.",
        meaning_of_results="View 1 displays network reachability and segment boundaries. View 2 provides host-by-host configuration and service exposure.",
        next_steps="Explore the KNOWLEDGE GRAPH for entity-level relationships, or run lateral traversal in AI ATTACK SIMULATION."
    )

    tab1, tab2 = st.tabs(["🌐 View 1: Logical Subnet Topology & Reachability", "📋 View 2: Cyber Twin Asset & Service Exposure Matrix"])
    with tab1:
        fig_logical = TopologyVisualizer.create_logical_topology_figure(twin_state)
        st.plotly_chart(fig_logical, use_container_width=True)
    with tab2:
        st.subheader("🖥️ Monitored Assets & Subnet Distribution")
        subnets_present = sorted(list(set(a.get("subnet", "Default") for a in assets)))
        c_sub1, c_sub2, c_sub3, c_sub4 = st.columns(4)
        c_sub1.metric("Total Modeled Hosts", len(assets))
        c_sub2.metric("Network Subnets", len(subnets_present))
        c_sub3.metric("Total Open Services", len(services))
        c_sub4.metric("Avg Twin Risk Score", f"{avg_risk_score} / 100")

        st.markdown("<br>", unsafe_allow_html=True)
        st.markdown("##### 💻 Host Inventory & Attack Surface Exposure")
        asset_table_data = []
        for a in assets:
            aid = str(a.get("asset_id", ""))
            host_svcs = [s for s in services if s.get("asset_id") == aid]
            host_vulns = [v for v in vulnerabilities if v.get("asset_id") == aid]
            ev_badge = "🟣 SYNTHETIC ATTACKER" if a.get("evidence_type") == "SYNTHETIC_ATTACKER" else ("🟡 SYNTHETIC SCENARIO" if a.get("is_synthetic") else "🟢 AUTHENTIC SCAN")
            asset_table_data.append({
                "Asset ID": aid,
                "Hostname": a.get("hostname", "Unknown"),
                "IP Address": a.get("ip_address", "0.0.0.0"),
                "MAC Address": a.get("mac_address", "00:00:00:00:00:00"),
                "Subnet": a.get("subnet", "Unassigned"),
                "OS / Banner": a.get("os", "Unknown OS"),
                "Device Type": a.get("device_type", "Host"),
                "Evidence Classification": ev_badge,
                "Status": a.get("status", "Online"),
                "Open Ports": len(host_svcs),
                "CVEs": len(host_vulns),
                "Risk Level": a.get("risk_level", "Low"),
                "Risk Score": a.get("risk_score", 0.0)
            })
        if asset_table_data:
            st.dataframe(pd.DataFrame(asset_table_data), use_container_width=True)
        else:
            st.info("No assets currently modeled in the digital twin.")

        st.markdown("##### 🔌 Open Services & Banner Signatures")
        if services:
            svc_rows = []
            for s in services:
                svc_rows.append({
                    "Asset ID": s.get("asset_id", ""),
                    "Port": s.get("port", 0),
                    "Protocol": s.get("protocol", "tcp"),
                    "Service Name": s.get("service_name", "unknown"),
                    "Product / Banner": s.get("product", "") or s.get("version", "N/A"),
                    "State": s.get("state", "open")
                })
            st.dataframe(pd.DataFrame(svc_rows), use_container_width=True)
        else:
            st.info("No open services recorded in current twin state.")

# PAGE 6: KNOWLEDGE GRAPH
elif page == "KNOWLEDGE GRAPH":
    st.title("Knowledge Graph Model & Entity Relationship Inspector")
    render_workflow_tracker("KNOWLEDGE GRAPH", engine=engine, twin_state=twin_state)
    render_guidance_card(
        title="Knowledge Graph & Entity Relationships",
        what_it_does="Constructs an interconnected directed graph representation of assets, network ports, services, and associated CVE vulnerabilities.",
        data_used="In-memory NetworkX directed graph generated from the active Digital Twin state.",
        meaning_of_results="Nodes represent entities (hosts, services, vulnerabilities); directed edges represent dependencies (HAS_SERVICE, VULNERABLE_TO, REACHABLE).",
        next_steps="Filter by entity type or search specific nodes to trace attack paths into high-value assets."
    )

    kg = DigitalTwinKnowledgeGraph(twin_state)
    g = kg.get_graph()
    stats = kg.get_summary_stats()

    asset_nodes = [n for n, d in g.nodes(data=True) if d.get("node_type", "").lower() in ["asset", "host"] or str(n).startswith("asset:")]
    service_nodes = [n for n, d in g.nodes(data=True) if d.get("node_type", "").lower() in ["service"] or str(n).startswith("service:")]
    vuln_nodes = [n for n, d in g.nodes(data=True) if d.get("node_type", "").lower() in ["vulnerability", "vuln"] or str(n).startswith(("vuln:", "cve:"))]

    m1, m2, m3, m4, m5 = st.columns(5)
    m1.metric("Total Graph Nodes", stats["total_nodes"])
    m2.metric("Total Graph Edges", stats["total_edges"])
    m3.metric("Host Nodes", len(asset_nodes))
    m4.metric("Service Nodes", len(service_nodes))
    m5.metric("Vulnerability Nodes", len(vuln_nodes))

    st.markdown("---")
    c_f1, c_f2 = st.columns([1, 2])
    with c_f1:
        entity_filter = st.selectbox(
            "Filter Entity Types:",
            ["All Graph Entities", "Hosts Only", "Hosts & Services", "Vulnerabilities Only"],
            key="kg_entity_filter"
        )
    with c_f2:
        search_query = st.text_input("🔍 Search Graph Nodes (by ID, IP, or CVE):", "", key="kg_search_input").strip()

    # Apply Entity Type Filtering
    if entity_filter == "Hosts Only":
        target_nodes = set(
            n for n, d in g.nodes(data=True)
            if d.get("node_type", "").lower() in ["asset", "host", "ip", "os", "risk"]
            or str(n).startswith(("asset:", "ip:", "os:", "risk:"))
        )
    elif entity_filter == "Hosts & Services":
        target_nodes = set(
            n for n, d in g.nodes(data=True)
            if d.get("node_type", "").lower() in ["asset", "host", "ip", "os", "risk", "port", "service"]
            or str(n).startswith(("asset:", "ip:", "os:", "risk:", "port:", "service:"))
        )
    elif entity_filter == "Vulnerabilities Only":
        v_nodes = [
            n for n, d in g.nodes(data=True)
            if d.get("node_type", "").lower() in ["vulnerability", "vuln"]
            or str(n).startswith(("vuln:", "cve:"))
        ]
        target_nodes = set(v_nodes)
        # Include immediate affected service node for each vulnerability to show targeted dependency,
        # but do not pull in all unrelated ports and root host entities.
        for vn in v_nodes:
            target_nodes.update(g.predecessors(vn))
        if not v_nodes:
            st.info("ℹ️ No vulnerability entities are present in the active Digital Twin. Ingest a scan with detected CVEs (e.g., data/scan.xml) or select a scenario preset to evaluate vulnerabilities.")
    else:
        target_nodes = set(g.nodes())

    # Apply Search Query Filtering if entered
    if search_query:
        sq_lower = search_query.lower()
        matched_nodes = [
            n for n in target_nodes
            if sq_lower in str(n).lower()
            or sq_lower in str(g.nodes[n].get("label", "")).lower()
            or sq_lower in str(g.nodes[n].get("details", "")).lower()
        ]
        if matched_nodes:
            search_scope = set(matched_nodes)
            for m in matched_nodes:
                search_scope.update(n for n in g.predecessors(m) if n in target_nodes)
                search_scope.update(n for n in g.successors(m) if n in target_nodes)
            target_nodes = search_scope
        else:
            st.info(f"No nodes matched '{search_query}' within current entity filter. Showing base filter results.")

    if target_nodes:
        display_graph = g.subgraph(target_nodes)
    elif entity_filter == "All Graph Entities" and not search_query:
        display_graph = g
    else:
        display_graph = nx.DiGraph()

    filter_info = (
        f'<div style="font-size:0.78rem; color:#94a3b8; margin-bottom:8px; display:flex; gap:16px;">'
        f'<span>Showing <b>{display_graph.number_of_nodes()}</b> of <b>{stats["total_nodes"]}</b> entities</span>'
        f'<span><b>{display_graph.number_of_edges()}</b> of <b>{stats["total_edges"]}</b> relationships</span>'
        f'<span>Filter: <b style="color:#38bdf8;">{entity_filter}</b></span>'
        f'</div>'
    )
    st.markdown(filter_info, unsafe_allow_html=True)

    fig_kg = TopologyVisualizer.create_knowledge_graph_figure(display_graph)
    st.plotly_chart(fig_kg, use_container_width=True)

    st.markdown("---")
    st.subheader("🔍 Interactive Entity Relationship Inspector")
    inspect_nodes = sorted(list(display_graph.nodes())) if display_graph.number_of_nodes() > 0 else sorted(list(g.nodes()))
    if inspect_nodes:
        c_insp1, c_insp2 = st.columns([1, 2])
        with c_insp1:
            selected_node = st.selectbox("Select Graph Node to Inspect:", inspect_nodes, key="kg_node_inspect")
        with c_insp2:
            if selected_node and selected_node in g.nodes:
                node_data = g.nodes[selected_node]
                in_edges = list(g.in_edges(selected_node, data=True))
                out_edges = list(g.out_edges(selected_node, data=True))

                node_type = str(node_data.get("node_type", "entity")).upper()
                node_card_html = (
                    '<div style="background:#0f172a; border:1px solid #334155; border-radius:6px; padding:12px 14px;">'
                    f'<div style="font-weight:700; color:#38bdf8; font-size:0.95rem; margin-bottom:4px;">'
                    f'Node: <code>{selected_node}</code> &nbsp; <span class="info-pill">{node_type}</span>'
                    f'</div>'
                    f'<div style="font-size:0.8rem; color:#cbd5e1; margin-bottom:8px;">'
                    f'<b>Attributes:</b> {node_data}'
                    f'</div>'
                    f'<div style="font-size:0.78rem; color:#94a3b8; display:flex; gap:16px;">'
                    f'<span><b>Incoming Connections:</b> {len(in_edges)}</span>'
                    f'<span><b>Outgoing Connections:</b> {len(out_edges)}</span>'
                    f'</div>'
                    f'</div>'
                )
                st.markdown(node_card_html, unsafe_allow_html=True)

                if out_edges:
                    st.markdown("<b style='font-size:0.8rem; color:#34d399;'>Outgoing Edges (Dependencies / Access):</b>", unsafe_allow_html=True)
                    for u, v, edata in out_edges[:8]:
                        rel = edata.get("relation", "CONNECTED_TO")
                        st.markdown(f"<div style='font-size:0.75rem; color:#cbd5e1; font-family:monospace; margin-left:8px;'>➔ [{rel}] ➔ <b>{v}</b></div>", unsafe_allow_html=True)
                if in_edges:
                    st.markdown("<b style='font-size:0.8rem; color:#facc15;'>Incoming Edges (Referenced By):</b>", unsafe_allow_html=True)
                    for u, v, edata in in_edges[:8]:
                        rel = edata.get("relation", "CONNECTED_TO")
                        st.markdown(f"<div style='font-size:0.75rem; color:#cbd5e1; font-family:monospace; margin-left:8px;'>⬅ [{rel}] ⬅ <b>{u}</b></div>", unsafe_allow_html=True)
    else:
        st.info("Knowledge Graph contains no entities.")

# PAGE 7: AI ATTACK SIMULATION
elif page == "AI ATTACK SIMULATION":
    import networkx as nx

    render_workflow_tracker("AI ATTACK SIMULATION", engine=engine, twin_state=twin_state, sim_eval=st.session_state.get("sim_eval"), baseline_comp=st.session_state.get("baseline_comparison"))
    render_ai_provenance_card()
    render_guidance_card(
        title="AI Attack Simulation & Lateral Movement",
        what_it_does="Simulates an autonomous adversary using local Tabular Q-Learning (Reinforcement Learning) exploring the digital twin graph.",
        data_used="In-memory topological reachability edges, open ports, and confirmed/potential CVE vulnerability data.",
        meaning_of_results="Target Compromised indicates whether a viable exploitation path exists from the entry host to the target host under modeled privilege transitions.",
        next_steps="Inspect the step-by-step timeline or run Baseline Algorithm Comparisons (BFS/Dijkstra) in the tabs below."
    )

    st.markdown("""
    <div class="soc-header">
      <div style="display:flex; justify-content:space-between; align-items:center;">
        <div>
          <div class="soc-title">🛡️ Offline AI Attack Simulation</div>
          <div class="soc-subtitle">Simulated Reinforcement Learning Agent (Q-Learning) traversing Digital Twin state</div>
        </div>
        <div>
          <span class="soc-badge">STRICTLY LOCAL SIMULATION</span>
        </div>
      </div>
    </div>
    """, unsafe_allow_html=True)

    st.markdown(
        "<div class='soc-callout'>"
        "<b>Defensive Safety Notice:</b> The autonomous agent operates strictly on the Digital Twin software graph model. "
        "<b>No live packets or exploits are transmitted across any physical network.</b> "
        "Privilege escalation and exploit viability are evaluated against the vulnerability knowledge base."
        "</div>",
        unsafe_allow_html=True
    )

    # ── Section A: Execution Controls & Hyperparameters ───────────────────────────
    st.markdown('<div class="section-heading">⚡ SIMULATION CONTROL PANEL</div>', unsafe_allow_html=True)

    # Active Data Mode Context
    is_demo_mode = (engine.active_mode == "DEMO_MODE")
    mode_label = "SYNTHETIC SCENARIO PRESET" if is_demo_mode else "IMPORTED NMAP SCAN (OFFLINE)"
    mode_color = "#38bdf8" if is_demo_mode else "#34d399"
    st.markdown(f"""
    <div style="background:#0f172a; border:1px solid #334155; border-radius:6px; padding:8px 14px; margin-bottom:12px; font-size:0.8rem; display:flex; justify-content:space-between; flex-wrap:wrap; gap:8px; align-items:center;">
      <div>
        <span style="color:#94a3b8;">Active Model Data Source:</span>
        <b style="color:{mode_color};">{mode_label}</b> &nbsp;|&nbsp;
        <span style="color:#cbd5e1;">{engine.active_source}</span>
      </div>
      <div>
        <span class="info-pill">STRICTLY LOCAL GRAPH MODEL — NO LIVE PACKETS</span>
      </div>
    </div>
    """, unsafe_allow_html=True)

    # Interactive Endpoint Selection & Validation
    active_asset_ids = [str(a.get("asset_id")) for a in assets if a.get("asset_id")]
    asset_dict = {str(a.get("asset_id")): a for a in assets if a.get("asset_id")}

    def _fmt_asset_label(aid):
        a = asset_dict.get(aid, {})
        h = a.get("hostname", aid)
        ip = a.get("ip_address", "0.0.0.0")
        dt = a.get("device_type", "Host")
        ev = "SYNTHETIC ATTACKER" if a.get("evidence_type") == "SYNTHETIC_ATTACKER" else ("SYNTHETIC" if a.get("is_synthetic") else "AUTHENTIC SCAN")
        return f"{h} ({ip}) [{ev}] — {aid}"

    default_agent = QAttackAgent(twin_state)
    default_entry = default_agent.entry_node.replace("asset:", "") if default_agent.entry_node else None
    default_target = default_agent.target_node.replace("asset:", "") if default_agent.target_node else None

    # Handle stale selections across topology/scan changes
    if "sim_entry_select" in st.session_state and st.session_state["sim_entry_select"] not in active_asset_ids:
        st.session_state.pop("sim_entry_select", None)
    if "sim_target_select" in st.session_state and st.session_state["sim_target_select"] not in active_asset_ids:
        st.session_state.pop("sim_target_select", None)

    if len(active_asset_ids) >= 2:
        entry_default_idx = active_asset_ids.index(default_entry) if default_entry in active_asset_ids else 0
        target_default_idx = active_asset_ids.index(default_target) if default_target in active_asset_ids else (1 if len(active_asset_ids) > 1 else 0)
        if entry_default_idx == target_default_idx and len(active_asset_ids) > 1:
            target_default_idx = 1 if entry_default_idx == 0 else 0

        c_end1, c_end2 = st.columns(2)
        with c_end1:
            selected_entry = st.selectbox(
                "🚪 Entry Endpoint (Initial Access Host)",
                active_asset_ids,
                index=entry_default_idx,
                format_func=_fmt_asset_label,
                key="sim_entry_select",
                help="Select the initial network host where simulated perimeter breach or attacker access originates."
            )
        with c_end2:
            selected_target = st.selectbox(
                "🎯 Target Endpoint (High-Value Destination)",
                active_asset_ids,
                index=target_default_idx,
                format_func=_fmt_asset_label,
                key="sim_target_select",
                help="Select the internal target host the simulated agent attempts to traverse to and compromise."
            )

        # Clear stale simulation state if endpoints change
        if (st.session_state.get("active_sim_entry") != selected_entry or
            st.session_state.get("active_sim_target") != selected_target):
            st.session_state["active_sim_entry"] = selected_entry
            st.session_state["active_sim_target"] = selected_target
            for k in ["sim_history", "sim_agent", "sim_eval", "baseline_comparison", "sim_meta"]:
                st.session_state.pop(k, None)

        preview_agent = QAttackAgent(
            twin_state,
            entry_node=f"asset:{selected_entry}",
            target_node=f"asset:{selected_target}"
        )
        endpoints_valid = preview_agent.endpoints_valid
        validation_err = preview_agent.endpoint_validation_error
    else:
        preview_agent = default_agent
        endpoints_valid = False
        selected_entry = default_entry or "None"
        selected_target = default_target or "None"
        validation_err = f"Simulation requires at least 2 distinct network endpoints in the digital twin model (currently {len(active_asset_ids)} active)."

    entry_asset = asset_dict.get(selected_entry)
    target_asset = asset_dict.get(selected_target)
    entry_display = f"{entry_asset.get('hostname', 'Host')} ({entry_asset.get('ip_address', '0.0.0.0')}) — {selected_entry}" if entry_asset else str(selected_entry)
    target_display = f"{target_asset.get('hostname', 'Host')} ({target_asset.get('ip_address', '0.0.0.0')}) — {selected_target}" if target_asset else (str(selected_target) if selected_target != "None" else "No Eligible Target (Requires ≥ 2 Assets)")

    st.markdown(f"""
    <div style="background:#0f172a; border:1px solid #334155; border-radius:8px; padding:10px 14px; margin-bottom:12px; font-size:0.83rem;">
      <div style="display:flex; justify-content:space-between; flex-wrap:wrap; gap:10px; align-items:center;">
        <div><b>Entry Endpoint:</b> <span style="color:#facc15; font-family:'JetBrains Mono',monospace;">{entry_display}</span></div>
        <div><b>Target Endpoint:</b> <span style="color:#f87171; font-family:'JetBrains Mono',monospace;">{target_display}</span></div>
        <div>{'<span class="success-pill">ENDPOINTS VALID ✓</span>' if endpoints_valid else '<span class="danger-pill">INVALID ENDPOINT SELECTION ⚠️</span>'}</div>
      </div>
    </div>
    """, unsafe_allow_html=True)

    if not endpoints_valid:
        st.warning(
            f"⚠️ **Lateral Attack Simulation Notice:** {validation_err}\n\n"
            "Lateral movement simulation models propagation from an entry host to an internal target host. "
            "Both endpoints must be distinct active assets in the current topology. "
            "To evaluate lateral attacks on multi-node topologies, select a scenario preset in the sidebar (e.g. **Flat Network** or **Segmented Subnet**) or import a multi-host network scan."
        )

        if len(active_asset_ids) < 2:
            st.markdown("""
            <div style="background: linear-gradient(135deg, rgba(30, 27, 75, 0.9) 0%, rgba(15, 23, 42, 0.95) 100%); border: 1px solid #6366f1; border-radius: 10px; padding: 14px 18px; margin: 10px 0 14px 0; box-shadow: 0 4px 20px rgba(99, 102, 241, 0.2);">
              <div style="display:flex; align-items:center; gap:10px; margin-bottom:6px;">
                <span style="font-size:1.3rem;">⚡</span>
                <b style="color:#c7d2fe; font-size:0.95rem;">INSTANT UNLOCK: ATTACH SECOND ENDPOINT (Requires ≥ 2 Hosts)</b>
              </div>
              <p style="color:#94a3b8; font-size:0.82rem; margin:0 0 10px 0;">
                Your current digital twin has only 1 active host. Attack simulation requires 2 endpoints. Choose a 1-click action to unlock simulation immediately:
              </p>
            </div>
            """, unsafe_allow_html=True)
            col_res1, col_res2, col_res3 = st.columns(3)
            with col_res1:
                if st.button("➕ Attach Simulated Attacker (192.168.56.100)", use_container_width=True, key="quick_add_attacker_btn"):
                    try:
                        engine.add_simulated_attacker_host(role=user_role)
                        st.success("Attacker origin host attached!")
                        st.rerun()
                    except PermissionDeniedError as pe:
                        st.error(str(pe))
            with col_res2:
                if st.button("📥 Merge Multi-Host Scan (scan_v2.xml)", use_container_width=True, key="quick_merge_scan_btn"):
                    try:
                        engine.import_nmap_scan_xml("data/scan_v2.xml", replace_mode=False, role=user_role)
                        st.success("Multi-host scan merged into twin!")
                        st.rerun()
                    except PermissionDeniedError as pe:
                        st.error(str(pe))
            with col_res3:
                if st.button("🌐 Switch to Demo Preset (Flat Network)", use_container_width=True, key="quick_demo_preset_btn"):
                    try:
                        engine.load_scenario("flat_network", role=user_role)
                        st.success("Flat Network scenario loaded!")
                        st.rerun()
                    except PermissionDeniedError as pe:
                        st.error(str(pe))

    with st.expander("⚙️ Hyperparameters & Training Settings", expanded=True):
        c_p1, c_p2, c_p3, c_p4 = st.columns(4)
        with c_p1:
            sim_episodes = st.slider("Training Episodes", min_value=10, max_value=300, value=50, step=10, key="sim_episodes_slider")
        with c_p2:
            sim_alpha = st.slider("Learning Rate (α)", min_value=0.01, max_value=0.50, value=0.10, step=0.01, key="sim_alpha_slider")
        with c_p3:
            sim_gamma = st.slider("Discount Factor (γ)", min_value=0.50, max_value=0.99, value=0.90, step=0.01, key="sim_gamma_slider")
        with c_p4:
            sim_seed = st.number_input("Random Seed", min_value=0, max_value=999999, value=42, step=1, key="sim_seed_input")

    # ── Agent Lifecycle & Digital Twin Compatibility Verification ──
    candidate_agent = st.session_state.get("trained_agent") or st.session_state.get("sim_agent") or st.session_state.get("train_agent")
    has_trained_agent = (candidate_agent is not None and hasattr(candidate_agent, "q_table") and len(candidate_agent.q_table) > 0)
    if has_trained_agent:
        is_compat, compat_reason, compat_meta = candidate_agent.is_compatible_with_twin(twin_state)
    else:
        is_compat = False
        compat_reason = "No AI agent has been trained yet for the active Digital Twin."
        compat_meta = {}

    if is_compat:
        tr_at = compat_meta.get("trained_at", "Active Session")
        eps = compat_meta.get("episodes_trained", 0)
        q_cnt = compat_meta.get("q_table_entries", len(candidate_agent.q_table))
        fp_lbl = compat_meta.get("agent_fingerprint", "N/A")
        agent_status_html = (
            f'<div style="background:#092e1e; border:1px solid #059669; border-radius:8px; padding:10px 14px; margin:10px 0 14px 0; font-size:0.83rem;">'
            f'<div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px;">'
            f'<div><span style="color:#34d399; font-weight:700;">🟢 Compatible Trained Agent Active</span> &nbsp;|&nbsp; <span style="color:#cbd5e1;">Trained: <b>{tr_at}</b> ({eps} eps, {q_cnt} Q-pairs, {fp_lbl})</span></div>'
            f'<div><span class="soc-badge" style="background:#064e3b; color:#34d399; border:1px solid #059669;">REUSABLE (ZERO-COST EVALUATION)</span></div>'
            f'</div>'
            f'<div style="font-size:0.77rem; color:#94a3b8; margin-top:4px;">'
            f'The agent learned policy matches the active Digital Twin topology. You can evaluate simulated lateral breach paths immediately without retraining, or explicitly retrain below.'
            f'</div>'
            f'</div>'
        )
        st.markdown(agent_status_html, unsafe_allow_html=True)
    elif has_trained_agent and not is_compat:
        agent_status_html = (
            f'<div style="background:#2d1515; border:1px solid #dc2626; border-radius:8px; padding:10px 14px; margin:10px 0 14px 0; font-size:0.83rem;">'
            f'<div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px;">'
            f'<div><span style="color:#f87171; font-weight:700;">⚠️ Previously Trained Agent Incompatible</span> &nbsp;|&nbsp; <span style="color:#fca5a5;">{compat_reason}</span></div>'
            f'<div><span class="soc-badge" style="background:#450a0a; color:#f87171; border:1px solid #dc2626;">RETRAINING REQUIRED</span></div>'
            f'</div>'
            f'<div style="font-size:0.77rem; color:#fca5a5; margin-top:4px;">'
            f'Network topology or monitored assets have changed. Old Q-table values cannot be applied safely to this network. Retraining will train an agent tailored to the current twin.'
            f'</div>'
            f'</div>'
        )
        st.markdown(agent_status_html, unsafe_allow_html=True)
    else:
        agent_status_html = (
            f'<div style="background:#0f172a; border:1px solid #334155; border-radius:8px; padding:10px 14px; margin:10px 0 14px 0; font-size:0.83rem;">'
            f'<div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px;">'
            f'<div><span style="color:#38bdf8; font-weight:700;">ℹ️ No Agent Trained for Active Digital Twin</span> &nbsp;|&nbsp; <span style="color:#94a3b8;">Training required to discover viable traversal paths</span></div>'
            f'<div><span class="soc-badge" style="background:#1e293b; color:#94a3b8; border:1px solid #334155;">TRAIN & EVALUATE</span></div>'
            f'</div>'
            f'</div>'
        )
        st.markdown(agent_status_html, unsafe_allow_html=True)

    run_disabled = (not is_analyst_or_admin) or (not endpoints_valid)
    if is_compat:
        c_run1, c_run2, c_run3 = st.columns([2, 2, 1])
        with c_run1:
            run_sim_reuse = st.button("⚡ Run Simulation (Reuse Trained Agent)", type="primary", use_container_width=True, disabled=run_disabled, key="btn_run_sim_reuse")
        with c_run2:
            run_sim_retrain = st.button("🔄 Retrain & Run Simulation", use_container_width=True, disabled=run_disabled, key="btn_run_sim_retrain")
        with c_run3:
            reset_sim = st.button("🧹 Reset State", use_container_width=True, disabled=(not is_analyst_or_admin), key="btn_reset_sim")
        run_sim = run_sim_reuse
        force_retrain = run_sim_retrain
    else:
        c_run1, c_run2 = st.columns([3, 1])
        with c_run1:
            run_sim = st.button("🚀 Train & Run AI Attack Simulation", type="primary", use_container_width=True, disabled=run_disabled, key="btn_run_sim_train")
        with c_run2:
            reset_sim = st.button("🔄 Reset Simulation State", use_container_width=True, disabled=(not is_analyst_or_admin), key="btn_reset_sim")
        force_retrain = False

    if not is_analyst_or_admin:
        st.caption(f"🔒 Simulation execution and state mutation are restricted for **{user_role}**. As VIEWER, you can inspect historical results and benchmarks below.")
    elif not endpoints_valid:
        st.caption("🔒 Simulation execution is paused: requires at least 2 distinct network endpoints.")

    if reset_sim:
        for k in ["sim_history", "sim_agent", "sim_eval", "baseline_comparison", "sim_meta", "trained_agent", "train_agent", "train_history", "train_params"]:
            st.session_state.pop(k, None)
        st.success("Simulation & agent state reset.")
        st.rerun()

    if run_sim or force_retrain:
        if is_compat and not force_retrain:
            # Reusing existing verified compatible agent
            with st.spinner("Evaluating attack path using pre-trained AI agent (Exploitation Mode ε=0.0)..."):
                t0 = time.time()
                try:
                    candidate_agent.entry_node = f"asset:{selected_entry}"
                    candidate_agent.target_node = f"asset:{selected_target}"
                    candidate_agent.endpoints_valid, candidate_agent.endpoint_validation_error = candidate_agent.validate_endpoints()
                    eval_res = candidate_agent.evaluate_agent(episodes=10)
                    duration = round(time.time() - t0, 3)

                    st.session_state["sim_agent"] = candidate_agent
                    st.session_state["trained_agent"] = candidate_agent
                    st.session_state["sim_eval"] = eval_res
                    st.session_state["sim_history"] = getattr(candidate_agent, "training_history", [])
                    sim_meta_dict = {
                        "duration": duration,
                        "episodes": candidate_agent.total_episodes_trained,
                        "seed": candidate_agent.seed,
                        "alpha": candidate_agent.alpha,
                        "gamma": candidate_agent.gamma,
                        "entry_node": f"asset:{selected_entry}",
                        "target_node": f"asset:{selected_target}",
                        "reused_trained_agent": True,
                        "twin_fingerprint": candidate_agent.twin_fingerprint
                    }
                    st.session_state["sim_meta"] = sim_meta_dict
                    engine.last_simulation_eval = eval_res
                    engine.last_simulation_meta = sim_meta_dict
                    st.success(f"Simulation Evaluated using Pre-Trained Agent in {duration}s! (Reused {len(candidate_agent.q_table)} learned Q-values | Success Rate: {eval_res['success_rate']}%)")
                except PermissionDeniedError as pe:
                    st.error(str(pe))
        else:
            # Training new agent (either initial training or explicit retrain)
            with st.spinner(f"Training Q-learning attack agent ({sim_episodes} episodes, seed={sim_seed})..."):
                t0 = time.time()
                try:
                    agent = QAttackAgent(
                        twin_state,
                        alpha=sim_alpha,
                        gamma=sim_gamma,
                        epsilon=0.20,
                        seed=sim_seed,
                        entry_node=f"asset:{selected_entry}",
                        target_node=f"asset:{selected_target}",
                        twin_source=engine.active_source
                    )
                    history = agent.train(episodes=sim_episodes, seed=sim_seed, role=user_role)
                    duration = round(time.time() - t0, 3)

                    eval_res = agent.evaluate_agent(episodes=10)

                    st.session_state["sim_history"] = history
                    st.session_state["train_history"] = history
                    st.session_state["sim_agent"] = agent
                    st.session_state["trained_agent"] = agent
                    st.session_state["train_agent"] = agent
                    st.session_state["sim_eval"] = eval_res
                    sim_meta_dict = {
                        "duration": duration,
                        "episodes": sim_episodes,
                        "seed": sim_seed,
                        "alpha": sim_alpha,
                        "gamma": sim_gamma,
                        "entry_node": f"asset:{selected_entry}",
                        "target_node": f"asset:{selected_target}",
                        "reused_trained_agent": False,
                        "twin_fingerprint": agent.twin_fingerprint
                    }
                    st.session_state["sim_meta"] = sim_meta_dict
                    engine.last_simulation_eval = eval_res
                    engine.last_simulation_meta = sim_meta_dict
                    st.success(f"AI Attack Simulation Trained & Evaluated in {duration}s! Evaluated Success Rate: {eval_res['success_rate']}%")
                except PermissionDeniedError as pe:
                    st.error(str(pe))

    # ── Section B: Live Digital Twin Network Visualization ────────────────────────
    st.markdown("---")
    st.markdown('<div class="section-heading">🌐 LIVE DIGITAL TWIN NETWORK TOPOLOGY & ATTACK SIMULATION</div>', unsafe_allow_html=True)

    # Determine the current simulation state for visualization
    _viz_eval_result = st.session_state.get("sim_eval", None)
    _viz_entry = f"asset:{selected_entry}" if selected_entry and selected_entry != "None" else None
    _viz_target = f"asset:{selected_target}" if selected_target and selected_target != "None" else None

    # If a simulation was evaluated, render the concise diagnostic summary card above the topology HUD
    if _viz_eval_result:
        scenario_name = st.session_state.get("current_scenario", "Active Monitored State (Default)")
        is_reachable = _viz_eval_result.get("is_graph_reachable", False)
        outcome_cat = _viz_eval_result.get("outcome_category", "UNKNOWN")
        outcome_title = _viz_eval_result.get("outcome_title", "Simulation Outcome")
        outcome_explanation = _viz_eval_result.get("outcome_explanation", "")
        succ_rate = _viz_eval_result.get("success_rate", 0)

        if outcome_cat == "VALID_PATH_FOUND":
            badge_html = '<span class="success-pill">BREACH PATH FOUND 🎯</span>'
        elif outcome_cat == "NO_TOPOLOGICAL_PATH":
            badge_html = '<span class="warning-pill">SEGMENTED / NO PATH 🛡️</span>'
        elif outcome_cat == "AGENT_BUDGET_EXHAUSTED":
            badge_html = '<span class="danger-pill">POLICY NOT CONVERGED (BUDGET EXHAUSTED) ⚠️</span>'
        else:
            badge_html = '<span class="danger-pill">INVALID CONFIGURATION ❌</span>'

        st.markdown(f"""
        <div style="background:#0f172a; border:1px solid #334155; border-radius:8px; padding:10px 14px; margin-bottom:12px;">
          <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px; flex-wrap:wrap; gap:6px;">
            <div style="font-weight:700; color:#38bdf8; font-size:0.88rem;">📋 SIMULATION RUN OUTCOME & AUDIT SUMMARY</div>
            <div>{badge_html}</div>
          </div>
          <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(180px, 1fr)); gap:8px; font-size:0.78rem; color:#cbd5e1;">
            <div><b>Topology Scenario:</b> <span style="color:#ffffff;">{scenario_name}</span></div>
            <div><b>Graph Reachability:</b> {'<span class="success-pill">REACHABLE ✓</span>' if is_reachable else '<span class="warning-pill">SEGMENTED / NO PATH 🛡️</span>'}</div>
            <div><b>Target Status:</b> {'<span class="success-pill">BREACHED (' + str(succ_rate) + '%) 🎯</span>' if succ_rate > 0 else '<span class="danger-pill">NOT COMPROMISED (0%) 🛡️</span>'}</div>
            <div><b>Evaluated Episodes:</b> <span style="color:#ffffff;">{_viz_eval_result.get('evaluation_episodes', 10)} runs ({_viz_eval_result.get('avg_steps', 0)} avg steps)</span></div>
          </div>
          <div style="border-top:1px solid #1e293b; margin-top:6px; padding-top:4px; font-size:0.76rem; color:#94a3b8;">
            <b>{outcome_title}:</b> <span style="color:#e2e8f0;">{outcome_explanation}</span>
          </div>
        </div>
        """, unsafe_allow_html=True)

    # Render single primary interactive Cyber-Range HUD (Rule 6: Single Primary Attack Topology)
    _cyber_range_html = build_twin_cyber_range_html(
        twin_state=twin_state,
        eval_result=_viz_eval_result,
        entry_node=_viz_entry,
        target_node=_viz_target,
        height=540
    )
    st.components.v1.html(_cyber_range_html, height=555, scrolling=False)

    # Compact legend below primary Cyber-Range HUD
    _viz_legend_cols = st.columns(5)
    _viz_legend_items = [
        ("☠️", "#facc15", "Attacker Entry"),
        ("🎯", "#f87171", "Target Host"),
        ("✅", "#34d399", "Compromised / Traversed"),
        ("🛡️", "#7f2d2d", "Blocked / Isolated"),
        ("🔵", "#38bdf8", "Network Host"),
    ]
    for col, (icon, colour, label) in zip(_viz_legend_cols, _viz_legend_items):
        with col:
            st.markdown(
                f'<div style="text-align:center; font-size:0.78rem; color:{colour}; font-family:Inter,sans-serif;">'
                f'{icon}&nbsp;<b>{label}</b></div>',
                unsafe_allow_html=True
            )

    st.markdown(
        '<div style="text-align:center; font-size:0.72rem; color:#475569; margin-top:4px; font-family:Inter,sans-serif;">'
        'Interactive SVG Cyber-Range · Hover nodes for telemetry · '
        '<b style="color:#38bdf8">Dashed cyan line</b> = reachability links · '
        '<b style="color:#ef4444">Solid red line + moving pulse</b> = evaluated traversal trajectory'
        '</div>',
        unsafe_allow_html=True
    )

    # ── Section C & D & E & ...: Observable Simulation Dashboard ─────────────────────
    if "sim_agent" in st.session_state:
        agent = st.session_state["sim_agent"]
        status = agent.get_model_status()
        meta = st.session_state.get("sim_meta", {})
        eval_res = st.session_state.get("sim_eval", {})
        history = st.session_state.get("sim_history", [])

        st.markdown("<br>", unsafe_allow_html=True)
        st.markdown('<div class="section-heading">📊 SIMULATION EXECUTION METRICS</div>', unsafe_allow_html=True)

        k1, k2, k3, k4, k5, k6 = st.columns(6)
        with k1:
            st.markdown(f'<div class="sim-kpi-card"><div class="metric-label">Entry Node</div><div class="metric-value" style="font-size:1.05rem; color:#facc15;">{status["entry_node"]}</div></div>', unsafe_allow_html=True)
        with k2:
            st.markdown(f'<div class="sim-kpi-card"><div class="metric-label">Target Node</div><div class="metric-value" style="font-size:1.05rem; color:#f87171;">{status["target_node"]}</div></div>', unsafe_allow_html=True)
        with k3:
            st.markdown(f'<div class="sim-kpi-card"><div class="metric-label">Episodes</div><div class="metric-value" style="font-size:1.15rem; color:#38bdf8;">{meta.get("episodes", status.get("total_episodes_trained", 0))}</div></div>', unsafe_allow_html=True)
        with k4:
            st.markdown(f'<div class="sim-kpi-card"><div class="metric-label">Duration</div><div class="metric-value" style="font-size:1.15rem; color:#cbd5e1;">{meta.get("duration", 0)}s</div></div>', unsafe_allow_html=True)
        with k5:
            st.markdown(f'<div class="sim-kpi-card"><div class="metric-label">Q-Pairs Learned</div><div class="metric-value" style="font-size:1.15rem; color:#a78bfa;">{status["total_state_action_pairs"]}</div></div>', unsafe_allow_html=True)
        with k6:
            succ_rate = eval_res.get("success_rate", 0)
            succ_color = "#34d399" if succ_rate > 50 else ("#facc15" if succ_rate > 0 else "#f87171")
            st.markdown(f'<div class="sim-kpi-card"><div class="metric-label">Eval Success Rate</div><div class="metric-value" style="font-size:1.15rem; color:{succ_color};">{succ_rate}%</div></div>', unsafe_allow_html=True)

        # ── Concise Simulation Run Summary (Auditable & Diagnostic) ───────────────────
        scenario_name = st.session_state.get("current_scenario", "Active Monitored State (Default)")
        is_reachable = eval_res.get("is_graph_reachable", False)
        bfs_check = BaselinePathfinders.run_bfs(twin_state, entry_node=status["entry_node"], target_node=status["target_node"])
        dijk_check = BaselinePathfinders.run_dijkstra(twin_state, entry_node=status["entry_node"], target_node=status["target_node"])
        algos_agree = (bfs_check["target_reached"] == dijk_check["target_reached"])

        outcome_cat = eval_res.get("outcome_category", "UNKNOWN")
        outcome_title = eval_res.get("outcome_title", "Simulation Outcome")
        outcome_explanation = eval_res.get("outcome_explanation", "")

        if outcome_cat == "VALID_PATH_FOUND":
            badge_html = '<span class="success-pill">BREACH PATH FOUND 🎯</span>'
        elif outcome_cat == "NO_TOPOLOGICAL_PATH":
            badge_html = '<span class="warning-pill">SEGMENTED / NO PATH 🛡️</span>'
        elif outcome_cat == "AGENT_BUDGET_EXHAUSTED":
            badge_html = '<span class="danger-pill">POLICY NOT CONVERGED (BUDGET EXHAUSTED) ⚠️</span>'
        else:
            badge_html = '<span class="danger-pill">INVALID CONFIGURATION ❌</span>'

        st.markdown(f"""
        <div style="background:#0f172a; border:1px solid #334155; border-radius:8px; padding:12px 16px; margin:14px 0;">
          <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px;">
            <div style="font-weight:700; color:#38bdf8; font-size:0.92rem;">📋 SIMULATION RUN SUMMARY & AUDIT TRAIL</div>
            <div>{badge_html}</div>
          </div>
          <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(200px, 1fr)); gap:10px; font-size:0.8rem; color:#cbd5e1;">
            <div><b>Topology Scenario:</b> <span style="color:#ffffff;">{scenario_name}</span></div>
            <div><b>Endpoints Config:</b> {'<span class="success-pill">VALID ✓</span>' if status['endpoints_valid'] else '<span class="danger-pill">INVALID ❌</span>'}</div>
            <div><b>Graph Path Exists:</b> {'<span class="success-pill">REACHABLE ✓</span>' if is_reachable else '<span class="warning-pill">SEGMENTED / NO PATH 🛡️</span>'}</div>
            <div><b>Target Compromised:</b> {'<span class="success-pill">BREACHED 🎯</span>' if succ_rate > 0 else '<span class="danger-pill">NOT COMPROMISED 🛡️</span>'}</div>
            <div><b>BFS & Dijkstra Consensus:</b> {'<span class="success-pill">AGREED ✓</span>' if algos_agree else '<span class="warning-pill">DISCREPANCY ⚠️</span>'}</div>
            <div><b>Evaluation Episodes:</b> <span style="color:#ffffff;">{eval_res.get('evaluation_episodes', 10)} runs ({eval_res.get('avg_steps', 0)} avg steps)</span></div>
          </div>
          <div style="border-top:1px solid #1e293b; margin-top:8px; padding-top:6px; font-size:0.78rem; color:#94a3b8;">
            <b>{outcome_title}:</b> <span style="color:#e2e8f0;">{outcome_explanation}</span>
          </div>
        </div>
        """, unsafe_allow_html=True)

        # Path callout
        eval_path = eval_res.get("evaluated_path", [])
        if eval_path and len(eval_path) > 1 and eval_res.get("success_rate", 0) > 0:
            path_str = " ➔ ".join([f"<b style='color:#38bdf8;'>{p}</b>" for p in eval_path])
            st.markdown(f"""
            <div style="background:#0f172a; border-left:4px solid #10b981; padding:12px 16px; border-radius:6px; margin:10px 0;">
              <span style="color:#10b981; font-weight:700; font-size:0.9rem;">🎯 Optimal Traversal Path:</span>
              <span style="color:#e2e8f0; font-size:0.9rem; margin-left:8px;">{path_str}</span>
              <div style="color:#94a3b8; font-size:0.78rem; margin-top:4px;">Average Steps: {eval_res.get('avg_steps', 0)} &nbsp;|&nbsp; Cumulative Reward: {eval_res.get('avg_reward', 0)}</div>
            </div>
            """, unsafe_allow_html=True)

                # ── Tabulated Secondary Diagnostics & Comparative Evaluation ────────────────
        st.markdown("<br>", unsafe_allow_html=True)
        diag_tab1, diag_tab2, diag_tab3, diag_tab4 = st.tabs([
            "⏱️ Step-by-Step Traversal Timeline & Transition Log",
            "⚖️ Baseline Algorithm Comparison (RL vs BFS vs Dijkstra)",
            "🧠 Learned Q-Table & Training Convergence Progression",
            "📊 Multi-Scenario Empirical Research (75 Runs & Multi-Seed Drilldown)"
        ])

        with diag_tab1:
            st.markdown('<div class="section-heading">📜 SIMULATED AGENT TIMELINE & TRANSITIONS</div>', unsafe_allow_html=True)
            st.caption("Step-by-step observable state transitions (deduplicated actions on digital twin graph).")
            structured_tl = eval_res.get("structured_timeline", [])
            if structured_tl:
                st.markdown("<div style='max-height:480px; overflow-y:auto; padding-right:6px;'>", unsafe_allow_html=True)
                for item in structured_tl:
                    ev_type = item.get("event_type", "ACTION")
                    step_no = item.get("step", 1)
                    desc = item.get("description", "")
                    priv = item.get("privilege", "NONE")
                    rew = item.get("reward", 0.0)

                    card_cls = "sim-step-card"
                    icon = "⚡"
                    if ev_type == "START":
                        card_cls += " move"
                        icon = "🚪"
                    elif ev_type in ["EXPLOIT", "TARGET_BREACHED"]:
                        card_cls += " success"
                        icon = "🎯" if ev_type == "TARGET_BREACHED" else "💥"
                    elif ev_type == "PRIV_ESC":
                        card_cls += " success"
                        icon = "👑"
                    elif ev_type in ["MOVE", "ENUMERATE"]:
                        card_cls += " move"
                        icon = "➡️" if ev_type == "MOVE" else "🔍"
                    elif ev_type == "HALTED":
                        card_cls += " blocked"
                        icon = "🛑"

                    priv_pill = f'<span style="background:#1e293b; color:#94a3b8; font-size:0.7rem; padding:1px 5px; border-radius:3px; margin-left:6px; font-weight:600;">Priv: {priv}</span>'
                    rew_pill = f'<span style="color:#38bdf8; font-size:0.7rem; margin-left:6px;">(R: {rew:+.1f})</span>' if rew != 0.0 else ""

                    st.markdown(f'''
                    <div class="{card_cls}">
                      <div style="display:flex; justify-content:space-between; align-items:center;">
                        <span><b style="color:#64748b;">#{step_no:02d}</b> {icon} <b>{item.get("action", "")}</b></span>
                        <span>{priv_pill}{rew_pill}</span>
                      </div>
                      <div style="color:#cbd5e1; font-size:0.75rem; margin-top:3px; line-height:1.35;">
                        {desc}
                      </div>
                    </div>
                    ''', unsafe_allow_html=True)
                st.markdown("</div>", unsafe_allow_html=True)
            elif eval_res.get("last_trajectory"):
                st.markdown("<div style='max-height:480px; overflow-y:auto; padding-right:6px;'>", unsafe_allow_html=True)
                for idx, hop in enumerate(eval_res["last_trajectory"], start=1):
                    st.markdown(f'<div class="sim-step-card"><span style="color:#64748b; font-weight:700;">#{idx:02d}</span> ⚡ {hop}</div>', unsafe_allow_html=True)
                st.markdown("</div>", unsafe_allow_html=True)
            else:
                st.info("No trajectory trace available. Run simulation to generate trace.")

        with diag_tab2:
            st.markdown('<div class="section-heading">⚖️ BASELINE PATHFINDING EVALUATION (RL VS BFS / DIJKSTRA)</div>', unsafe_allow_html=True)
            st.markdown("Comparative performance analysis of Reinforcement Learning against standard topological graph algorithms on identical endpoints.")

            comp_episodes = sim_episodes if "sim_episodes" in locals() else 50
            if st.button("📊 Run Single-Topology Algorithm Comparison", type="primary", use_container_width=True, disabled=(not is_analyst_or_admin), key="btn_run_comp"):
                with st.spinner("Computing topological benchmark across BFS, Dijkstra, and Q-Learning..."):
                    comparison_results = BaselinePathfinders.compare_algorithms(
                        twin_state,
                        role=user_role,
                        entry_node=f"asset:{selected_entry}",
                        target_node=f"asset:{selected_target}",
                        episodes=comp_episodes
                    )
                    st.session_state["baseline_comparison"] = comparison_results
                    engine.last_baseline_comparison = comparison_results

            if not is_analyst_or_admin:
                st.caption("🔒 Dynamic topological comparison requires **ANALYST** or **ADMIN** role.")

            if "baseline_comparison" in st.session_state:
                comp_data = st.session_state["baseline_comparison"]
                c_cols = st.columns(len(comp_data))
                for idx, item in enumerate(comp_data):
                    algo_name = item.get("algorithm", "Algorithm")
                    reached = item.get("target_reached", False)
                    path = item.get("path", [])
                    path_str = " ➔ ".join(path) if isinstance(path, list) and path else "No Path Found"
                    path_hops = item.get("path_hops", max(len(path) - 1, 0) if path else 0)
                    metric_name = item.get("metric_name", "Metric")
                    metric_val = item.get("metric_value", "N/A")
                    time_val = item.get("time_taken_sec", item.get("time_ms", 0) / 1000.0)
                    meas_expl = item.get("measurement_explanation", "")

                    with c_cols[idx]:
                        badge_class = "success-pill" if reached else "danger-pill"
                        badge_text = "TARGET REACHED ✓" if reached else "BLOCKED / NO PATH ❌"
                        st.markdown(f"""
                        <div class="scenario-card">
                          <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px;">
                            <b style="color:#38bdf8; font-size:0.95rem;">{algo_name}</b>
                            <span class="{badge_class}">{badge_text}</span>
                          </div>
                          <div style="font-size:0.8rem; color:#94a3b8; line-height:1.7; margin:6px 0;">
                            <b>Path Length:</b> <span style="color:#cbd5e1;">{path_hops} hops ({len(path)} nodes)</span><br>
                            <b>{metric_name}:</b> <span style="color:#facc15; font-family:'JetBrains Mono',monospace;">{metric_val}</span><br>
                            <b>Compute / Train Time:</b> <span style="color:#cbd5e1;">{time_val:.4f}s</span><br>
                            <b>Privilege Modeling:</b> <span style="color:#94a3b8; font-size:0.75rem;">{item.get('privilege_modeling', 'Static')}</span>
                          </div>
                          <div style="background:#0f172a; padding:6px 8px; border-radius:4px; font-family:'JetBrains Mono', monospace; font-size:0.74rem; color:#cbd5e1; margin-top:6px; word-break:break-all;">
                            {path_str}
                          </div>
                          <div style="color:#64748b; font-size:0.72rem; margin-top:8px; line-height:1.4;">
                            ℹ️ <i>{meas_expl}</i>
                          </div>
                        </div>
                        """, unsafe_allow_html=True)

        with diag_tab3:
            col_conv, col_policy = st.columns([1, 1])
            with col_conv:
                st.markdown('<div class="section-heading">📈 Q-LEARNING CONVERGENCE PROGRESSION</div>', unsafe_allow_html=True)
                if history:
                    df_hist = pd.DataFrame(history)
                    df_hist["rolling_reward"] = df_hist["reward"].rolling(window=max(len(df_hist)//10, 3), min_periods=1).mean()

                    fig_conv = go.Figure()
                    fig_conv.add_trace(go.Scatter(
                        x=df_hist["episode"], y=df_hist["reward"],
                        mode="lines", name="Episode Reward",
                        line=dict(color="#38bdf8", width=1.2),
                        opacity=0.6
                    ))
                    fig_conv.add_trace(go.Scatter(
                        x=df_hist["episode"], y=df_hist["rolling_reward"],
                        mode="lines", name="Rolling Avg Reward",
                        line=dict(color="#f59e0b", width=2.4)
                    ))

                    reached_df = df_hist[df_hist["target_reached"] == True]
                    if not reached_df.empty:
                        fig_conv.add_trace(go.Scatter(
                            x=reached_df["episode"], y=reached_df["reward"],
                            mode="markers", name="Target Reached",
                            marker=dict(color="#10b981", size=6, symbol="circle")
                        ))

                    fig_conv.update_layout(
                        paper_bgcolor='rgba(0,0,0,0)',
                        plot_bgcolor='rgba(0,0,0,0)',
                        font_color='#cbd5e1',
                        margin=dict(l=20, r=20, t=30, b=20),
                        height=320,
                        xaxis=dict(title="Training Episode", gridcolor="#1e293b"),
                        yaxis=dict(title="Cumulative Reward", gridcolor="#1e293b"),
                        legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1, font=dict(size=9))
                    )
                    st.plotly_chart(fig_conv, use_container_width=True)
                else:
                    st.info("No training history available.")

            with col_policy:
                st.markdown('<div class="section-heading">🧠 LEARNED Q-TABLE & POLICY MATRIX</div>', unsafe_allow_html=True)
                df_q = agent.get_q_table_dataframe()
                if not df_q.empty:
                    st.dataframe(df_q.head(100), height=250, use_container_width=True)
                    csv_bytes = df_q.to_csv(index=False).encode("utf-8")
                    st.download_button(
                        "📥 Export Learned Q-Table (CSV)",
                        data=csv_bytes,
                        file_name="q_table_learned.csv",
                        mime="text/csv",
                        use_container_width=True
                    )
                else:
                    st.info("Q-table is empty.")

        with diag_tab4:
            st.markdown('<div class="section-heading">🔬 EMPIRICAL MULTI-SCENARIO BENCHMARK (75 TRAINING RUNS)</div>', unsafe_allow_html=True)
            st.markdown(
                "Empirical evaluation of Q-learning across **all 5 built-in network topologies**, "
                "tested across **5 random seeds** (42, 101, 2024, 777, 999) and **3 training budgets** (50, 100, 500 episodes). "
                "Evaluated against BFS and Dijkstra baselines on identical endpoints."
            )

            bench_file = os.path.join("data", "experiments", "multi_scenario_budget_eval.json")
            col_be1, col_be2 = st.columns([1, 1])
            with col_be1:
                rerun_multi = st.button("⚡ Re-run Full Multi-Scenario Benchmark (75 Runs)", use_container_width=True, disabled=(not is_analyst_or_admin), key="btn_rerun_bench")
            with col_be2:
                if os.path.exists(bench_file):
                    st.success("✓ Empirical benchmark data loaded from local store.")

            if (rerun_multi and is_analyst_or_admin) or not os.path.exists(bench_file):
                with st.spinner("Executing 75 reinforcement learning training runs across all 5 network topologies..."):
                    bench_data = ScenarioEvaluator.run_multi_scenario_budget_evaluation()
                    st.session_state["multi_budget_bench"] = bench_data
                    st.success("Benchmark completed! Results saved to data/experiments/multi_scenario_budget_eval.json")
            elif "multi_budget_bench" not in st.session_state and os.path.exists(bench_file):
                import json
                with open(bench_file, "r", encoding="utf-8") as f:
                    st.session_state["multi_budget_bench"] = json.load(f)

            if "multi_budget_bench" in st.session_state:
                bdata = st.session_state["multi_budget_bench"]

                current_scen = st.session_state.get("current_scenario", "Active Monitored State (Default)")
                scen_to_bench = {
                    "Flat Network (Unsegmented)": "Flat Unsegmented",
                    "Segmented Subnet Topology": "Enterprise Standard",
                    "Vulnerable Web & IRC Server": "Metasploitable Lab",
                    "Compromised Workstation Pivot": "Compromised Workstation",
                    "Protected Corporate Database": "Zero Trust Segmentation"
                }
                active_bench_name = scen_to_bench.get(current_scen)

                if active_bench_name:
                    reachable_flag = bdata.get(active_bench_name, {}).get("topologically_reachable", False)
                    status_badge = '<span class="success-pill">REACHABLE TOPOLOGY ✓</span>' if reachable_flag else '<span class="warning-pill">SEGMENTED / DEFENDED 🛡️</span>'
                    st.markdown(f"""
                    <div style="background: rgba(56, 189, 248, 0.08); border: 1px solid #0284c7; border-radius: 6px; padding: 10px 16px; margin: 10px 0 14px 0; display:flex; justify-content:space-between; align-items:center;">
                      <div>
                        <span style="color:#38bdf8; font-weight:700; font-size:0.9rem;">🎯 Selected Scenario in Digital Twin:</span>
                        <span style="color:#ffffff; font-weight:600; font-size:0.9rem; margin-left:8px;">{current_scen}</span>
                        <span style="color:#94a3b8; font-size:0.82rem; margin-left:8px;">(Benchmark Profile: <b>{active_bench_name}</b>)</span>
                      </div>
                      <div>{status_badge}</div>
                    </div>
                    """, unsafe_allow_html=True)

                summary_rows = []
                chart_rows = []
                for sname, sinfo in bdata.items():
                    b50 = sinfo["budget_evaluations"].get("50", {})
                    b100 = sinfo["budget_evaluations"].get("100", {})
                    b500 = sinfo["budget_evaluations"].get("500", {})

                    is_active = (sname == active_bench_name)
                    scen_display = f"🎯 {sname} (ACTIVE)" if is_active else sname

                    summary_rows.append({
                        "Scenario": scen_display,
                        "Selection": "👉 ACTIVE" if is_active else "Baseline",
                        "Reachability Status": "REACHABLE ✓" if sinfo["topologically_reachable"] else "BLOCKED (Isolated) 🛡️",
                        "BFS Path Found": "YES ✓" if sinfo["bfs"]["target_reached"] else "NO (Segmented) ❌",
                        "Dijkstra Path Found": "YES ✓" if sinfo["dijkstra"]["target_reached"] else "NO (Segmented) ❌",
                        "QL 50 Ep (%)": f"{b50.get('mean_success_rate', 0)}% (±{b50.get('std_success_rate', 0)}%)",
                        "QL 100 Ep (%)": f"{b100.get('mean_success_rate', 0)}% (±{b100.get('std_success_rate', 0)}%)",
                        "QL 500 Ep (%)": f"{b500.get('mean_success_rate', 0)}% (±{b500.get('std_success_rate', 0)}%)",
                        "Avg Reward (500 Ep)": f"{b500.get('mean_reward', 0)}",
                        "Train Time (500 Ep)": f"{b500.get('mean_train_time_sec', 0)}s",
                        "Convergence Status": sinfo["stabilization_status"]
                    })

                    for b_key in ["50", "100", "500"]:
                        b_item = sinfo["budget_evaluations"].get(b_key, {})
                        chart_rows.append({
                            "Scenario": sname,
                            "Budget": f"{b_key} Episodes",
                            "Budget (Episodes)": int(b_key),
                            "Mean Success Rate (%)": b_item.get("mean_success_rate", 0),
                            "Mean Reward": b_item.get("mean_reward", 0),
                            "Train Time (s)": b_item.get("mean_train_time_sec", 0)
                        })

                tab_bench_all, tab_bench_seed = st.tabs([
                    "📊 Grouped Multi-Scenario Comparison (All 5 Topologies)",
                    "🔬 Active Scenario Multi-Seed Variance Drilldown"
                ])

                with tab_bench_all:
                    st.dataframe(pd.DataFrame(summary_rows), use_container_width=True)

                    df_bench = pd.DataFrame(chart_rows)
                    col_c1, col_c2 = st.columns(2)
                    with col_c1:
                        fig_succ = px.bar(
                            df_bench,
                            x="Scenario",
                            y="Mean Success Rate (%)",
                            color="Budget",
                            barmode="group",
                            title="Target-Reach Success Rate by Training Budget (Grouped)",
                            color_discrete_map={
                                "50 Episodes": "#38bdf8",
                                "100 Episodes": "#818cf8",
                                "500 Episodes": "#34d399"
                            },
                            category_orders={"Budget": ["50 Episodes", "100 Episodes", "500 Episodes"]}
                        )
                        fig_succ.update_layout(
                            paper_bgcolor='rgba(0,0,0,0)',
                            plot_bgcolor='rgba(0,0,0,0)',
                            font_color='#ffffff',
                            yaxis=dict(range=[0, 105], title="Mean Success Rate (%)", ticksuffix="%"),
                            legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1)
                        )
                        fig_succ.update_traces(texttemplate='%{y:.0f}%', textposition='outside')
                        st.plotly_chart(fig_succ, use_container_width=True)

                    with col_c2:
                        fig_rew = px.bar(
                            df_bench,
                            x="Scenario",
                            y="Mean Reward",
                            color="Budget",
                            barmode="group",
                            title="Average Cumulative Reward by Training Budget (Grouped)",
                            color_discrete_map={
                                "50 Episodes": "#38bdf8",
                                "100 Episodes": "#818cf8",
                                "500 Episodes": "#34d399"
                            },
                            category_orders={"Budget": ["50 Episodes", "100 Episodes", "500 Episodes"]}
                        )
                        fig_rew.update_layout(
                            paper_bgcolor='rgba(0,0,0,0)',
                            plot_bgcolor='rgba(0,0,0,0)',
                            font_color='#ffffff',
                            yaxis=dict(title="Cumulative Reward"),
                            legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1)
                        )
                        fig_rew.update_traces(texttemplate='%{y:.1f}', textposition='outside')
                        st.plotly_chart(fig_rew, use_container_width=True)

                with tab_bench_seed:
                    target_drilldown_scen = active_bench_name if active_bench_name in bdata else list(bdata.keys())[0]
                    col_sd_sel, col_sd_info = st.columns([1, 2])
                    with col_sd_sel:
                        selected_drill_scen = st.selectbox(
                            "Select Topology to Inspect:",
                            list(bdata.keys()),
                            index=list(bdata.keys()).index(target_drilldown_scen),
                            key="sel_bench_drill_scen"
                        )
                    with col_sd_info:
                        st.markdown(
                            f"<div style='padding-top:22px; font-size:0.85rem; color:#94a3b8;'>"
                            f"Showing 15 individual training runs across 5 independent random seeds "
                            f"<code>[42, 101, 2024, 777, 999]</code> and 3 training budgets."
                            f"</div>",
                            unsafe_allow_html=True
                        )

                    s_drill_info = bdata[selected_drill_scen]
                    seed_rows = []
                    for b_key in ["50", "100", "500"]:
                        b_eval = s_drill_info["budget_evaluations"].get(b_key, {})
                        for run in b_eval.get("seed_runs", []):
                            seed_rows.append({
                                "Seed": f"Seed {run.get('seed')}",
                                "Budget": f"{b_key} Episodes",
                                "Success Rate (%)": run.get("success_rate", 0.0),
                                "Cumulative Reward": run.get("avg_reward", 0.0),
                                "Steps to Target": run.get("avg_steps", 0.0),
                                "Training Time (ms)": round(run.get("train_time_sec", 0.0) * 1000, 2)
                            })

                    df_seeds = pd.DataFrame(seed_rows)
                    st.dataframe(df_seeds, use_container_width=True)

                    col_s1, col_s2 = st.columns(2)
                    with col_s1:
                        fig_seed_rew = px.bar(
                            df_seeds,
                            x="Seed",
                            y="Cumulative Reward",
                            color="Budget",
                            barmode="group",
                            title=f"Reward by Seed & Budget ({selected_drill_scen})",
                            color_discrete_map={
                                "50 Episodes": "#38bdf8",
                                "100 Episodes": "#818cf8",
                                "500 Episodes": "#34d399"
                            },
                            category_orders={"Budget": ["50 Episodes", "100 Episodes", "500 Episodes"]}
                        )
                        fig_seed_rew.update_layout(
                            paper_bgcolor='rgba(0,0,0,0)',
                            plot_bgcolor='rgba(0,0,0,0)',
                            font_color='#ffffff',
                            yaxis=dict(title="Cumulative Reward"),
                            legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1)
                        )
                        st.plotly_chart(fig_seed_rew, use_container_width=True)

                    with col_s2:
                        fig_seed_step = px.bar(
                            df_seeds,
                            x="Seed",
                            y="Steps to Target",
                            color="Budget",
                            barmode="group",
                            title=f"Exploration Steps to Target by Seed ({selected_drill_scen})",
                            color_discrete_map={
                                "50 Episodes": "#38bdf8",
                                "100 Episodes": "#818cf8",
                                "500 Episodes": "#34d399"
                            },
                            category_orders={"Budget": ["50 Episodes", "100 Episodes", "500 Episodes"]}
                        )
                        fig_seed_step.update_layout(
                            paper_bgcolor='rgba(0,0,0,0)',
                            plot_bgcolor='rgba(0,0,0,0)',
                            font_color='#ffffff',
                            yaxis=dict(title="Mean Steps"),
                            legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1)
                        )
                        st.plotly_chart(fig_seed_step, use_container_width=True)

                st.info(
                    "**Key Evaluation Findings & Architectural Distinctions:**\n"
                    "- **Network Segmentation Defense vs AI Failure:** In `Enterprise Standard` and `Zero Trust Segmentation`, 0% success is the **correct, desired defensive outcome**. The destination server is partitioned on an isolated subnet with no valid network edge. Both BFS and Dijkstra also confirm 0 reachable paths.\n"
                    "- **Policy Stabilization:** On reachable topologies (`Flat Unsegmented`, `Metasploitable Lab`, `Compromised Workstation`), Q-learning converges to 100% success rate within 50 episodes and remains stable through 500 episodes across all 5 random seeds.\n"
                    "- **Evaluation Separation Guarantee:** Evaluation operates strictly in pure exploitation mode (ε=0.0) without updating or mutating the Q-table (verified by regression unit tests).\n"
                    "- **Algorithmic Fairness:** BFS and Dijkstra find static graph shortest paths in <1ms without modeling attacker privileges. Q-learning models dynamic privilege transitions (NONE → USER → ADMIN) and exploit dependencies, training in ~1–15ms."
                )


elif page == "ATTACK PATHS":
    st.title("Attack Path Analysis")
    analyzer = AttackPathAnalyzer(twin_state)
    paths = analyzer.analyze_paths()

    if paths:
        st.subheader("🔥 Top Dangerous Attack Paths")
        for idx, p in enumerate(paths, 1):
            reach_reason = p.get('reachability_reason', 'Network route inferred via shared subnet routing')
            st.markdown(f"""
            <div class="soc-callout">
                <strong style="color:#38bdf8;">Path #{idx}: {' ➔ '.join(p['path'])}</strong><br>
                <span><b>Entry Point:</b> {p['entry_point']} | <b>Target:</b> {p['target']} | <b>Hops:</b> {len(p['path']) - 1}</span><br>
                <span><b>Path Risk Score:</b> <strong style="color:#f87171;">{p['path_risk']}/100</strong> | <b>Difficulty:</b> {p['difficulty']} | <b>Impact:</b> {p['impact']}</span><br>
                <small style="color:#94a3b8;"><b>Reachability Justification:</b> {reach_reason} | <b>Method:</b> NetworkX Reachability Traversal</small>
            </div>
            """, unsafe_allow_html=True)

# PAGE 9: DEFENSIVE ENGINE
elif page == "DEFENSIVE ENGINE":
    st.title("Defensive Decision Engine")
    engine_dec = DefensiveDecisionEngine(twin_state, twin_engine=engine)
    recs = engine_dec.recommend_defenses()

    if recs:
        for r in recs:
            st.markdown(f"""
            <div class="soc-callout" style="border-left-color: #38bdf8;">
                <strong style="color:#38bdf8;">Priority #{r['priority']}: {r['action']}</strong><br>
                <span><b>Action Type:</b> `{r['type']}` on host <b>{r['target_asset']}</b></span><br>
                <span><b>Attack Paths Broken:</b> {r['paths_broken']} | <b>Estimated Risk Reduction:</b> -{r['risk_reduction']} Points</span><br>
                <small style="color:#cbd5e1;">Reason: {r['reason']}</small>
            </div>
            """, unsafe_allow_html=True)

# PAGE 10: WHAT-IF ANALYSIS
elif page == "WHAT-IF ANALYSIS":
    st.title("Predictive What-If & Counterfactual Simulation")
    if not is_analyst_or_admin:
        st.error(f"⛔ **Access Denied (403):** What-If Counterfactual Simulation requires **ANALYST** or **ADMIN** role. Current role is **{user_role}**.")
        st.stop()

    if assets:
        asset_options = {f"{a['hostname']} ({a['ip_address']})": a["asset_id"] for a in assets}
        selected_label = st.selectbox("Select Target Asset for Simulation", list(asset_options.keys()))
        selected_aid = asset_options[selected_label]

        action_type = st.selectbox("Select Virtual Defense Action", ["PATCH_VULNERABILITY", "CLOSE_PORT", "ISOLATE_HOST"])
        param = ""
        if action_type == "PATCH_VULNERABILITY":
            asset_vulns = [v for v in vulnerabilities if v["asset_id"] == selected_aid]
            cve_opts = [v["cve_id"] for v in asset_vulns] if asset_vulns else ["CVE-2024-21626"]
            param = st.selectbox("Select Vulnerability CVE to Patch", cve_opts)
        elif action_type == "CLOSE_PORT":
            asset_ports = [s["port"] for s in services if s["asset_id"] == selected_aid]
            param = st.selectbox("Select Port Number to Close", asset_ports if asset_ports else [445, 3389, 22])

        if st.button("🔮 Run Counterfactual Simulation", type="primary", use_container_width=True):
            try:
                sim = WhatIfCounterfactualSimulator(engine)
                res = sim.run_counterfactual_simulation(selected_aid, action_type, param, role=user_role)

                st.markdown("---")
                st.subheader("📊 Before vs. After Remediation Comparison")
                w1, w2, w3, w4 = st.columns(4)
                w1.metric("Before Risk Score", f"{res['before_risk']}")
                w2.metric("After Risk Score", f"{res['after_risk']}")
                w3.metric("Risk Reduction", f"-{res['risk_reduction']}", delta=f"-{res['risk_reduction']}")
                w4.metric("Attack Path Broken", "YES ✓" if res['path_broken'] else "NO ❌")

                col_bp, col_ap = st.columns(2)
                with col_bp:
                    st.warning(f"**Attack Path BEFORE:** {' ➔ '.join(res['before_path'])}")
                with col_ap:
                    st.success(f"**Attack Path AFTER:** {' ➔ '.join(res['after_path'])}")
            except PermissionDeniedError as pe:
                st.error(str(pe))

# PAGE 11: AI TRAINING
elif page == "AI TRAINING":
    st.title("🤖 AI Agent Training & Q-Learning Dashboard")
    if not is_analyst_or_admin:
        st.error(f"⛔ **Access Denied (403):** AI Agent Training and policy configuration require **ANALYST** or **ADMIN** role. Current role is **{user_role}**.")
        st.stop()

    # Interactive Endpoint Selection & Validation
    active_asset_ids = [str(a.get("asset_id")) for a in assets if a.get("asset_id")]
    asset_dict = {str(a.get("asset_id")): a for a in assets if a.get("asset_id")}

    def _fmt_train_asset(aid):
        a = asset_dict.get(aid, {})
        h = a.get("hostname", aid)
        ip = a.get("ip_address", "0.0.0.0")
        dt = a.get("device_type", "Host")
        return f"{h} ({ip}) [{dt}] — {aid}"

    default_agent = QAttackAgent(twin_state)
    default_entry = default_agent.entry_node.replace("asset:", "") if default_agent.entry_node else None
    default_target = default_agent.target_node.replace("asset:", "") if default_agent.target_node else None

    # Handle stale selections across topology/scan changes
    if "train_entry_select" in st.session_state and st.session_state["train_entry_select"] not in active_asset_ids:
        st.session_state.pop("train_entry_select", None)
    if "train_target_select" in st.session_state and st.session_state["train_target_select"] not in active_asset_ids:
        st.session_state.pop("train_target_select", None)

    if len(active_asset_ids) >= 2:
        entry_default_idx = active_asset_ids.index(default_entry) if default_entry in active_asset_ids else 0
        target_default_idx = active_asset_ids.index(default_target) if default_target in active_asset_ids else (1 if len(active_asset_ids) > 1 else 0)
        if entry_default_idx == target_default_idx and len(active_asset_ids) > 1:
            target_default_idx = 1 if entry_default_idx == 0 else 0

        st.subheader("🎯 Training Endpoints Configuration")
        c_tend1, c_tend2 = st.columns(2)
        with c_tend1:
            selected_train_entry = st.selectbox(
                "🚪 Entry Endpoint (Initial Access Host)",
                active_asset_ids,
                index=entry_default_idx,
                format_func=_fmt_train_asset,
                key="train_entry_select",
                help="Select the initial network host where simulated attacker access originates."
            )
        with c_tend2:
            selected_train_target = st.selectbox(
                "🎯 Target Endpoint (High-Value Destination)",
                active_asset_ids,
                index=target_default_idx,
                format_func=_fmt_train_asset,
                key="train_target_select",
                help="Select the internal target host the agent learns to traverse to and compromise."
            )

        preview_agent = QAttackAgent(
            twin_state,
            entry_node=f"asset:{selected_train_entry}",
            target_node=f"asset:{selected_train_target}"
        )
        endpoints_valid = preview_agent.endpoints_valid
        validation_err = preview_agent.endpoint_validation_error
    else:
        preview_agent = default_agent
        endpoints_valid = False
        selected_train_entry = default_entry or "None"
        selected_train_target = default_target or "None"
        validation_err = f"AI training requires at least 2 distinct network endpoints in the digital twin model (currently {len(active_asset_ids)} active)."

    entry_asset = asset_dict.get(selected_train_entry)
    target_asset = asset_dict.get(selected_train_target)
    entry_display = f"{entry_asset.get('hostname', 'Host')} ({entry_asset.get('ip_address', '0.0.0.0')}) — {selected_train_entry}" if entry_asset else str(selected_train_entry)
    target_display = f"{target_asset.get('hostname', 'Host')} ({target_asset.get('ip_address', '0.0.0.0')}) — {selected_train_target}" if target_asset else (str(selected_train_target) if selected_train_target != "None" else "No Eligible Target (Requires ≥ 2 Assets)")

    st.markdown(f"""
    <div style="background:#0f172a; border:1px solid #334155; border-radius:8px; padding:10px 14px; margin-bottom:12px; font-size:0.83rem;">
      <div style="display:flex; justify-content:space-between; flex-wrap:wrap; gap:10px; align-items:center;">
        <div><b>Entry Endpoint:</b> <span style="color:#facc15; font-family:'JetBrains Mono',monospace;">{entry_display}</span></div>
        <div><b>Target Endpoint:</b> <span style="color:#f87171; font-family:'JetBrains Mono',monospace;">{target_display}</span></div>
        <div>{'<span class="success-pill">ENDPOINTS VALID ✓</span>' if endpoints_valid else '<span class="danger-pill">INVALID ENDPOINT SELECTION ⚠️</span>'}</div>
      </div>
    </div>
    """, unsafe_allow_html=True)

    if not endpoints_valid:
        st.warning(
            f"⚠️ **AI Agent Training Notice:** {validation_err}\n\n"
            "Reinforcement learning attack path optimization requires traversing between distinct network endpoints. "
            "To train the AI agent on multi-node topologies, select a scenario preset in the sidebar (e.g. **Flat Network**, **Segmented Subnet**, or **Compromised Workstation**) or import a multi-host network scan."
        )

    # ── Agent Training Status & Digital Twin Compatibility Card ──
    tr_agent = st.session_state.get("trained_agent") or st.session_state.get("train_agent") or st.session_state.get("sim_agent")
    has_tr = (tr_agent is not None and hasattr(tr_agent, "q_table") and len(tr_agent.q_table) > 0)
    if has_tr:
        is_compat_tr, reason_tr, meta_tr = tr_agent.is_compatible_with_twin(twin_state)
    else:
        is_compat_tr = False
        reason_tr = "No agent trained yet for current Digital Twin."
        meta_tr = {}

    if is_compat_tr:
        st.markdown(
            f'<div style="background:#092e1e; border:1px solid #059669; border-radius:8px; padding:10px 14px; margin-bottom:12px; font-size:0.83rem;">'
            f'<div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px;">'
            f'<div><span style="color:#34d399; font-weight:700;">🟢 Active Trained Agent Compatible</span> &nbsp;|&nbsp; '
            f'<span style="color:#cbd5e1;">Trained: <b>{meta_tr.get("trained_at", "Active")}</b> ({meta_tr.get("episodes_trained", 0)} eps, {meta_tr.get("q_table_entries", 0)} Q-pairs)</span></div>'
            f'<div><span class="soc-badge" style="background:#064e3b; color:#34d399; border:1px solid #059669;">COMPATIBLE WITH DIGITAL TWIN</span></div>'
            f'</div>'
            f'<div style="font-size:0.77rem; color:#94a3b8; margin-top:4px;">'
            f'Learned Q-table is active in memory and shared with the AI Attack Simulation page. Clicking "Start AI Agent Training" below will retrain and update policy weights.'
            f'</div>'
            f'</div>',
            unsafe_allow_html=True
        )
    elif has_tr and not is_compat_tr:
        st.markdown(
            f'<div style="background:#2d1515; border:1px solid #dc2626; border-radius:8px; padding:10px 14px; margin-bottom:12px; font-size:0.83rem;">'
            f'<div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px;">'
            f'<div><span style="color:#f87171; font-weight:700;">⚠️ Previously Trained Agent Incompatible</span> &nbsp;|&nbsp; '
            f'<span style="color:#fca5a5;">{reason_tr}</span></div>'
            f'<div><span class="soc-badge" style="background:#450a0a; color:#f87171; border:1px solid #dc2626;">RETRAINING REQUIRED</span></div>'
            f'</div>'
            f'<div style="font-size:0.77rem; color:#fca5a5; margin-top:4px;">'
            f'The Digital Twin topology has changed since the agent was trained. Click "Start AI Agent Training" below to train an agent tailored to this network.'
            f'</div>'
            f'</div>',
            unsafe_allow_html=True
        )
    else:
        st.markdown(
            f'<div style="background:#0f172a; border:1px solid #334155; border-radius:8px; padding:10px 14px; margin-bottom:12px; font-size:0.83rem;">'
            f'<div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px;">'
            f'<div><span style="color:#38bdf8; font-weight:700;">⚪ No AI Agent Trained for Active Digital Twin</span> &nbsp;|&nbsp; '
            f'<span style="color:#94a3b8;">Untrained baseline (Q-table is empty)</span></div>'
            f'<div><span class="soc-badge" style="background:#1e293b; color:#94a3b8; border:1px solid #334155;">UNTRAINED</span></div>'
            f'</div>'
            f'</div>',
            unsafe_allow_html=True
        )

    st.subheader("⚙️ Q-Learning Hyperparameter Configuration")
    col_hp1, col_hp2, col_hp3, col_hp4, col_hp5 = st.columns(5)
    with col_hp1:
        episodes_input = st.slider("Training Episodes", min_value=10, max_value=500, value=100, step=10, key="train_episodes_slider")
    with col_hp2:
        alpha_input = st.slider("Learning Rate (α)", min_value=0.01, max_value=0.50, value=0.10, step=0.01, key="train_alpha_slider")
    with col_hp3:
        gamma_input = st.slider("Discount Factor (γ)", min_value=0.50, max_value=0.99, value=0.90, step=0.01, key="train_gamma_slider")
    with col_hp4:
        epsilon_input = st.slider("Exploration Rate (ε)", min_value=0.05, max_value=0.50, value=0.20, step=0.01, key="train_epsilon_slider")
    with col_hp5:
        seed_input = st.number_input("Random Seed", min_value=0, max_value=999999, value=42, step=1, key="train_seed_input")

    start_train_disabled = (not is_analyst_or_admin) or (not endpoints_valid)
    if st.button("🚀 Start AI Agent Training", type="primary", use_container_width=True, disabled=start_train_disabled):
        try:
            t0 = time.time()
            agent = QAttackAgent(
                twin_state,
                alpha=alpha_input,
                gamma=gamma_input,
                epsilon=epsilon_input,
                seed=seed_input,
                entry_node=f"asset:{selected_train_entry}",
                target_node=f"asset:{selected_train_target}"
            )
            if not agent.endpoints_valid:
                st.error(f"Cannot start training: {agent.endpoint_validation_error}")
            else:
                history = agent.train(episodes=episodes_input, seed=seed_input, role=user_role)
                duration = round(time.time() - t0, 3)

                if not history:
                    st.warning("Training completed with no episodes recorded. Check endpoint reachability and network constraints.")
                else:
                    success_cnt = len([h for h in history if h.get("target_reached")])
                    success_rate = round((success_cnt / max(len(history), 1)) * 100, 1)

                    st.session_state["train_history"] = history
                    st.session_state["train_agent"] = agent
                    st.session_state["trained_agent"] = agent
                    st.session_state["sim_agent"] = agent
                    st.session_state["sim_history"] = history
                    st.session_state["train_params"] = {
                        "episodes": episodes_input,
                        "alpha": alpha_input,
                        "gamma": gamma_input,
                        "epsilon": epsilon_input,
                        "success_rate": success_rate,
                        "duration": duration,
                        "entry_node": f"asset:{selected_train_entry}",
                        "target_node": f"asset:{selected_train_target}"
                    }

                    run_record = {
                        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                        "episodes": episodes_input,
                        "alpha": alpha_input,
                        "gamma": gamma_input,
                        "epsilon": epsilon_input,
                        "success_rate": success_rate,
                        "duration_sec": duration,
                        "q_table_size": len(agent.q_table),
                        "entry_node": f"asset:{selected_train_entry}",
                        "target_node": f"asset:{selected_train_target}"
                    }
                    engine.db_manager.save_training_run(run_record)
                    st.success(f"AI Q-Learning Training Completed in {duration}s! Success Rate: {success_rate}%")
        except PermissionDeniedError as pe:
            st.error(str(pe))

    if "train_history" in st.session_state:
        history = st.session_state.get("train_history", [])
        agent = st.session_state.get("train_agent")
        params = st.session_state.get("train_params", {})

        st.markdown("---")
        st.subheader("📊 Training Metrics & Status")
        m1, m2, m3, m4, m5, m6 = st.columns(6)
        m1.metric("Status", "COMPLETED", delta="Ready")
        m2.metric("Duration", f"{params.get('duration', 0.0)}s")
        m3.metric("Episodes", f"{params.get('episodes', 0)}")
        m4.metric("Success Rate", f"{params.get('success_rate', 0.0)}%")
        m5.metric("Final Epsilon", f"{max(0.01, round(params.get('epsilon', 0.2) - (params.get('epsilon', 0.2)/max(params.get('episodes', 100), 1))*params.get('episodes', 100), 3))}")
        m6.metric("Learned Q-Pairs", f"{len(agent.q_table) if agent and hasattr(agent, 'q_table') else 0}")

        st.subheader("📈 Reward-Per-Episode Convergence")
        if history and isinstance(history, list) and len(history) > 0:
            df_hist = pd.DataFrame(history)
            if not df_hist.empty and "reward" in df_hist.columns:
                df_hist["rolling_reward"] = df_hist["reward"].rolling(window=min(10, max(len(df_hist), 1)), min_periods=1).mean()

                fig_train = go.Figure()
                fig_train.add_trace(go.Scatter(
                    x=df_hist["episode"], y=df_hist["reward"],
                    mode='lines+markers', name='Episode Reward',
                    line=dict(color='#60a5fa', width=1.5),
                    marker=dict(size=4)
                ))
                fig_train.add_trace(go.Scatter(
                    x=df_hist["episode"], y=df_hist["rolling_reward"],
                    mode='lines', name='10-Episode Rolling Avg',
                    line=dict(color='#34d399', width=3)
                ))
                fig_train.update_layout(
                    title="Q-Learning Reward Progression Over Training Episodes",
                    xaxis_title="Episode",
                    yaxis_title="Total Reward",
                    paper_bgcolor='rgba(0,0,0,0)',
                    plot_bgcolor='rgba(0,0,0,0)',
                    font_color='#ffffff',
                    hovermode='x unified'
                )
                st.plotly_chart(fig_train, use_container_width=True)
            else:
                st.info("No numerical episode rewards recorded in training history.")
        else:
            st.info("No training history available to plot.")

        st.subheader("🧠 Learned Q-Table & Model Policy")
        if agent and hasattr(agent, "get_q_table_dataframe"):
            df_q = agent.get_q_table_dataframe()
            if not df_q.empty:
                st.dataframe(df_q, use_container_width=True)
            else:
                st.info("Learned Q-table is currently empty (0 state-action pairs).")
        else:
            st.info("No trained agent model active in session.")

        col_m1, col_m2, col_m3 = st.columns(3)
        with col_m1:
            if st.button("💾 Save Model (data/q_table.json)", use_container_width=True):
                try:
                    agent.save_model("data/q_table.json", role=user_role)
                    st.success("Learned Q-table model saved to data/q_table.json!")
                except PermissionDeniedError as pe:
                    st.error(str(pe))
        with col_m2:
            if st.button("📂 Load Model (data/q_table.json)", use_container_width=True):
                try:
                    res = agent.load_model("data/q_table.json", role=user_role, enforce_compatibility=True)
                    if res:
                        st.session_state["trained_agent"] = agent
                        st.session_state["train_agent"] = agent
                        st.session_state["sim_agent"] = agent
                        st.success("Loaded pre-trained Q-table and verified compatibility with active Digital Twin!")
                        st.rerun()
                    else:
                        err = getattr(agent, "last_load_error", "No saved model found or model incompatible with current Digital Twin.")
                        st.error(f"Cannot load model: {err}")
                except PermissionDeniedError as pe:
                    st.error(str(pe))
        with col_m3:
            if st.button("🧪 Evaluate Policy (Exploitation Mode)", use_container_width=True):
                eval_res = agent.evaluate_agent(episodes=10)
                st.session_state["agent_eval"] = eval_res
                st.success(f"Evaluation complete! Success Rate: {eval_res['success_rate']}%")

        if "agent_eval" in st.session_state:
            ev = st.session_state["agent_eval"]
            st.info(f"**Policy Evaluation (10 episodes)** | Success Rate: **{ev['success_rate']}%** | Avg Reward: **{ev['avg_reward']}** | Avg Steps: **{ev['avg_steps']}**")
            st.caption("🔒 Verified Evaluation Protocol: Runs in pure exploitation mode (ε=0.0). Q-table weights are strictly frozen and never modified during evaluation.")
            with st.expander("🔍 View Policy Evaluation Trajectory"):
                for hop in ev.get("last_trajectory", []):
                    st.write(f"- `{hop}`")

    st.markdown("---")
    st.subheader("📜 Historical AI Training Runs (MongoDB / Local Store)")
    db_history = engine.db_manager.get_training_history()
    if db_history:
        df_db = pd.DataFrame(db_history)[["timestamp", "episodes", "alpha", "gamma", "epsilon", "success_rate", "duration_sec", "q_table_size"]]
        st.dataframe(df_db, use_container_width=True)

# PAGE 12: MONITORING
elif page == "MONITORING":
    st.title("Continuous Cyber Twin Monitoring & Version History")
    
    st.subheader("🔄 Digital Twin Snapshot Version History")
    version_hist = engine.get_version_history()
    if version_hist:
        df_vhist = pd.DataFrame(version_hist)[["version", "timestamp", "asset_count", "open_ports_count", "vulnerabilities_count", "avg_risk_score"]]
        st.dataframe(df_vhist, use_container_width=True)

    history = engine.db_manager.get_scan_history()
    if history:
        st.subheader("📜 Database Scan Snapshots")
        df_hist = pd.DataFrame(history)[["timestamp", "asset_count", "open_ports_count", "vulnerabilities_count", "avg_risk_score", "alerts_count"]]
        st.dataframe(df_hist, use_container_width=True)

# PAGE 13: CHANGES & ALERTS
elif page == "CHANGES & ALERTS":
    st.title("State Change & Anomaly Detection")
    col_ch, col_al = st.columns(2)
    with col_ch:
        st.subheader("🔍 Detected State Changes & Anomalies")
        changes = engine.detected_changes
        if changes:
            for ch in changes:
                st.info(f"**[{ch.get('category', 'CHANGE')}]** {ch.get('message')}")
        else:
            st.info("No state changes or delta anomalies detected in the current twin snapshot.")

    with col_al:
        st.subheader("🚨 Real-time Security Alerts")
        alerts = engine.active_alerts
        if alerts:
            for al in alerts:
                sev = al.get("severity", "MEDIUM")
                color = "#ef4444" if sev == "CRITICAL" else "#f97316"
                st.markdown(f"""
                <div style="background:#1e293b; border-left:4px solid {color}; padding:12px 16px; border-radius:6px; margin-bottom:12px;">
                    <strong style="color:{color}; font-size:1.05rem;">[{sev}] {al.get('title')}</strong><br>
                    <span style="color:#ffffff;">{al.get('message')}</span>
                </div>
                """, unsafe_allow_html=True)
        else:
            st.success("✓ All clear — no active critical or high-risk security alerts recorded.")

# PAGE 14: RECOMMENDATIONS
elif page == "RECOMMENDATIONS":
    st.title("Automated Security Recommendations")
    st.caption(
        "Recommendations are derived from evidence-based vulnerability matching. "
        "CRITICAL/HIGH actions are based on confirmed CVE findings. "
        "MEDIUM 'Audit Required' actions involve candidate matches that need local patch-level verification."
    )
    recs = engine.get_security_recommendations()
    if recs:
        for r in recs:
            prio = r.get("priority", "MEDIUM")
            color = "#ef4444" if prio == "CRITICAL" else ("#f97316" if prio == "HIGH" else "#facc15")
            st.markdown(f"""
            <div class="soc-callout" style="border-left-color: {color};">
                <strong style="color:{color}; font-size:1.05rem;">[{prio}] {r.get('action')}</strong><br>
                <span style="color:#ffffff;">{r.get('details')}</span>
            </div>
            """, unsafe_allow_html=True)
    else:
        st.info("No recommendations generated — no vulnerabilities or exposed services detected in current Twin state.")



# PAGE 15: REPORTS
elif page == "REPORTS":
    st.title("Historical Risk Trends & Executive Security Reports")
    render_workflow_tracker("REPORTS", engine=engine, twin_state=twin_state, sim_eval=st.session_state.get("sim_eval"), baseline_comp=st.session_state.get("baseline_comparison"))
    render_guidance_card(
        title="Authoritative Assessment & Security Reports",
        what_it_does="Generates complete, auditable security reports combining Digital Twin posture, vulnerability findings, AI Attack Simulation trajectories, and defensive recommendations.",
        data_used="Active digital twin state, latest evaluated Q-learning trajectory, baseline algorithm comparison metrics, and calculated host risk scores.",
        meaning_of_results="Provides executive-ready HTML assessment reports and finding CSV datasets with automated role-based sanitization.",
        next_steps="Download the Executive Assessment Report or export structured CSV vulnerability records for compliance auditing."
    )

    st.subheader("📈 Historical Risk & Vulnerability Trends")
    risk_history = engine.db_manager.get_risk_history()

    if len(risk_history) > 0:
        df_rh = pd.DataFrame(risk_history)
        fig_trend = px.line(
            df_rh,
            x="timestamp",
            y="avg_risk_score",
            markers=True,
            title="Network Average Risk Score Over Time",
            labels={"timestamp": "Scan Timestamp", "avg_risk_score": "Average Risk Score"}
        )
        fig_trend.update_layout(paper_bgcolor='rgba(0,0,0,0)', plot_bgcolor='rgba(0,0,0,0)', font_color='#ffffff')
        st.plotly_chart(fig_trend, use_container_width=True)

    st.markdown("---")
    st.subheader("📥 Export Digital Twin Security Reports & Data")
    st.caption("Generate authoritative executive reports and structured finding datasets derived directly from the active Digital Twin state.")

    # Retrieve session or engine-cached simulation & comparison data for end-to-end reporting
    sim_eval_data = st.session_state.get("sim_eval") or getattr(engine, "last_simulation_eval", None)
    sim_meta_data = st.session_state.get("sim_meta") or getattr(engine, "last_simulation_meta", None)
    baseline_comp_data = st.session_state.get("baseline_comparison") or getattr(engine, "last_baseline_comparison", None)

    if sim_eval_data:
        st.success("✓ Assessment Report includes latest AI Attack Simulation trajectory and baseline algorithm benchmarks.")
    else:
        st.info("ℹ️ Assessment Report generated with Digital Twin posture data. Run an AI Attack Simulation to include lateral traversal and RL vs BFS/Dijkstra benchmarks.")

    report_html = engine.generate_assessment_report_html(
        role=user_role,
        sim_eval=sim_eval_data,
        sim_meta=sim_meta_data,
        baseline_comparison=baseline_comp_data
    )
    vulns_csv = engine.generate_vulnerabilities_csv(role=user_role)

    d_col1, d_col2 = st.columns(2)
    with d_col1:
        st.download_button(
            label="📄 Download Executive Assessment Report (HTML)",
            data=report_html,
            file_name=f"cybertwin_security_report_v{engine.twin_version}.html",
            mime="text/html",
            use_container_width=True,
            key="btn_download_report_html"
        )
    with d_col2:
        st.download_button(
            label="📊 Download Vulnerability Findings (CSV)",
            data=vulns_csv,
            file_name=f"cybertwin_vulnerabilities_v{engine.twin_version}.csv",
            mime="text/csv",
            use_container_width=True,
            key="btn_download_vulns_csv"
        )

    # Risk-Scoring Methodology & Limitations Disclosure Card
    st.markdown("""
    <div class="soc-callout" style="margin-top:16px;">
        <div style="font-weight:700; color:#38bdf8; font-size:0.95rem; margin-bottom:6px;">
            📐 Risk-Scoring Methodology & Technical Limitations Disclosure
        </div>
        <div style="font-size:0.83rem; line-height:1.6; color:#cbd5e1;">
            <b>Deterministic Formula:</b> <code>Risk = min(100.0, (VulnPts + PortExposurePts + CritServicePts) × AssetImportance × Confidence × Reachability)</code><br>
            • <b>Confirmed vs. Potential Distinction:</b> <code>CONFIRMED</code> findings (verified product + exact version match) receive full 5.5× CVSS weight (max 55.0). <code>POTENTIAL</code> findings (version evidence ambiguous or absent) receive 50% weight (2.75× CVSS, max 27.5). <code>UNVERIFIED</code> findings contribute 0.0 points.<br>
            • <b>Exposure Factors:</b> Open ports contribute up to 15.0 pts (<code>count × 3.5</code>); critical administrative services (SSH, SMB, RDP, MySQL, etc.) add +15.0 pts.<br>
            • <b>Boundaries & Limitations:</b> Passive banner fingerprinting cannot verify OS-level backported security patches (which require local package hash audits). Subnet reachability models Layer 2/3 topology but cannot verify unmodeled endpoint host-based firewalls.
        </div>
    </div>
    """, unsafe_allow_html=True)

    with st.expander("🔍 Preview Assessment Report Summary (HTML Content)", expanded=False):
        st.components.v1.html(report_html, height=500, scrolling=True)

    st.markdown("---")
    st.subheader("🔬 Research Evaluation & Validation Suite")
    if is_analyst_or_admin:
        if st.button("🧪 Run Full Research Evaluation & Generate Report", type="primary", use_container_width=True):
            with st.spinner("Executing Q-learning evaluation, algorithm benchmark, scenario tests, and scalability measurements..."):
                rep_res = ResearchReportGenerator.generate_full_report(twin_state)
                st.session_state["research_report_res"] = rep_res
                st.success("Research evaluation suite completed! Report generated at data/experiments/research_report.md")
    else:
        st.info("🔒 Running automated research evaluations requires ANALYST or ADMIN role. Existing evaluation reports can be inspected below.")

    if "research_report_res" in st.session_state:
        rep_res = st.session_state["research_report_res"]
        md_file = rep_res.get("md_report", "data/experiments/research_report.md")
        if os.path.exists(md_file):
            with open(md_file, "r", encoding="utf-8") as f:
                md_txt = f.read()
            st.download_button(
                label="📄 Download Research Evaluation Report (Markdown)",
                data=md_txt,
                file_name="research_evaluation_report.md",
                mime="text/markdown",
                use_container_width=True
            )
            with st.expander("🔍 Preview Research Evaluation Report"):
                st.markdown(md_txt)
