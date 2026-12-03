"""
CyberTwinAI Digital Twin Network Visualization Module.

Builds an interactive Plotly-based network topology figure for the AI Attack
Simulation page.  Uses ONLY data that already exists in twin_state / the
evaluation result – it never invents hosts, edges, IPs, or attack steps.

Node states rendered:
  - ATTACKER (entry)   yellow diamond  – always drawn
  - TARGET             red star        – always drawn
  - COMPROMISED PATH   green circle    – only when backend confirms success
  - BLOCKED / ISOLATED dark-red X      – when reachability_status == 'not_reachable'
  - NORMAL HOST        cyan circle     – all other assets

Edge states rendered:
  - normal link        dashed slate    – REACHABLE_TO edges between assets
  - attack path        solid red       – only edges that exist in the confirmed
                                         eval_path AND where success_rate > 0

Device-type icon mapping (unicode, embedded in node labels):
  Router / Gateway → 🔀   Firewall → 🔥   Workstation → 💻
  Server (generic) → 🖥️   Database → 🗄️   Mail Server  → 📧
  File Server      → 📁   Domain Controller → 🏛️   Attacker → ☠️
  Web Server       → 🌐   Other/Unknown    → 📡

All node positions use a deterministic spring-layout (seed=42) so the graph
does not jump on every Streamlit re-render within the same scenario.
"""

import math
import networkx as nx
import plotly.graph_objects as go
from backend.core import ReachabilityModel


# ─── Node icon mapping ─────────────────────────────────────────────────────────

def _device_icon(device_type: str, hostname: str = "") -> str:
    dt = (device_type or "").lower()
    hn = (hostname or "").lower()
    if dt in ["router", "gateway"]:
        return "🔀"
    if dt == "firewall" or "firewall" in hn or "pfsense" in hn:
        return "🔥"
    if dt == "workstation" or "kali" in hn or "pc" in hn:
        return "💻"
    if "db" in dt or "database" in dt or "oracle" in hn or "mysql" in hn or "sql" in hn:
        return "🗄️"
    if "mail" in dt or "mail" in hn or "smtp" in hn or "exchange" in hn:
        return "📧"
    if "file" in dt or "ftp" in hn or "nas" in hn or "file" in hn:
        return "📁"
    if "domain" in dt or "dc" in hn or "ldap" in hn or "kerberos" in hn or "corp-dc" in hn:
        return "🏛️"
    if "web" in dt or "web" in hn or "http" in hn or "nginx" in hn or "apache" in hn:
        return "🌐"
    if dt == "server":
        return "🖥️"
    return "📡"


def _attacker_icon() -> str:
    return "☠️"


# ─── Layout helpers ────────────────────────────────────────────────────────────

def _spring_positions(asset_nodes: list, edges: list, seed: int = 42) -> dict:
    """
    Generates deterministic 2D spring-layout positions for asset nodes.
    Falls back to a simple circle layout for very small graphs.
    """
    G = nx.Graph()
    G.add_nodes_from(asset_nodes)
    for u, v in edges:
        if u in G and v in G:
            G.add_edge(u, v)

    n = len(G.nodes)
    if n == 0:
        return {}
    if n == 1:
        return {list(G.nodes)[0]: (0.5, 0.5)}

    k = 2.5 / math.sqrt(max(n, 1))
    try:
        return nx.spring_layout(G, seed=seed, k=k, iterations=80)
    except Exception:
        # Fallback: evenly spaced circle
        pos = {}
        nodes = list(G.nodes)
        for i, node in enumerate(nodes):
            angle = 2 * math.pi * i / len(nodes)
            pos[node] = (math.cos(angle), math.sin(angle))
        return pos


# ─── Main visualization builder ────────────────────────────────────────────────

class DigitalTwinNetworkViz:
    """
    Builds an interactive Plotly figure representing the digital twin network.

    Parameters
    ----------
    twin_state : dict
        The full twin state dict from DigitalTwinEngine.get_digital_twin_state().
    eval_result : dict | None
        The evaluation result from QAttackAgent.evaluate_agent().
        If None, the topology is drawn without any attack path.
    entry_node : str | None
        The entry node ID in "asset:XXXX" format.
    target_node : str | None
        The target node ID in "asset:XXXX" format.
    """

    # Colour palette matching the project's SOC dark theme
    _COLOURS = {
        "bg_panel":     "rgba(13, 21, 37, 0.97)",   # near-black panel background
        "grid_line":    "rgba(51, 65, 85, 0.45)",    # faint slate grid
        "edge_normal":  "#334155",                   # slate: normal reachability link
        "edge_path":    "#ef4444",                   # red: confirmed attack path
        "node_entry":   "#facc15",                   # yellow: attacker entry
        "node_target":  "#f87171",                   # red: target
        "node_path":    "#34d399",                   # emerald: traversed intermediate
        "node_blocked": "#7f1d1d",                   # dark red: blocked / isolated
        "node_normal":  "#38bdf8",                   # cyan: normal host
        "text_main":    "#e2e8f0",                   # light slate text
        "text_dim":     "#94a3b8",                   # muted text
    }

    # Glow / border colours for node states
    _BORDER = {
        "entry":   "#fde68a",
        "target":  "#fca5a5",
        "path":    "#6ee7b7",
        "blocked": "#f87171",
        "normal":  "#0ea5e9",
    }

    def __init__(self, twin_state: dict, eval_result: dict | None = None,
                 entry_node: str | None = None, target_node: str | None = None):
        self.twin_state = twin_state or {}
        self.eval_result = eval_result or {}
        self.entry_node = entry_node
        self.target_node = target_node

        self.assets = self.twin_state.get("assets", [])
        self.asset_dict = {str(a.get("asset_id", "")): a for a in self.assets}

        # Confirmed attack path (only populated when simulation succeeded)
        self.attack_path = []
        if (self.eval_result.get("success_rate", 0) > 0
                and self.eval_result.get("outcome_category") == "VALID_PATH_FOUND"):
            raw_path = self.eval_result.get("evaluated_path", [])
            # Normalise: strip "asset:" prefix so IDs match asset_dict keys
            self.attack_path = [p.replace("asset:", "") for p in raw_path]

        # Outcome classification
        self.outcome_cat = self.eval_result.get("outcome_category", "NO_SIM")

    # ── Internal helpers ───────────────────────────────────────────────────────

    def _classify_node(self, asset_id: str):
        """Returns one of: 'entry', 'target', 'path', 'blocked', 'normal'."""
        a = self.asset_dict.get(asset_id, {})
        entry_id = (self.entry_node or "").replace("asset:", "")
        target_id = (self.target_node or "").replace("asset:", "")

        if asset_id == entry_id:
            return "entry"
        if asset_id == target_id:
            return "target"
        if asset_id in self.attack_path and asset_id != entry_id and asset_id != target_id:
            return "path"
        if a.get("reachability_status") == "not_reachable":
            return "blocked"
        return "normal"

    def _node_visuals(self, state: str):
        """Returns (fill_colour, border_colour, symbol, base_size)."""
        return {
            "entry":   (self._COLOURS["node_entry"],   self._BORDER["entry"],   "diamond",       38),
            "target":  (self._COLOURS["node_target"],  self._BORDER["target"],  "star",          42),
            "path":    (self._COLOURS["node_path"],    self._BORDER["path"],    "circle",        32),
            "blocked": (self._COLOURS["node_blocked"], self._BORDER["blocked"], "x",             28),
            "normal":  (self._COLOURS["node_normal"],  self._BORDER["normal"],  "circle",        26),
        }[state]

    def _build_reachability_edges(self):
        """
        Returns list of (src_id, dst_id) tuples for assets that are topologically
        reachable according to ReachabilityModel.  Only asset-to-asset edges.
        """
        edges = []
        seen = set()
        for i, a1 in enumerate(self.assets):
            for j, a2 in enumerate(self.assets):
                if i >= j:
                    continue
                status, _, _ = ReachabilityModel.evaluate_reachability(a1, a2)
                if status in ("reachable", "unknown_inferred"):
                    s = str(a1.get("asset_id", ""))
                    t = str(a2.get("asset_id", ""))
                    key = (min(s, t), max(s, t))
                    if key not in seen:
                        seen.add(key)
                        edges.append((s, t))
        return edges

    def _attack_path_edge_set(self):
        """Returns set of (src_id, dst_id) tuples for the confirmed attack path."""
        edges = set()
        for i in range(len(self.attack_path) - 1):
            edges.add((self.attack_path[i], self.attack_path[i + 1]))
        return edges

    # ── Plotly figure builder ──────────────────────────────────────────────────

    def build_figure(self) -> go.Figure:
        """
        Returns a complete, self-contained Plotly Figure object.
        """
        if not self.assets:
            return self._empty_figure("No digital twin assets found in this scenario.")

        node_ids = [str(a.get("asset_id", "")) for a in self.assets if a.get("asset_id")]
        reach_edges = self._build_reachability_edges()
        path_edge_set = self._attack_path_edge_set()

        pos = _spring_positions(node_ids, reach_edges, seed=42)

        fig = go.Figure()

        # ── 1. Subtle grid background (via shapes) ─────────────────────────────
        # Plotly doesn't do grid inside scatter, so we draw a bounding rectangle
        # and rely on plot_bgcolor.  The "grid" look is achieved purely through
        # the background colour and thin gridlines in the layout.

        # ── 2. Normal (non-path) reachability edges ────────────────────────────
        std_ex, std_ey = [], []
        path_ex, path_ey = [], []
        for u, v in reach_edges:
            if u not in pos or v not in pos:
                continue
            is_path = (u, v) in path_edge_set or (v, u) in path_edge_set
            x0, y0 = pos[u]
            x1, y1 = pos[v]
            if is_path:
                path_ex.extend([x0, x1, None])
                path_ey.extend([y0, y1, None])
            else:
                std_ex.extend([x0, x1, None])
                std_ey.extend([y0, y1, None])

        if std_ex:
            fig.add_trace(go.Scatter(
                x=std_ex, y=std_ey,
                mode="lines",
                line=dict(color=self._COLOURS["edge_normal"], width=1.8, dash="dot"),
                hoverinfo="none",
                showlegend=False,
                name="network_link"
            ))

        # ── 3. Confirmed attack-path edges (red, solid, slightly wider) ────────
        if path_ex:
            fig.add_trace(go.Scatter(
                x=path_ex, y=path_ey,
                mode="lines",
                line=dict(color=self._COLOURS["edge_path"], width=4.0),
                hoverinfo="none",
                showlegend=True,
                name="⚡ Attack Path",
                legendgroup="attack"
            ))

            # Arrow-head markers at midpoints of path edges
            _mid_x, _mid_y = [], []
            for i in range(len(self.attack_path) - 1):
                u_id = self.attack_path[i]
                v_id = self.attack_path[i + 1]
                if u_id in pos and v_id in pos:
                    mx = (pos[u_id][0] + pos[v_id][0]) / 2
                    my = (pos[u_id][1] + pos[v_id][1]) / 2
                    _mid_x.append(mx)
                    _mid_y.append(my)

            if _mid_x:
                fig.add_trace(go.Scatter(
                    x=_mid_x, y=_mid_y,
                    mode="markers",
                    marker=dict(
                        symbol="triangle-right",
                        size=14,
                        color=self._COLOURS["edge_path"],
                        line=dict(width=0)
                    ),
                    hoverinfo="none",
                    showlegend=False,
                    name="path_arrows"
                ))

        # ── 4. Nodes, grouped by state for clean legend ────────────────────────
        state_groups = {
            "entry":   {"label": "☠️ Attacker Entry",  "nodes": []},
            "target":  {"label": "🎯 Target Host",     "nodes": []},
            "path":    {"label": "✅ Traversed Host",  "nodes": []},
            "blocked": {"label": "🛡️ Blocked / Isolated", "nodes": []},
            "normal":  {"label": "🔵 Network Host",    "nodes": []},
        }

        for asset_id in node_ids:
            if asset_id not in pos:
                continue
            state = self._classify_node(asset_id)
            state_groups[state]["nodes"].append(asset_id)

        for state, grp in state_groups.items():
            if not grp["nodes"]:
                continue

            fill_c, border_c, symbol, base_size = self._node_visuals(state)
            xs, ys, texts, hovers, sizes = [], [], [], [], []

            for aid in grp["nodes"]:
                x, y = pos[aid]
                a = self.asset_dict.get(aid, {})
                hostname = a.get("hostname", aid)
                ip = a.get("ip_address", "0.0.0.0")
                dtype = a.get("device_type", "Host")
                os_name = a.get("os", "Unknown OS")
                status = a.get("status", "Online")
                reach = a.get("reachability_status", "reachable")
                risk = a.get("risk_level", "Low")
                risk_score = a.get("risk_score", 0.0)
                ports_list = a.get("ports", [])
                port_summary = ", ".join(
                    f"{p.get('port')}/{p.get('service', '?')}"
                    for p in ports_list[:5]
                ) or "No open ports"

                icon = _attacker_icon() if state == "entry" else _device_icon(dtype, hostname)
                short_name = hostname.split(".")[0]

                # Trim label length for readability
                display_name = short_name[:18] + ("…" if len(short_name) > 18 else "")
                node_label = f"{icon} {display_name}"

                xs.append(x)
                ys.append(y)
                texts.append(node_label)

                # Rich hover card
                state_label_map = {
                    "entry":   "ATTACKER ENTRY",
                    "target":  "TARGET",
                    "path":    "COMPROMISED (traversed)",
                    "blocked": "ISOLATED / BLOCKED",
                    "normal":  "Network Host",
                }
                state_label = state_label_map[state]

                hover_lines = [
                    f"<b style='color:#38bdf8'>{icon} {hostname}</b>",
                    f"<b>IP:</b> {ip}",
                    f"<b>Type:</b> {dtype}",
                    f"<b>OS:</b> {os_name}",
                    f"<b>Status:</b> {status} | <b>Reach:</b> {reach}",
                    f"<b>Risk:</b> {risk} ({risk_score:.1f}/100)",
                    f"<b>Ports:</b> {port_summary}",
                    f"<b>Node State:</b> <span style='color:#facc15'>{state_label}</span>",
                    f"<b>Asset ID:</b> {aid}",
                ]
                hovers.append("<br>".join(hover_lines))

                # Scale up entry/target nodes
                sizes.append(base_size + (8 if state in ("entry", "target") else 0))

            fig.add_trace(go.Scatter(
                x=xs, y=ys,
                mode="markers+text",
                name=grp["label"],
                marker=dict(
                    symbol=symbol,
                    size=sizes,
                    color=fill_c,
                    line=dict(width=2.5, color=border_c),
                    opacity=0.95,
                ),
                text=texts,
                textposition="bottom center",
                textfont=dict(
                    size=11,
                    color=self._COLOURS["text_main"],
                    family="JetBrains Mono, monospace"
                ),
                hoverinfo="text",
                hovertext=hovers,
                hoverlabel=dict(
                    bgcolor="#0f172a",
                    bordercolor="#334155",
                    font=dict(color="#e2e8f0", size=12, family="Inter, sans-serif")
                ),
                showlegend=True,
                legendgroup=state
            ))

        # ── 5. IP address annotations below nodes ─────────────────────────────
        ip_annotations = []
        for aid in node_ids:
            if aid not in pos:
                continue
            a = self.asset_dict.get(aid, {})
            ip = a.get("ip_address", "")
            if ip and ip != "0.0.0.0":
                x, y = pos[aid]
                ip_annotations.append(dict(
                    x=x,
                    y=y - 0.13,        # slightly below node centre
                    text=f"<span style='color:#64748b; font-size:9px'>{ip}</span>",
                    showarrow=False,
                    font=dict(size=9, color="#64748b", family="JetBrains Mono, monospace"),
                    xanchor="center",
                    yanchor="top",
                    xref="x",
                    yref="y"
                ))

        # ── 6. Outcome watermark / status banner ──────────────────────────────
        outcome_text = ""
        outcome_colour = "#475569"
        if self.outcome_cat == "VALID_PATH_FOUND":
            outcome_text = "⚠️  BREACH PATH CONFIRMED — Target Compromised"
            outcome_colour = "#ef4444"
        elif self.outcome_cat == "NO_TOPOLOGICAL_PATH":
            outcome_text = "🛡️  NETWORK SEGMENTATION ACTIVE — No Reachable Path"
            outcome_colour = "#34d399"
        elif self.outcome_cat == "AGENT_BUDGET_EXHAUSTED":
            outcome_text = "⏱️  TRAINING BUDGET EXHAUSTED — Policy Not Converged"
            outcome_colour = "#f59e0b"
        elif self.outcome_cat == "INVALID_CONFIGURATION":
            outcome_text = "❌  INVALID ENDPOINT CONFIGURATION"
            outcome_colour = "#f87171"
        elif self.outcome_cat == "NO_SIM":
            outcome_text = "ℹ️  TOPOLOGY PREVIEW — Run Simulation to Show Attack Path"
            outcome_colour = "#38bdf8"

        if outcome_text:
            ip_annotations.append(dict(
                x=0.5, y=1.04,
                xref="paper", yref="paper",
                text=f"<b style='color:{outcome_colour}'>{outcome_text}</b>",
                showarrow=False,
                font=dict(size=11, color=outcome_colour, family="Inter, sans-serif"),
                xanchor="center", yanchor="bottom",
                bgcolor="rgba(15,23,42,0.85)",
                bordercolor=outcome_colour,
                borderwidth=1,
                borderpad=5
            ))

        # ── 7. Layout assembly ─────────────────────────────────────────────────
        fig.update_layout(
            paper_bgcolor=self._COLOURS["bg_panel"],
            plot_bgcolor=self._COLOURS["bg_panel"],
            margin=dict(l=20, r=20, t=40, b=20),
            height=520,
            hovermode="closest",
            annotations=ip_annotations,
            xaxis=dict(
                showgrid=True,
                gridcolor=self._COLOURS["grid_line"],
                zeroline=False,
                showticklabels=False,
                dtick=0.5,
                range=[-1.4, 1.4]
            ),
            yaxis=dict(
                showgrid=True,
                gridcolor=self._COLOURS["grid_line"],
                zeroline=False,
                showticklabels=False,
                dtick=0.5,
                range=[-1.4, 1.4],
                scaleanchor="x",
                scaleratio=1
            ),
            legend=dict(
                orientation="h",
                yanchor="top",
                y=-0.04,
                xanchor="center",
                x=0.5,
                font=dict(size=10, color="#94a3b8", family="Inter, sans-serif"),
                bgcolor="rgba(15,23,42,0.0)",
                bordercolor="rgba(0,0,0,0)"
            ),
            dragmode="pan",
        )

        # Enable zoom + scroll
        fig.update_layout(
            xaxis_fixedrange=False,
            yaxis_fixedrange=False,
        )

        return fig

    @staticmethod
    def _empty_figure(message: str) -> go.Figure:
        fig = go.Figure()
        fig.add_annotation(
            text=message,
            x=0.5, y=0.5,
            xref="paper", yref="paper",
            showarrow=False,
            font=dict(size=14, color="#94a3b8", family="Inter, sans-serif")
        )
        fig.update_layout(
            paper_bgcolor="rgba(13, 21, 37, 0.97)",
            plot_bgcolor="rgba(13, 21, 37, 0.97)",
            height=400,
            margin=dict(l=20, r=20, t=20, b=20),
            xaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
            yaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
        )
        return fig

    def _compute_cyber_range_positions(self) -> dict:
        """
        Computes deterministic (x, y) coordinates for all assets on a 940x520 canvas.
        Arranges nodes in a natural left-to-right attack flow matching the reference UI.
        """
        assets = self.assets
        n = len(assets)
        if n == 0:
            return {}
        if n == 1:
            aid = str(assets[0].get("asset_id", ""))
            return {aid: (720, 260)}
        if n == 2:
            a0 = str(assets[0].get("asset_id", ""))
            a1 = str(assets[1].get("asset_id", ""))
            entry_clean = (self.entry_node or "").replace("asset:", "")
            if entry_clean == a1:
                a0, a1 = a1, a0
            return {a0: (220, 260), a1: (720, 260)}
        if n == 3:
            entry_clean = (self.entry_node or "").replace("asset:", "")
            target_clean = (self.target_node or "").replace("asset:", "")
            all_ids = [str(a.get("asset_id", "")) for a in assets]
            a_entry = entry_clean if entry_clean in all_ids else all_ids[0]
            a_target = target_clean if target_clean in all_ids and target_clean != a_entry else all_ids[-1]
            rem = [aid for aid in all_ids if aid not in (a_entry, a_target)]
            a_mid = rem[0] if rem else all_ids[1]
            return {
                a_entry: (180, 310),
                a_mid: (470, 150),
                a_target: (760, 310)
            }

        # 4 to 7 assets: Slot layout matching the reference image specification
        clean_entry = (self.entry_node or "").replace("asset:", "")
        clean_target = (self.target_node or "").replace("asset:", "")

        slots = {
            "attacker": (110, 270),
            "web": (340, 160),
            "mail": (280, 410),
            "workstation": (520, 290),
            "database": (620, 110),
            "file": (690, 430),
            "dc": (810, 280)
        }

        pos = {}
        assigned_slots = set()
        unassigned = []

        for a in assets:
            aid = str(a.get("asset_id", ""))
            hn = str(a.get("hostname", "")).lower()
            dt = str(a.get("device_type", "")).lower()

            if aid == clean_entry and "attacker" not in assigned_slots:
                pos[aid] = slots["attacker"]
                assigned_slots.add("attacker")
            elif aid == clean_target and "dc" not in assigned_slots:
                pos[aid] = slots["dc"]
                assigned_slots.add("dc")
            elif ("web" in hn or "web" in dt or "http" in hn) and "web" not in assigned_slots:
                pos[aid] = slots["web"]
                assigned_slots.add("web")
            elif ("db" in hn or "database" in hn or "sql" in hn or "oracle" in hn) and "database" not in assigned_slots:
                pos[aid] = slots["database"]
                assigned_slots.add("database")
            elif ("workstation" in hn or "workstation" in dt or "pc" in hn) and "workstation" not in assigned_slots:
                pos[aid] = slots["workstation"]
                assigned_slots.add("workstation")
            elif ("mail" in hn or "mail" in dt) and "mail" not in assigned_slots:
                pos[aid] = slots["mail"]
                assigned_slots.add("mail")
            elif ("file" in hn or "file" in dt or "storage" in hn or "iot" in hn) and "file" not in assigned_slots:
                pos[aid] = slots["file"]
                assigned_slots.add("file")
            else:
                unassigned.append(aid)

        available_slots = [k for k in ["web", "mail", "workstation", "database", "file", "dc", "attacker"] if k not in assigned_slots]
        for aid in unassigned:
            if available_slots:
                sk = available_slots.pop(0)
                pos[aid] = slots[sk]
                assigned_slots.add(sk)
            else:
                idx = len(pos)
                pos[aid] = (250 + (idx * 110) % 550, 140 + (idx * 80) % 300)

        return pos

    def render_cyber_range_html(self, height: int = 540) -> str:
        """
        Builds the complete interactive Cyber-Range Network SVG/HTML component
        matching the reference design specification.
        """
        import html as html_lib

        if not self.assets:
            return """
            <div style="width:100%; height:400px; background:#040c1a; border:1px solid #1e3a5f; border-radius:12px; display:flex; align-items:center; justify-content:center; color:#94a3b8; font-family:'Inter',sans-serif;">
              No Digital Twin assets loaded in the current scenario.
            </div>
            """

        pos = self._compute_cyber_range_positions()
        node_ids = [str(a.get("asset_id", "")) for a in self.assets if a.get("asset_id")]

        entry_clean = (self.entry_node or "").replace("asset:", "")
        target_clean = (self.target_node or "").replace("asset:", "")
        if len(node_ids) == 1:
            entry_clean = ""
            target_clean = node_ids[0]
        else:
            if not entry_clean and node_ids:
                entry_clean = node_ids[0]
            if not target_clean and len(node_ids) > 1:
                target_clean = node_ids[-1]

        # Determine overall simulation banner status
        if self.outcome_cat == "VALID_PATH_FOUND":
            status_text = "SIMULATED BREACH PATH ACTIVE — TARGET COMPROMISED"
            status_color = "#ff2a4b"
            status_border = "rgba(255, 42, 75, 0.4)"
        elif self.outcome_cat == "NO_TOPOLOGICAL_PATH":
            status_text = "DEFENSIVE SEGMENTATION ACTIVE — ZERO PATHS TO TARGET"
            status_color = "#34d399"
            status_border = "rgba(52, 211, 153, 0.4)"
        elif self.outcome_cat == "AGENT_BUDGET_EXHAUSTED":
            status_text = "BUDGET EXHAUSTED — POLICY UNCONVERGED"
            status_color = "#f59e0b"
            status_border = "rgba(245, 158, 11, 0.4)"
        elif self.outcome_cat == "INSUFFICIENT_ENDPOINTS":
            status_text = "SINGLE-HOST SCAN MONITORED — ATTACH ATTACKER ENDPOINT TO SIMULATE"
            status_color = "#94a3b8"
            status_border = "rgba(148, 163, 184, 0.4)"
        elif self.outcome_cat == "INVALID_CONFIGURATION":
            status_text = "INVALID ENDPOINTS — SELECT DISTINCT NETWORK HOSTS"
            status_color = "#f87171"
            status_border = "rgba(248, 113, 113, 0.4)"
        else:
            status_text = "DIGITAL TWIN MONITORED TOPOLOGY — READY FOR SIMULATION"
            status_color = "#38bdf8"
            status_border = "rgba(56, 189, 248, 0.4)"

        reach_edges = self._build_reachability_edges()
        path_edge_set = self._attack_path_edge_set()

        # If attack path is non-empty, ensure all hops in the path are in path_edge_set
        for i in range(len(self.attack_path) - 1):
            path_edge_set.add((self.attack_path[i], self.attack_path[i + 1]))

        # Helper to calculate shortened endpoints for clean arrowheads
        def _shorten(x1, y1, x2, y2, r1=36, r2=36):
            dx = x2 - x1
            dy = y2 - y1
            dist = math.hypot(dx, dy)
            if dist <= (r1 + r2):
                return x1, y1, x2, y2
            sx = x1 + (dx / dist) * r1
            sy = y1 + (dy / dist) * r1
            ex = x2 - (dx / dist) * r2
            ey = y2 - (dy / dist) * r2
            return sx, sy, ex, ey

        # Generate SVG lines for normal links
        normal_lines_svg = []
        drawn_pairs = set()
        for u, v in reach_edges:
            if u not in pos or v not in pos:
                continue
            pair_key = (min(u, v), max(u, v))
            if pair_key in drawn_pairs:
                continue
            drawn_pairs.add(pair_key)

            x1, y1 = pos[u]
            x2, y2 = pos[v]
            sx, sy, ex, ey = _shorten(x1, y1, x2, y2)
            normal_lines_svg.append(
                f'<line x1="{sx:.1f}" y1="{sy:.1f}" x2="{ex:.1f}" y2="{ey:.1f}" '
                f'stroke="#00d4ff" stroke-width="2.2" opacity="0.65" filter="url(#glow-line-cyan)"/>'
            )

        # Generate SVG elements for attack path & dynamic sequential traversal
        attack_lines_svg = []
        attack_particles_svg = []
        attack_impacts_svg = []
        defense_barrier_svg = []

        num_hops = len(self.attack_path) - 1
        if num_hops > 0:
            hop_dur = 1.4
            total_dur = max(1.4, num_hops * hop_dur)
            for i in range(num_hops):
                u = self.attack_path[i]
                v = self.attack_path[i + 1]
                if u in pos and v in pos:
                    x1, y1 = pos[u]
                    x2, y2 = pos[v]
                    sx, sy, ex, ey = _shorten(x1, y1, x2, y2)
                    start_frac = i / float(num_hops)
                    end_frac = (i + 1) / float(num_hops)
                    start_time = i * hop_dur

                    # 1. Base directional attack traversal line
                    attack_lines_svg.append(
                        f'<line id="attack-edge-{i}" x1="{sx:.1f}" y1="{sy:.1f}" x2="{ex:.1f}" y2="{ey:.1f}" '
                        f'stroke="#ff2a4b" stroke-width="3.5" stroke-dasharray="14 8" stroke-linecap="round" '
                        f'class="attack-edge-anim" filter="url(#glow-line-red)" marker-end="url(#arrow-red)"/>'
                    )

                    # 2. Sequential traveling exploit photon projectile (moves hop by hop)
                    attack_particles_svg.append(f'''
                    <g id="traveler-hop-{i}" class="cyber-traveling-packet">
                      <!-- Outer laser aura -->
                      <circle cx="0" cy="0" r="12" fill="#ff2a4b" opacity="0.6" filter="url(#glow-aura)">
                        <animateMotion dur="{total_dur:.2f}s" begin="0s" repeatCount="indefinite" path="M {sx:.1f} {sy:.1f} L {ex:.1f} {ey:.1f}" keyPoints="0;1;1" keyTimes="0;{end_frac:.3f};1" calcMode="linear"/>
                        <animate attributeName="opacity" values="0;0.8;0.8;0;0" keyTimes="0;{max(0.01, start_frac):.3f};{max(0.02, end_frac - 0.02):.3f};{end_frac:.3f};1" dur="{total_dur:.2f}s" begin="0s" repeatCount="indefinite"/>
                      </circle>
                      <!-- Core brilliant white energy projectile -->
                      <circle cx="0" cy="0" r="6" fill="#ffffff" stroke="#ff2a4b" stroke-width="2.5" filter="url(#glow-line-red)">
                        <animateMotion dur="{total_dur:.2f}s" begin="0s" repeatCount="indefinite" path="M {sx:.1f} {sy:.1f} L {ex:.1f} {ey:.1f}" keyPoints="0;1;1" keyTimes="0;{end_frac:.3f};1" calcMode="linear"/>
                        <animate attributeName="opacity" values="0;1;1;0;0" keyTimes="0;{max(0.01, start_frac):.3f};{max(0.02, end_frac - 0.02):.3f};{end_frac:.3f};1" dur="{total_dur:.2f}s" begin="0s" repeatCount="indefinite"/>
                      </circle>
                      <!-- Trailing yellow energetic spark -->
                      <circle cx="0" cy="0" r="3.2" fill="#facc15" filter="url(#glow-line-red)">
                        <animateMotion dur="{total_dur:.2f}s" begin="0.06s" repeatCount="indefinite" path="M {sx:.1f} {sy:.1f} L {ex:.1f} {ey:.1f}" keyPoints="0;1;1" keyTimes="0;{end_frac:.3f};1" calcMode="linear"/>
                        <animate attributeName="opacity" values="0;0.9;0.9;0;0" keyTimes="0;{max(0.01, start_frac):.3f};{max(0.02, end_frac - 0.02):.3f};{end_frac:.3f};1" dur="{total_dur:.2f}s" begin="0.06s" repeatCount="indefinite"/>
                      </circle>
                    </g>
                    ''')

                    # 3. Expanding compromise shockwave at the destination node
                    attack_impacts_svg.append(f'''
                    <circle cx="{x2}" cy="{y2}" r="32" fill="none" stroke="#ff2a4b" stroke-width="3" opacity="0">
                      <animate attributeName="r" values="28;68" dur="{total_dur:.2f}s" begin="{start_time + hop_dur * 0.82:.2f}s" repeatCount="indefinite"/>
                      <animate attributeName="opacity" values="0.95;0" dur="{total_dur:.2f}s" begin="{start_time + hop_dur * 0.82:.2f}s" repeatCount="indefinite"/>
                      <animate attributeName="stroke-width" values="3.5;0.5" dur="{total_dur:.2f}s" begin="{start_time + hop_dur * 0.82:.2f}s" repeatCount="indefinite"/>
                    </circle>
                    ''')
        elif self.outcome_cat == "NO_TOPOLOGICAL_PATH" and entry_clean in pos and target_clean in pos:
            # Defensive segmentation visualization: illustrate attack probe stopping at firewall boundary
            x1, y1 = pos[entry_clean]
            x2, y2 = pos[target_clean]
            mx = (x1 + x2) / 2.0
            my = (y1 + y2) / 2.0
            sx, sy, _, _ = _shorten(x1, y1, mx, my)
            defense_barrier_svg.append(f'''
            <!-- Defensive Firewall Segmentation Barrier -->
            <line x1="{sx:.1f}" y1="{sy:.1f}" x2="{mx-20:.1f}" y2="{my:.1f}" stroke="#ef4444" stroke-width="2.5" stroke-dasharray="8 6" opacity="0.8" class="defense-probe-anim" filter="url(#glow-line-red)"/>
            <g id="firewall-shield-barrier" transform="translate({mx-24:.1f}, {my-32:.1f})">
              <rect x="0" y="0" width="48" height="64" rx="8" fill="rgba(15, 23, 42, 0.95)" stroke="#ef4444" stroke-width="2.2" filter="url(#glow-line-red)"/>
              <text x="24" y="24" text-anchor="middle" font-size="18">🛡️</text>
              <text x="24" y="42" text-anchor="middle" fill="#ef4444" font-size="9" font-weight="700" font-family="'Inter', sans-serif">FIREWALL</text>
              <text x="24" y="54" text-anchor="middle" fill="#fca5a5" font-size="8" font-weight="700" font-family="'Inter', sans-serif">BLOCKED</text>
            </g>
            <!-- Deflected attack particle striking barrier -->
            <circle cx="0" cy="0" r="5.5" fill="#f87171" stroke="#ef4444" stroke-width="2" filter="url(#glow-line-red)">
              <animateMotion dur="1.8s" repeatCount="indefinite" path="M {sx:.1f} {sy:.1f} L {mx-20:.1f} {my:.1f}"/>
              <animate attributeName="opacity" values="0;1;1;0" keyTimes="0;0.1;0.88;1" dur="1.8s" repeatCount="indefinite"/>
            </circle>
            <!-- Barrier deflection shockwave -->
            <circle cx="{mx-20:.1f}" cy="{my:.1f}" r="12" fill="none" stroke="#ef4444" stroke-width="2.5" opacity="0">
              <animate attributeName="r" values="10;40" dur="1.8s" begin="1.45s" repeatCount="indefinite"/>
              <animate attributeName="opacity" values="0.95;0" dur="1.8s" begin="1.45s" repeatCount="indefinite"/>
            </circle>
            ''')

        # Generate Nodes
        nodes_svg = []
        for aid in node_ids:
            if aid not in pos:
                continue
            x, y = pos[aid]
            a = self.asset_dict.get(aid, {})
            hostname = a.get("hostname", aid)
            ip = a.get("ip_address", "0.0.0.0")
            dtype = a.get("device_type", "Host")
            risk_score = float(a.get("risk_score", 0.0))

            state_type = self._classify_node(aid)
            if entry_clean and aid == entry_clean:
                state_type = "entry"
            elif target_clean and aid == target_clean:
                state_type = "target"
            elif aid in self.attack_path and aid != entry_clean and aid != target_clean:
                state_type = "compromised"

            # Determine colors and role tags
            role_badge = ""
            if state_type == "entry":
                ring_color = "#ff2a4b"
                core_fill_1 = "#ff2a4b"
                core_fill_2 = "#3a0913"
                aura_opacity = "0.28"
                icon_type = "attacker"
                role_badge = "[ATTACKER ENTRY]"
                display_label = _clean_display_label(hostname, dtype)
            elif state_type == "target" and ("db" in dtype.lower() or "db" in hostname.lower() or "database" in hostname.lower()):
                ring_color = "#00f0a0"
                core_fill_1 = "#00f0a0"
                core_fill_2 = "#053020"
                aura_opacity = "0.25"
                icon_type = "database"
                role_badge = "[TARGET DB]"
                display_label = _clean_display_label(hostname, dtype)
            elif state_type == "target":
                ring_color = "#00d4ff"
                core_fill_1 = "#00d4ff"
                core_fill_2 = "#062238"
                aura_opacity = "0.22"
                icon_type = "domain_controller" if ("dc" in hostname.lower() or "domain" in hostname.lower()) else "server"
                role_badge = "[TARGET DESTINATION]"
                display_label = _clean_display_label(hostname, dtype)
            elif state_type == "compromised":
                ring_color = "#ff3355"
                core_fill_1 = "#ff3355"
                core_fill_2 = "#2e0c14"
                aura_opacity = "0.25"
                icon_type = _detect_icon_type(dtype, hostname)
                role_badge = "[PIVOT HOST]"
                display_label = _clean_display_label(hostname, dtype)
            elif state_type == "blocked":
                ring_color = "#ef4444"
                core_fill_1 = "#7f1d1d"
                core_fill_2 = "#200606"
                aura_opacity = "0.22"
                icon_type = "firewall" if "firewall" in hostname.lower() else "server"
                role_badge = "[BLOCKED / ISOLATED]"
                display_label = _clean_display_label(hostname, dtype)
            else:
                ring_color = "#00d4ff"
                core_fill_1 = "#00d4ff"
                core_fill_2 = "#062035"
                aura_opacity = "0.20"
                icon_type = _detect_icon_type(dtype, hostname)
                role_badge = f"[{dtype.upper()}]"
                display_label = _clean_display_label(hostname, dtype)

            # Build Target Ring & Holographic Brackets
            grad_id = f"grad-{aid.replace(':', '-')}"
            node_markup = f"""
            <g class="cr-node" data-id="{html_lib.escape(aid)}" data-host="{html_lib.escape(display_label)}" data-ip="{html_lib.escape(ip)}" data-type="{html_lib.escape(dtype)}" data-state="{html_lib.escape(state_type)}" data-risk="{risk_score:.1f}" style="cursor:pointer;">
              <defs>
                <radialGradient id="{grad_id}" cx="40%" cy="35%" r="65%">
                  <stop offset="0%" stop-color="{core_fill_1}" stop-opacity="0.9"/>
                  <stop offset="100%" stop-color="{core_fill_2}" stop-opacity="0.95"/>
                </radialGradient>
              </defs>
              <!-- Role Badge Tag above node -->
              <text x="{x}" y="{y-40}" text-anchor="middle" fill="{ring_color}" font-size="9" font-weight="700" font-family="'JetBrains Mono', monospace" letter-spacing="0.5px">{role_badge}</text>
              <!-- Outer aura glow -->
              <circle cx="{x}" cy="{y}" r="44" fill="{ring_color}" fill-opacity="{aura_opacity}" filter="url(#glow-aura)" class="aura-pulse"/>
              <!-- Outer dashed guide ring -->
              <circle cx="{x}" cy="{y}" r="35" fill="none" stroke="{ring_color}" stroke-width="1.2" stroke-dasharray="8 5" opacity="0.65"/>
              <!-- Core node circle -->
              <circle cx="{x}" cy="{y}" r="28" fill="url(#{grad_id})" stroke="{ring_color}" stroke-width="2.5" filter="url(#glow-drop)"/>
              
              <!-- 4 Sci-Fi HUD bracket notches wrapping the ring at 45, 135, 225, 315 deg -->
              <path d="M {x+22} {y-32} L {x+32} {y-22} L {x+35} {y-15}" fill="none" stroke="{ring_color}" stroke-width="2.5" stroke-linecap="round"/>
              <path d="M {x-22} {y-32} L {x-32} {y-22} L {x-35} {y-15}" fill="none" stroke="{ring_color}" stroke-width="2.5" stroke-linecap="round"/>
              <path d="M {x+22} {y+32} L {x+32} {y+22} L {x+35} {y+15}" fill="none" stroke="{ring_color}" stroke-width="2.5" stroke-linecap="round"/>
              <path d="M {x-22} {y+32} L {x-32} {y+22} L {x-35} {y+15}" fill="none" stroke="{ring_color}" stroke-width="2.5" stroke-linecap="round"/>
              
              <!-- Central Vector Glyph -->
              {_render_vector_glyph(x, y, icon_type, ring_color)}
              
              <!-- Host Label -->
              <text x="{x}" y="{y+48}" text-anchor="middle" fill="#ffffff" font-size="12" font-weight="700" font-family="'Inter', -apple-system, sans-serif" filter="drop-shadow(0 2px 4px rgba(0,0,0,0.8))">{display_label}</text>
              <!-- IP Address & Device Type -->
              <text x="{x}" y="{y+63}" text-anchor="middle" fill="#38bdf8" font-size="10" font-weight="600" font-family="'JetBrains Mono', monospace" opacity="0.95">{ip} • {dtype}</text>
            </g>
            """
            nodes_svg.append(node_markup)

        if len(node_ids) == 1:
            placeholder_svg = """
            <!-- Unassigned Attacker Endpoint Connector -->
            <line x1="260" y1="260" x2="680" y2="260" stroke="#475569" stroke-width="2" stroke-dasharray="6,5" opacity="0.6"/>
            <rect x="420" y="248" width="110" height="24" rx="4" fill="#0b1329" stroke="#334155" stroke-width="1"/>
            <text x="475" y="264" text-anchor="middle" fill="#94a3b8" font-size="10" font-weight="600" font-family="'Inter', sans-serif">NEEDS 2ND ENDPOINT</text>

            <!-- Attacker Placeholder Glyph -->
            <g transform="translate(0, 0)">
              <circle cx="220" cy="260" r="38" fill="rgba(30, 41, 59, 0.4)" stroke="#64748b" stroke-width="2" stroke-dasharray="6,4"/>
              <circle cx="220" cy="260" r="28" fill="#0b1329" stroke="#475569" stroke-width="1.5"/>
              <path d="M 210 260 L 230 260 M 220 250 L 220 270" stroke="#94a3b8" stroke-width="2" stroke-linecap="round"/>
              <circle cx="220" cy="260" r="6" fill="none" stroke="#94a3b8" stroke-width="1.5"/>
              <text x="220" y="312" text-anchor="middle" fill="#94a3b8" font-size="12" font-weight="700" font-family="'Inter', sans-serif">Attacker Origin</text>
              <text x="220" y="328" text-anchor="middle" fill="#facc15" font-size="10" font-weight="600" font-family="'JetBrains Mono', monospace">Unassigned (Attach Host)</text>
            </g>
            """
            nodes_svg.append(placeholder_svg)

        svg_content = f"""
        <svg id="cr-svg" viewBox="0 0 940 540" width="100%" height="100%" style="display:block; cursor:grab;">
          <defs>
            <!-- Glowing Filters -->
            <filter id="glow-aura" x="-40%" y="-40%" width="180%" height="180%">
              <feGaussianBlur stdDeviation="8" result="blur"/>
            </filter>
            <filter id="glow-drop" x="-30%" y="-30%" width="160%" height="160%">
              <feGaussianBlur stdDeviation="4" result="blur"/>
              <feMerge>
                <feMergeNode in="blur"/>
                <feMergeNode in="SourceGraphic"/>
              </feMerge>
            </filter>
            <filter id="glow-line-red" x="-20%" y="-20%" width="140%" height="140%">
              <feGaussianBlur stdDeviation="3.5" result="blur"/>
              <feMerge>
                <feMergeNode in="blur"/>
                <feMergeNode in="SourceGraphic"/>
              </feMerge>
            </filter>
            <filter id="glow-line-cyan" x="-20%" y="-20%" width="140%" height="140%">
              <feGaussianBlur stdDeviation="2.5" result="blur"/>
              <feMerge>
                <feMergeNode in="blur"/>
                <feMergeNode in="SourceGraphic"/>
              </feMerge>
            </filter>

            <!-- Arrow Markers -->
            <marker id="arrow-cyan" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto">
              <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="#00d4ff"/>
            </marker>
            <marker id="arrow-red" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7.5" markerHeight="7.5" orient="auto">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#ff2a4b"/>
            </marker>
          </defs>

          <!-- Transformable Canvas Group for Pan and Zoom -->
          <g id="cr-canvas-group">
            <!-- Normal Network Links -->
            <g id="cr-normal-edges">
              {''.join(normal_lines_svg)}
            </g>
            <!-- Defensive Segmentation Barrier (if blocked) -->
            <g id="cr-defense-barrier">
              {''.join(defense_barrier_svg)}
            </g>
            <!-- Animated Attack Path Edges & Moving Laser Photons -->
            <g id="cr-attack-edges">
              {''.join(attack_lines_svg)}
              {''.join(attack_particles_svg)}
              {''.join(attack_impacts_svg)}
            </g>
            <!-- Interactive Nodes -->
            <g id="cr-nodes">
              {''.join(nodes_svg)}
            </g>
          </g>
        </svg>
        """

        full_html = f"""
        <!DOCTYPE html>
        <html>
        <head>
          <meta charset="utf-8">
          <style>
            @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700&family=JetBrains+Mono:wght@500;700&display=swap');
            
            * {{ box-sizing: border-box; margin: 0; padding: 0; }}
            body {{ background: transparent; overflow: hidden; }}

            #cyber-range-container {{
              position: relative;
              width: 100%;
              height: {height}px;
              background: #040c1a;
              border: 1px solid #1e3a5f;
              border-radius: 12px;
              overflow: hidden;
              box-shadow: 0 12px 36px rgba(0,0,0,0.65), inset 0 0 90px rgba(2, 18, 38, 0.9);
              font-family: 'Inter', sans-serif;
              user-select: none;
            }}

            .grid-bg {{
              position: absolute;
              inset: 0;
              pointer-events: none;
              background-image: 
                radial-gradient(circle at 50% 50%, rgba(14, 165, 233, 0.08) 0%, transparent 75%),
                linear-gradient(rgba(0, 180, 255, 0.06) 1px, transparent 1px),
                linear-gradient(90deg, rgba(0, 180, 255, 0.06) 1px, transparent 1px);
              background-size: 100% 100%, 36px 36px, 36px 36px;
            }}

            @keyframes attackPulse {{
              from {{ stroke-dashoffset: 44; }}
              to {{ stroke-dashoffset: 0; }}
            }}

            .attack-edge-anim {{
              animation: attackPulse 1.1s linear infinite;
              filter: drop-shadow(0 0 6px #ff2a4b);
            }}

            @keyframes auraPulse {{
              0%, 100% {{ transform: scale(1); opacity: 0.22; }}
              50% {{ transform: scale(1.06); opacity: 0.35; }}
            }}

            .aura-pulse {{
              transform-origin: center;
              animation: auraPulse 2.4s ease-in-out infinite;
            }}

            .cr-node {{
              transition: filter 0.2s ease;
            }}
            .cr-node:hover {{
              filter: brightness(1.25);
            }}

            .hud-btn {{
              width: 34px;
              height: 32px;
              background: rgba(15, 23, 42, 0.85);
              backdrop-filter: blur(8px);
              border: 1px solid #1e3a5f;
              color: #38bdf8;
              cursor: pointer;
              display: flex;
              align-items: center;
              justify-content: center;
              font-size: 17px;
              font-weight: 700;
              transition: all 0.15s ease;
            }}
            .hud-btn:hover {{
              background: #0284c7;
              color: #ffffff;
              box-shadow: 0 0 12px rgba(2, 132, 199, 0.6);
            }}

            .hud-pill-btn {{
              background: rgba(15, 23, 42, 0.88);
              border: none;
              color: #94a3b8;
              padding: 6px 12px;
              cursor: pointer;
              font-size: 0.72rem;
              font-weight: 700;
              letter-spacing: 0.4px;
              font-family: 'Inter', sans-serif;
              transition: all 0.15s ease;
              display: flex;
              align-items: center;
              gap: 4px;
            }}
            .hud-pill-btn:hover {{
              background: #0369a1;
              color: #ffffff;
              box-shadow: 0 0 8px rgba(56, 189, 248, 0.4);
            }}
            .hud-pill-btn.active {{
              background: #0284c7;
              color: #ffffff;
              box-shadow: 0 0 10px rgba(2, 132, 199, 0.6);
            }}

            #cr-tooltip {{
              position: absolute;
              display: none;
              z-index: 50;
              background: rgba(10, 19, 36, 0.94);
              backdrop-filter: blur(10px);
              border: 1px solid #0284c7;
              border-radius: 8px;
              padding: 10px 14px;
              box-shadow: 0 8px 24px rgba(0,0,0,0.7), 0 0 15px rgba(2, 132, 199, 0.25);
              pointer-events: none;
              min-width: 220px;
            }}
          </style>
        </head>
        <body>
          <div id="cyber-range-container">
            <div class="grid-bg"></div>

            <!-- Top-Left Status Pill -->
            <div style="position:absolute; top:14px; left:16px; z-index:20; display:flex; gap:8px; align-items:center;">
              <div style="background:rgba(10, 20, 38, 0.85); backdrop-filter:blur(8px); border:1px solid {status_border}; padding:5px 14px; border-radius:20px; font-size:0.75rem; font-family:'Inter',sans-serif; color:{status_color}; font-weight:700; display:flex; align-items:center; gap:8px; box-shadow:0 2px 10px rgba(0,0,0,0.5);">
                <span style="display:inline-block; width:8px; height:8px; border-radius:50%; background:{status_color}; box-shadow:0 0 8px {status_color};"></span>
                {status_text}
              </div>
            </div>

            <!-- Top-Right Graph Topology Glyph -->
            <div style="position:absolute; top:16px; right:18px; z-index:20; opacity:0.85;">
              <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#38bdf8" stroke-width="2">
                <circle cx="18" cy="5" r="3" fill="#38bdf8" fill-opacity="0.3"/>
                <circle cx="6" cy="12" r="3" fill="#38bdf8" fill-opacity="0.3"/>
                <circle cx="18" cy="19" r="3" fill="#38bdf8" fill-opacity="0.3"/>
                <line x1="8.59" y1="13.51" x2="15.42" y2="17.49"/>
                <line x1="15.41" y1="6.51" x2="8.59" y2="10.49"/>
              </svg>
            </div>

            <!-- Bottom-Left Floating Zoom & Pan Controls -->
            <div style="position:absolute; bottom:16px; left:16px; z-index:20; display:flex; flex-direction:column; gap:6px;">
              <div style="display:flex; flex-direction:column; background:rgba(15, 23, 42, 0.75); backdrop-filter:blur(8px); border:1px solid #1e3a5f; border-radius:6px; overflow:hidden;">
                <button id="cr-zoom-in" class="hud-btn" style="border-bottom:1px solid #1e3a5f;" title="Zoom In">+</button>
                <button id="cr-zoom-out" class="hud-btn" title="Zoom Out">−</button>
              </div>
              <button id="cr-zoom-fit" class="hud-btn" style="border-radius:6px;" title="Reset / Fit View">
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5">
                  <path d="M8 3H5a2 2 0 0 0-2 2v3m18 0V5a2 2 0 0 0-2-2h-3m0 18h3a2 2 0 0 0 2-2v-3M3 16v3a2 2 0 0 0 2 2h3"/>
                </svg>
              </button>
            </div>

            <!-- Cyber Simulation Playback HUD (Interactive Motion Controls) -->
            <div style="position:absolute; bottom:16px; right:16px; z-index:20; display:flex; align-items:center; gap:8px;">
              <span id="cr-sim-status-pill" style="font-size:0.75rem; color:#38bdf8; font-weight:600; padding:5px 12px; background:rgba(15,23,42,0.85); backdrop-filter:blur(8px); border:1px solid #1e3a5f; border-radius:6px; font-family:'JetBrains Mono',monospace;">
                ⚡ SIMULATION CONTROLS
              </span>
              <div style="display:flex; background:rgba(15, 23, 42, 0.85); backdrop-filter:blur(8px); border:1px solid #1e3a5f; border-radius:6px; overflow:hidden;">
                <button id="cr-sim-play" class="hud-pill-btn active" title="Play Attack Simulation">▶ PLAY</button>
                <button id="cr-sim-pause" class="hud-pill-btn" style="border-left:1px solid #1e3a5f; border-right:1px solid #1e3a5f;" title="Pause Attack Simulation">⏸ PAUSE</button>
                <button id="cr-sim-replay" class="hud-pill-btn" title="Replay From Infiltration Origin">⏮ RESTART</button>
              </div>
            </div>

            <!-- Dynamic Cyber Telemetry Tooltip -->
            <div id="cr-tooltip"></div>

            <!-- Main SVG Canvas -->
            {svg_content}
          </div>

          <script>
            let svg = document.getElementById('cr-svg');
            let g = document.getElementById('cr-canvas-group');
            let scale = 1.0;
            let pointX = 0;
            let pointY = 0;
            let isPanning = false;
            let startX = 0;
            let startY = 0;

            function updateTransform() {{
              g.setAttribute('transform', `translate(${{pointX}}, ${{pointY}}) scale(${{scale}})`);
            }}

            svg.addEventListener('mousedown', (e) => {{
              if (e.target.closest('.cr-node')) return;
              isPanning = true;
              startX = e.clientX - pointX;
              startY = e.clientY - pointY;
              svg.style.cursor = 'grabbing';
            }});

            window.addEventListener('mousemove', (e) => {{
              if (!isPanning) return;
              pointX = e.clientX - startX;
              pointY = e.clientY - startY;
              updateTransform();
            }});

            window.addEventListener('mouseup', () => {{
              isPanning = false;
              svg.style.cursor = 'grab';
            }});

            svg.addEventListener('wheel', (e) => {{
              e.preventDefault();
              let rect = svg.getBoundingClientRect();
              let xs = (e.clientX - rect.left - pointX) / scale;
              let ys = (e.clientY - rect.top - pointY) / scale;
              let delta = -e.deltaY;
              let factor = delta > 0 ? 1.15 : 0.85;
              let newScale = Math.min(Math.max(0.4, scale * factor), 3.0);
              pointX -= xs * (newScale - scale);
              pointY -= ys * (newScale - scale);
              scale = newScale;
              updateTransform();
            }}, {{ passive: false }});

            document.getElementById('cr-zoom-in').addEventListener('click', () => {{
              scale = Math.min(scale * 1.25, 3.0);
              updateTransform();
            }});

            document.getElementById('cr-zoom-out').addEventListener('click', () => {{
              scale = Math.max(scale * 0.8, 0.4);
              updateTransform();
            }});

            document.getElementById('cr-zoom-fit').addEventListener('click', () => {{
              scale = 1.0;
              pointX = 0;
              pointY = 0;
              updateTransform();
            }});

            // Simulation Playback Controller
            const btnPlay = document.getElementById('cr-sim-play');
            const btnPause = document.getElementById('cr-sim-pause');
            const btnReplay = document.getElementById('cr-sim-replay');
            const statusPill = document.getElementById('cr-sim-status-pill');

            if (btnPlay && btnPause && btnReplay) {{
              btnPlay.addEventListener('click', () => {{
                try {{ svg.unpauseAnimations(); }} catch (err) {{}}
                btnPlay.classList.add('active');
                btnPause.classList.remove('active');
                if (statusPill) statusPill.textContent = '⚡ EXPLOIT TRAVERSAL RUNNING';
              }});

              btnPause.addEventListener('click', () => {{
                try {{ svg.pauseAnimations(); }} catch (err) {{}}
                btnPause.classList.add('active');
                btnPlay.classList.remove('active');
                if (statusPill) statusPill.textContent = '⏸ SIMULATION PAUSED';
              }});

              btnReplay.addEventListener('click', () => {{
                try {{
                  svg.setCurrentTime(0);
                  svg.unpauseAnimations();
                }} catch (err) {{}}
                btnPlay.classList.add('active');
                btnPause.classList.remove('active');
                if (statusPill) statusPill.textContent = '⏮ RESTARTED FROM ENTRY';
              }});
            }}

            // Interactive Hover Tooltip
            const tooltip = document.getElementById('cr-tooltip');
            const container = document.getElementById('cyber-range-container');
            document.querySelectorAll('.cr-node').forEach(node => {{
              node.addEventListener('mouseenter', (e) => {{
                const host = node.dataset.host || '';
                const ip = node.dataset.ip || '';
                const type = node.dataset.type || '';
                const state = node.dataset.state || '';
                const risk = node.dataset.risk || '0';
                
                let stateBadge = '<span style="color:#38bdf8;">Network Host</span>';
                if (state === 'entry') stateBadge = '<span style="color:#facc15; font-weight:700;">Attacker Entry (Infiltration Origin)</span>';
                else if (state === 'target') stateBadge = '<span style="color:#f87171; font-weight:700;">High-Value Target Asset</span>';
                else if (state === 'compromised') stateBadge = '<span style="color:#ff3355; font-weight:700;">Compromised (Lateral Traversal)</span>';
                else if (state === 'blocked') stateBadge = '<span style="color:#ef4444; font-weight:700;">Segmented Subnet / Blocked</span>';

                tooltip.innerHTML = `
                  <div style="font-weight:700; color:#ffffff; font-size:13px; margin-bottom:4px; display:flex; justify-content:space-between; gap:12px;">
                    <span>${{host}}</span>
                    <span style="color:#38bdf8; font-family:'JetBrains Mono',monospace;">${{ip}}</span>
                  </div>
                  <div style="font-size:11px; color:#cbd5e1; line-height:1.6; border-top:1px solid #1e293b; padding-top:4px; margin-top:4px;">
                    <div><b>Role / Type:</b> ${{type}}</div>
                    <div><b>Node State:</b> ${{stateBadge}}</div>
                    <div><b>Risk Score:</b> <span style="color:#facc15; font-weight:700;">${{risk}}/100</span></div>
                  </div>
                `;
                tooltip.style.display = 'block';
              }});

              node.addEventListener('mousemove', (e) => {{
                const box = container.getBoundingClientRect();
                let left = e.clientX - box.left + 15;
                let top = e.clientY - box.top + 15;
                if (left + 230 > box.width) left = left - 240;
                if (top + 100 > box.height) top = top - 110;
                tooltip.style.left = left + 'px';
                tooltip.style.top = top + 'px';
              }});

              node.addEventListener('mouseleave', () => {{
                tooltip.style.display = 'none';
              }});
            }});
          </script>
        </body>
        </html>
        """
        return full_html


def _detect_icon_type(device_type: str, hostname: str) -> str:
    dt = (device_type or "").lower()
    hn = (hostname or "").lower()
    if "attacker" in hn or "kali" in hn:
        return "attacker"
    if "db" in hn or "database" in hn or "oracle" in hn or "sql" in hn or "db" in dt:
        return "database"
    if "workstation" in hn or "workstation" in dt or "pc" in hn or "finance" in hn:
        return "workstation"
    if "mail" in hn or "mail" in dt or "smtp" in hn:
        return "mail"
    if "file" in hn or "file" in dt or "storage" in hn or "iot" in hn:
        return "file"
    if "dc" in hn or "domain" in hn or "corp-dc" in hn:
        return "domain_controller"
    if "web" in hn or "http" in hn or "nginx" in hn or "apache" in hn:
        return "web_server"
    if "firewall" in hn or "pfsense" in hn:
        return "firewall"
    if "router" in dt or "gateway" in hn:
        return "router"
    return "server"


def _clean_display_label(hostname: str, device_type: str) -> str:
    hn = (hostname or "").split(".")[0]
    mapping = {
        "gateway-router": "Router Gateway",
        "user-workstation-01": "Workstation",
        "internal-webserver": "Web Server",
        "public-dmz-web": "Web Server",
        "isolated-db-server": "Database",
        "attacker-entry-pc": "Attacker",
        "metasploitable2": "Metasploitable Server",
        "finance-pc-04": "Workstation",
        "corp-dc-01": "Domain Controller",
        "app-gateway-01": "App Gateway",
        "oracle-master-db": "Database",
        "web-server-01": "Web Server",
        "db-primary-01": "Database",
        "iot-camera-01": "File / IoT Server"
    }
    return mapping.get(hn, hn.replace("-", " ").title())


def _render_vector_glyph(cx: float, cy: float, icon_type: str, color: str) -> str:
    if icon_type == "attacker":
        return f"""
        <g transform="translate({cx-15}, {cy-15}) scale(0.62)" fill="#ffffff">
          <path d="M 24 6 C 16 6 12 14 12 22 C 12 26 13 30 15 33 L 8 38 L 8 44 L 40 44 L 40 38 L 33 33 C 35 30 36 26 36 22 C 36 14 32 6 24 6 Z" fill="#ffffff" opacity="0.95"/>
          <path d="M 24 16 L 16 28 L 32 28 Z" fill="#18040a"/>
          <path d="M 19 24 L 29 24" stroke="#ff2a4b" stroke-width="2.5" stroke-linecap="round"/>
        </g>
        """
    elif icon_type == "database":
        return f"""
        <g transform="translate({cx-14}, {cy-14}) scale(0.58)">
          <ellipse cx="24" cy="10" rx="17" ry="6.5" fill="#00f0a0"/>
          <path d="M 7 10 A 17 6.5 0 0 0 41 10 L 41 21 A 17 6.5 0 0 1 7 21 Z" fill="#00b878"/>
          <path d="M 7 21 A 17 6.5 0 0 0 41 21 L 41 32 A 17 6.5 0 0 1 7 32 Z" fill="#009960"/>
          <path d="M 7 32 A 17 6.5 0 0 0 41 32 L 41 40 A 17 6.5 0 0 1 7 40 Z" fill="#007748"/>
          <ellipse cx="24" cy="21" rx="17" ry="6.5" fill="none" stroke="#00f0a0" stroke-width="1.8"/>
          <ellipse cx="24" cy="32" rx="17" ry="6.5" fill="none" stroke="#00f0a0" stroke-width="1.8"/>
        </g>
        """
    elif icon_type == "workstation":
        return f"""
        <g transform="translate({cx-16}, {cy-14}) scale(0.68)">
          <rect x="7" y="6" width="34" height="22" rx="2.5" fill="#0b172a" stroke="#00d4ff" stroke-width="2.2"/>
          <rect x="10" y="9" width="28" height="16" rx="1" fill="#051c33"/>
          <line x1="14" y1="13" x2="22" y2="13" stroke="#00e5ff" stroke-width="1.8" stroke-linecap="round"/>
          <line x1="14" y1="17" x2="30" y2="17" stroke="#38bdf8" stroke-width="1.8" stroke-linecap="round"/>
          <line x1="14" y1="21" x2="25" y2="21" stroke="#34d399" stroke-width="1.8" stroke-linecap="round"/>
          <polygon points="3,34 45,34 41,28 7,28" fill="#1e293b" stroke="#00d4ff" stroke-width="1.8"/>
          <line x1="20" y1="31" x2="28" y2="31" stroke="#38bdf8" stroke-width="1.8"/>
        </g>
        """
    elif icon_type in ("web_server", "domain_controller", "file", "mail", "server"):
        return f"""
        <g transform="translate({cx-15}, {cy-15}) scale(0.62)">
          <polygon points="24,6 42,16 24,26 6,16" fill="#00d4ff" opacity="0.85"/>
          <polygon points="6,16 24,26 24,42 6,32" fill="#0284c7"/>
          <polygon points="42,16 24,26 24,42 42,32" fill="#0369a1"/>
          <line x1="6" y1="24" x2="24" y2="34" stroke="#00e5ff" stroke-width="1.5"/>
          <line x1="42" y1="24" x2="24" y2="34" stroke="#00e5ff" stroke-width="1.5"/>
          <circle cx="12" cy="21" r="1.8" fill="#ffffff"/>
          <circle cx="17" cy="23.5" r="1.8" fill="#00ffaa"/>
          <circle cx="12" cy="29" r="1.8" fill="#ffffff"/>
          <circle cx="17" cy="31.5" r="1.8" fill="#00ffaa"/>
        </g>
        """
    elif icon_type == "firewall":
        return f"""
        <g transform="translate({cx-14}, {cy-14}) scale(0.58)">
          <path d="M 24 5 L 41 11 L 41 27 C 41 37 24 45 24 45 C 24 45 7 37 7 27 L 7 11 Z" fill="#b91c1c" stroke="#f87171" stroke-width="2"/>
          <line x1="14" y1="18" x2="34" y2="18" stroke="#fca5a5" stroke-width="2"/>
          <line x1="14" y1="27" x2="34" y2="27" stroke="#fca5a5" stroke-width="2"/>
          <line x1="24" y1="9" x2="24" y2="18" stroke="#fca5a5" stroke-width="2"/>
          <line x1="18" y1="18" x2="18" y2="27" stroke="#fca5a5" stroke-width="2"/>
          <line x1="30" y1="18" x2="30" y2="27" stroke="#fca5a5" stroke-width="2"/>
        </g>
        """
    else:
        return f"""
        <g transform="translate({cx-14}, {cy-14}) scale(0.58)">
          <ellipse cx="24" cy="24" rx="18" ry="9" fill="#0369a1" stroke="#38bdf8" stroke-width="2"/>
          <path d="M 11 24 L 19 20 M 11 24 L 19 28" stroke="#ffffff" stroke-width="2" stroke-linecap="round"/>
          <path d="M 37 24 L 29 20 M 37 24 L 29 28" stroke="#ffffff" stroke-width="2" stroke-linecap="round"/>
          <line x1="11" y1="24" x2="37" y2="24" stroke="#ffffff" stroke-width="2.5"/>
        </g>
        """


def build_twin_cyber_range_html(
    twin_state: dict,
    eval_result: dict | None = None,
    entry_node: str | None = None,
    target_node: str | None = None,
    height: int = 540
) -> str:
    """
    Public helper — builds and returns the interactive Cyber-Range HTML matching the reference UI.
    """
    viz = DigitalTwinNetworkViz(
        twin_state=twin_state,
        eval_result=eval_result,
        entry_node=entry_node,
        target_node=target_node
    )
    return viz.render_cyber_range_html(height=height)


def build_twin_network_figure(
    twin_state: dict,
    eval_result: dict | None = None,
    entry_node: str | None = None,
    target_node: str | None = None
) -> go.Figure:
    """
    Public helper — builds and returns the DigitalTwin network Plotly figure.

    Parameters
    ----------
    twin_state   : full digital twin state from engine.get_digital_twin_state()
    eval_result  : QAttackAgent.evaluate_agent() output, or None
    entry_node   : "asset:XXXX" string
    target_node  : "asset:XXXX" string
    """
    viz = DigitalTwinNetworkViz(
        twin_state=twin_state,
        eval_result=eval_result,
        entry_node=entry_node,
        target_node=target_node
    )
    return viz.build_figure()
