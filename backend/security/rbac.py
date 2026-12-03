"""
CyberTwinAI Role-Based Access Control (RBAC) Module.
Enforces the principle of least privilege across ADMIN, ANALYST, and VIEWER roles.
Provides centralized authorization checks, role metadata, page accessibility rules,
and permission enforcement across both backend operations and Streamlit UI controls.
"""

class PermissionDeniedError(Exception):
    """Raised when a user role attempts an unauthorized action."""
    pass


class RBACManager:
    """
    Centralized Role-Based Access Control Manager.
    Defines role capabilities, permission matrices, and backend authorization rules.

    Roles:
    - ADMIN: Complete system authority. Manages scans, topologies, encryption keys,
             scenarios, models, what-if defenses, and audit diagnostics.
    - ANALYST: Threat investigation and simulation authority. Can inspect graphs,
               analyze attack paths, train Q-learning agents, and simulate what-if defenses.
               Cannot alter global security configs, import scans, or change scenarios.
    - VIEWER: Strictly read-only access to high-level dashboards, sanitized asset
              summaries, risk ratings, and reports. All state-changing operations,
              simulations, and graph/path inspections are restricted.
    """

    ROLES = ["ADMIN", "ANALYST", "VIEWER"]

    PERMISSIONS = {
        # Data & Topology Management
        "IMPORT_SCAN": ["ADMIN"],
        "LOAD_SCENARIO": ["ADMIN"],
        "LOAD_DEMO_DATA": ["ADMIN"],
        "SIMULATE_DEMO_EVENT": ["ADMIN"],
        "RESET_STATE": ["ADMIN"],
        
        # Security & Cryptography
        "MODIFY_SECURITY_CONFIG": ["ADMIN"],
        "DECRYPT_SECRETS": ["ADMIN"],
        "DEANONYMIZE_IDENTITY": ["ADMIN"],
        "VIEW_AUDIT_LOGS": ["ADMIN"],
        "VIEW_RAW_TOPOLOGY": ["ADMIN", "ANALYST"],

        # Investigation & AI Simulation
        "RUN_SIMULATION": ["ADMIN", "ANALYST"],
        "RUN_WHAT_IF": ["ADMIN", "ANALYST"],
        "SAVE_LOAD_MODEL": ["ADMIN", "ANALYST"],
        "VIEW_ATTACK_PATHS": ["ADMIN", "ANALYST"],
        "VIEW_KNOWLEDGE_GRAPH": ["ADMIN", "ANALYST"],
        "VIEW_DEFENSIVE_ENGINE": ["ADMIN", "ANALYST"],

        # Read-Only Dashboards & Reporting
        "VIEW_OVERVIEW": ["ADMIN", "ANALYST", "VIEWER"],
        "VIEW_ASSETS": ["ADMIN", "ANALYST", "VIEWER"],
        "VIEW_VULNERABILITIES": ["ADMIN", "ANALYST", "VIEWER"],
        "VIEW_SUMMARIZED_RISK": ["ADMIN", "ANALYST", "VIEWER"],
        "VIEW_RISK": ["ADMIN", "ANALYST", "VIEWER"],
        "VIEW_RECOMMENDATIONS": ["ADMIN", "ANALYST", "VIEWER"],
        "VIEW_SIMULATION_RESULTS": ["ADMIN", "ANALYST", "VIEWER"],
        "VIEW_REPORTS": ["ADMIN", "ANALYST", "VIEWER"],
        "VIEW_MONITORING": ["ADMIN", "ANALYST", "VIEWER"],
        "VIEW_CHANGES_ALERTS": ["ADMIN", "ANALYST", "VIEWER"],
        "VIEW_ACCESS_CONTROL": ["ADMIN", "ANALYST", "VIEWER"]
    }

    ROLE_METADATA = {
        "ADMIN": {
            "title": "System Administrator & Security Architect",
            "badge": "👑 ADMIN",
            "color": "#ef4444",
            "description": "Full administrative control. Can import scan data, configure encryption, load scenarios, trigger simulated events, manage models, and view security audit trails.",
            "capabilities": [
                "Import and replace network scan data (Nmap XML)",
                "Load and switch topology scenario presets",
                "Manage cryptographic storage and master encryption keys",
                "Execute AI attack simulations and train Q-learning models",
                "Perform What-If defensive counterfactual interventions",
                "View unredacted IP/MAC topology and security audit logs"
            ],
            "restrictions": [
                "Actions are permanently logged to append-only audit trail"
            ]
        },
        "ANALYST": {
            "title": "SOC Security Analyst & Threat Researcher",
            "badge": "🔬 ANALYST",
            "color": "#38bdf8",
            "description": "Investigative and simulation access. Can analyze assets, vulnerabilities, knowledge graphs, and attack paths, run local AI simulations, and evaluate What-If remediations.",
            "capabilities": [
                "View full asset inventories, vulnerabilities, and risk scoring",
                "Explore interactive knowledge graph and multi-hop attack paths",
                "Run local abstract AI attack simulations and train Q-learning agents",
                "Execute counterfactual What-If defensive remediations",
                "Generate and download security assessment reports"
            ],
            "restrictions": [
                "Cannot import or overwrite network scan datasets",
                "Cannot switch underlying scenario topology presets",
                "Cannot modify cryptographic configuration or master keys",
                "Cannot view security audit logs or internal encryption secrets"
            ]
        },
        "VIEWER": {
            "title": "Executive & Compliance Auditor",
            "badge": "👁️ VIEWER",
            "color": "#a855f7",
            "description": "Read-only access to approved dashboards, asset summaries, and high-level risk reports. Sensitive IP/MAC details are sanitized, and all state-changing actions are blocked.",
            "capabilities": [
                "View overview dashboard KPIs and risk distributions",
                "View sanitized asset inventory (redacted IPs/MACs)",
                "Review confirmed vulnerability findings and remediation guidance",
                "Inspect pre-computed simulation trajectories without executing runs",
                "Download executive security assessment reports"
            ],
            "restrictions": [
                "Cannot import or upload scan data",
                "Cannot run or retrain AI attack simulations",
                "Cannot execute What-If defense interventions",
                "Cannot view raw network graphs or lateral attack paths",
                "Cannot modify application state or configuration",
                "Cannot access cryptographic controls or security audit logs"
            ]
        }
    }

    PAGE_PERMISSIONS = {
        "OVERVIEW": "VIEW_OVERVIEW",
        "ACCESS CONTROL & RBAC": "VIEW_ACCESS_CONTROL",
        "ASSETS": "VIEW_ASSETS",
        "VULNERABILITIES": "VIEW_VULNERABILITIES",
        "RISK": "VIEW_RISK",
        "CYBER TWIN": "VIEW_ASSETS",
        "KNOWLEDGE GRAPH": "VIEW_KNOWLEDGE_GRAPH",
        "AI ATTACK SIMULATION": "VIEW_SIMULATION_RESULTS",
        "ATTACK PATHS": "VIEW_ATTACK_PATHS",
        "DEFENSIVE ENGINE": "VIEW_DEFENSIVE_ENGINE",
        "WHAT-IF ANALYSIS": "RUN_WHAT_IF",
        "AI TRAINING": "RUN_SIMULATION",
        "MONITORING": "VIEW_MONITORING",
        "CHANGES & ALERTS": "VIEW_CHANGES_ALERTS",
        "RECOMMENDATIONS": "VIEW_RECOMMENDATIONS",
        "REPORTS": "VIEW_REPORTS",
        "SECURITY & TRUST LAYER": "MODIFY_SECURITY_CONFIG"
    }

    @classmethod
    def is_authorized(cls, role, action):
        """Returns True if the specified role is authorized to perform action."""
        role_upper = str(role).upper()
        allowed_roles = cls.PERMISSIONS.get(action, ["ADMIN"])
        return role_upper in allowed_roles

    @classmethod
    def check_permission(cls, role, action):
        """
        Enforces authorization policy for an action.
        Logs violations and raises PermissionDeniedError if specified role is unauthorized.
        """
        role_upper = str(role).upper()
        if not cls.is_authorized(role_upper, action):
            try:
                from backend.security.audit import AuditLogger
                AuditLogger.log_event(
                    role_upper,
                    f"UNAUTHORIZED_{action}",
                    "DENIED",
                    0,
                    f"Access Denied: Role '{role_upper}' attempted protected action '{action}'"
                )
            except Exception:
                pass
            raise PermissionDeniedError(
                f"Permission Denied: Role '{role_upper}' is not authorized to execute action '{action}'."
            )
        return True

    @classmethod
    def require_permission(cls, role, action):
        """Alias for check_permission to provide standard authorization function naming."""
        return cls.check_permission(role, action)

    @classmethod
    def get_allowed_pages(cls, role):
        """Returns the list of navigable page titles for the specified role."""
        role_upper = str(role).upper()
        allowed = []
        for page_name, perm in cls.PAGE_PERMISSIONS.items():
            if cls.is_authorized(role_upper, perm):
                allowed.append(page_name)
        return allowed

    @classmethod
    def get_role_metadata(cls, role):
        """Returns descriptive dictionary of role properties, badges, and scope."""
        role_upper = str(role).upper()
        return cls.ROLE_METADATA.get(role_upper, cls.ROLE_METADATA["VIEWER"])

    @classmethod
    def get_permission_matrix(cls):
        """
        Returns a tabular representation of permissions across all roles
        for presentation in the UI and documentation.
        """
        matrix = []
        descriptions = {
            "IMPORT_SCAN": "Import / Replace Nmap XML scan data",
            "LOAD_SCENARIO": "Switch network topology scenario presets",
            "LOAD_DEMO_DATA": "Reset/switch to demo baseline dataset",
            "SIMULATE_DEMO_EVENT": "Inject synthetic state-change anomaly event",
            "RESET_STATE": "Reset twin state and simulation history",
            "MODIFY_SECURITY_CONFIG": "Manage encryption keys and cryptographic settings",
            "DECRYPT_SECRETS": "Decrypt state snapshots and view raw secrets",
            "DEANONYMIZE_IDENTITY": "Reveal unmasked enterprise hostnames and MACs",
            "VIEW_AUDIT_LOGS": "Inspect append-only security audit trail",
            "VIEW_RAW_TOPOLOGY": "Inspect unredacted layer-2/layer-3 IP/MAC topology",
            "RUN_SIMULATION": "Execute Q-learning attack simulation runs",
            "RUN_WHAT_IF": "Execute counterfactual What-If defensive simulations",
            "SAVE_LOAD_MODEL": "Save or load learned Q-table JSON models",
            "VIEW_ATTACK_PATHS": "Inspect multi-hop lateral attack traversal paths",
            "VIEW_KNOWLEDGE_GRAPH": "Inspect interactive network knowledge graph",
            "VIEW_DEFENSIVE_ENGINE": "Inspect automated defensive mitigation rankings",
            "VIEW_OVERVIEW": "View executive SOC overview dashboard & KPIs",
            "VIEW_ASSETS": "View asset inventory (VIEWER receives redacted IPs)",
            "VIEW_VULNERABILITIES": "Inspect cataloged CVE findings and evidence",
            "VIEW_SUMMARIZED_RISK": "Inspect risk scoring formulas and distributions",
            "VIEW_RECOMMENDATIONS": "View evidence-based remediation recommendations",
            "VIEW_SIMULATION_RESULTS": "Inspect existing attack trajectories & benchmarks",
            "VIEW_REPORTS": "Generate and download security assessment reports",
            "VIEW_MONITORING": "View snapshot version history and delta monitoring",
            "VIEW_CHANGES_ALERTS": "Inspect state changes and security alerts",
            "VIEW_ACCESS_CONTROL": "View RBAC permissions matrix and role diagnostics"
        }

        for action, allowed_roles in cls.PERMISSIONS.items():
            matrix.append({
                "Action": action,
                "Description": descriptions.get(action, action),
                "ADMIN": "ALLOW ✓" if "ADMIN" in allowed_roles else "DENY ❌",
                "ANALYST": "ALLOW ✓" if "ANALYST" in allowed_roles else "DENY ❌",
                "VIEWER": "ALLOW ✓" if "VIEWER" in allowed_roles else "DENY ❌"
            })
        return matrix
