"""
CyberTwinAI Topology Protection Module.
Redacts raw IP addresses, MAC addresses, and detailed network graph topology
for restricted roles (VIEWER), exposing summarized security metrics.
"""

import copy

class TopologyProtector:
    """
    Filters raw Digital Twin topology data according to user role.
    Prevents low-privilege users (VIEWER) from viewing sensitive network graphs.
    """

    @classmethod
    def get_role_view(cls, twin_state, role="VIEWER"):
        """
        Returns filtered/redacted view of Digital Twin state based on role.
        """
        role_upper = str(role).upper()

        if role_upper in ["ADMIN", "ANALYST"]:
            return twin_state  # Full view authorized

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
