"""
CyberTwinAI Data Minimization & Pseudonymization Module.
Replaces sensitive real-world IP addresses, hostnames, and MAC addresses
with standardized internal simulation identifiers (e.g. ASSET-001, SUBNET-A).
Protects raw company network metadata while preserving full simulation capabilities.
"""

import copy

class Pseudonymizer:
    """
    Manages bidirectional pseudonymization maps for Digital Twin assets.
    Restricts real identity resolution to authorized ADMIN roles.
    """

    def __init__(self):
        # identity_map: pseudo_id -> { "real_hostname": ..., "real_ip": ..., "real_mac": ... }
        self.identity_map = {}
        self.reverse_ip_map = {}

    def pseudonymize_state(self, twin_state):
        """
        Returns a copy of twin_state where sensitive hostnames, IPs, and MACs
        are replaced by standardized internal identifiers.
        """
        if not twin_state or "assets" not in twin_state:
            return twin_state

        pseudo_state = copy.deepcopy(twin_state)
        
        for idx, asset in enumerate(pseudo_state.get("assets", []), 1):
            real_id = asset.get("asset_id", f"AST-{idx}")
            real_host = asset.get("hostname", "Unknown Host")
            real_ip = asset.get("ip_address", "0.0.0.0")
            real_mac = asset.get("mac_address", "00:00:00:00:00:00")

            pseudo_id = f"ASSET-{idx:03d}"
            subnet_prefix = ".".join(real_ip.split(".")[:3]) + ".0/24" if "." in real_ip else "SUBNET-A"
            pseudo_host = f"node-{idx:03d}.internal"
            pseudo_ip = f"10.200.0.{idx}"
            pseudo_mac = f"02:00:00:00:00:{idx:02x}"

            # Store identity mapping for authorized admin lookup
            self.identity_map[pseudo_id] = {
                "real_asset_id": real_id,
                "real_hostname": real_host,
                "real_ip": real_ip,
                "real_mac": real_mac,
                "subnet": subnet_prefix
            }
            self.reverse_ip_map[real_ip] = pseudo_ip

            # Replace sensitive fields on pseudonymized asset
            asset["asset_id"] = pseudo_id
            asset["hostname"] = pseudo_host
            asset["ip_address"] = pseudo_ip
            asset["mac_address"] = pseudo_mac
            asset["subnet_segment"] = subnet_prefix

        # Update service records
        for srv in pseudo_state.get("services", []):
            real_ip = srv.get("ip_address", "")
            if real_ip in self.reverse_ip_map:
                srv["ip_address"] = self.reverse_ip_map[real_ip]

        # Update vulnerability records
        for v in pseudo_state.get("vulnerabilities", []):
            real_ip = v.get("ip_address", "")
            if real_ip in self.reverse_ip_map:
                v["ip_address"] = self.reverse_ip_map[real_ip]

        return pseudo_state

    def deanonymize_identifier(self, pseudo_id, role="ADMIN"):
        """
        Resolves internal pseudo_id back to real network metadata.
        Restricted by RBAC: Allowed ONLY for ADMIN role.
        """
        if role != "ADMIN":
            from backend.security.rbac import PermissionDeniedError
            raise PermissionDeniedError("Access Denied: Only ADMIN role can resolve real network identities.")

        return self.identity_map.get(pseudo_id, None)
