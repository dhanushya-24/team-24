"""
CyberTwinAI Threat Model & Defense Matrix.
Documents threats, impact assessments, and implemented technical mitigations
for the Cybersecurity Digital Twin Trust Layer.
"""

class ThreatModel:
    """
    Threat Model Matrix defining identified security threats and implemented countermeasures.
    """

    MATRIX = [
        {
            "id": "THREAT-01",
            "threat": "Digital Twin Theft / Storage Interception",
            "impact": "Attacker steals raw JSON snapshot and learns sensitive enterprise network layout, IP schema, and vulnerabilities.",
            "mitigation": "Authenticated Encryption (AES-256-GCM / PBKDF2)",
            "status": "IMPLEMENTED",
            "description": "All persistent twin snapshots are encrypted using AES-GCM prior to storage."
        },
        {
            "id": "THREAT-02",
            "threat": "Digital Twin Data Modification / Tampering",
            "impact": "Attacker modifies twin files to trick the AI into generating incorrect attack path and defensive recommendations.",
            "mitigation": "AES-GCM Tag & HMAC-SHA256 Integrity Verification",
            "status": "IMPLEMENTED",
            "description": "Payloads contain cryptographic authentication tags. Modified twin data fails integrity check explicitly."
        },
        {
            "id": "THREAT-03",
            "threat": "Unauthorized User Access / Privilege Escalation",
            "impact": "Low-privilege user accesses raw internal IP topology or alters security configuration.",
            "mitigation": "Role-Based Access Control (RBAC) & Data Minimization",
            "status": "IMPLEMENTED",
            "description": "Strict RBAC (ADMIN, ANALYST, VIEWER) restricts raw IP resolution and security management."
        },
        {
            "id": "THREAT-04",
            "threat": "Compromised AI Simulation Process",
            "impact": "Attacker hijacks RL simulation process to launch live exploit packets against real network targets.",
            "mitigation": "Pure Software Model Isolation & Zero Network Capability",
            "status": "IMPLEMENTED",
            "description": "Q-learning agent operates strictly on NetworkX graph structures without socket or OS execution imports."
        }
    ]

    @classmethod
    def get_matrix(cls):
        """Returns the threat model matrix."""
        return cls.MATRIX
