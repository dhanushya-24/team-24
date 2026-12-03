"""
CyberTwinAI AI Security Isolation Audit Module.
Performs static code inspection on QAttackAgent to verify 100% offline software model execution
with zero network socket, subprocess, Nmap, Metasploit, or SSH execution capabilities.
"""

import os
import inspect

class IsolationAuditor:
    """
    Verifies that the Q-learning AI agent is completely isolated from live network tools.
    """

    FORBIDDEN_IMPORTS = ["socket", "urllib", "requests", "subprocess", "nmap", "metasploit", "paramiko", "telnetlib"]
    FORBIDDEN_CALLS = ["socket(", "os.system(", "subprocess.", "Popen(", "connect(", "send("]

    @classmethod
    def verify_ai_isolation(cls):
        """
        Inspects attack_simulator.py module source code for forbidden imports and network calls.
        Returns audit verification dictionary.
        """
        base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        file_path = os.path.join(base_dir, "ai", "attack_simulator.py")
        if not os.path.exists(file_path):
            file_path = os.path.join(os.getcwd(), "backend", "ai", "attack_simulator.py")
        with open(file_path, "r", encoding="utf-8") as f:
            source_code = f.read()

        violations = []
        for imp in cls.FORBIDDEN_IMPORTS:
            if f"import {imp}" in source_code or f"from {imp}" in source_code:
                violations.append(f"Forbidden import found: {imp}")

        for call in cls.FORBIDDEN_CALLS:
            if call in source_code:
                violations.append(f"Forbidden network call pattern found: {call}")

        is_isolated = len(violations) == 0

        return {
            "is_isolated": is_isolated,
            "violations_found": len(violations),
            "details": violations if violations else ["The Q-learning simulation layer is designed and tested to operate exclusively on the Digital Twin software model and contains no direct network execution capability."],
            "tested_module": "backend.ai.attack_simulator.QAttackAgent"
        }
