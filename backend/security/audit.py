"""
CyberTwinAI Security Audit Logging Module.
Provides append-only structured audit trail for security-critical actions.
Ensures zero exposure of passwords, encryption keys, or sensitive raw tokens in log entries.
"""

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

    # Sensitive patterns to sanitize automatically
    SENSITIVE_PATTERNS = [
        r"(key=)[^\s&,]+",
        r"(password=)[^\s&,]+",
        r"(secret=)[^\s&,]+",
        r"(token=)[^\s&,]+"
    ]

    @classmethod
    def sanitize_text(cls, text):
        """Sanitizes text by stripping out passwords, encryption keys, and tokens."""
        if not isinstance(text, str):
            text = str(text)
        for pattern in cls.SENSITIVE_PATTERNS:
            text = re.sub(pattern, r"\1[REDACTED_SECRET]", text, flags=re.IGNORECASE)
        return text

    @classmethod
    def log_event(cls, role, action, status="SUCCESS", twin_version=1, details=""):
        """
        Appends a structured, sanitized audit log entry.
        """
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
            print(f"Error writing audit log entry: {e}")

        return log_entry

    @classmethod
    def get_audit_logs(cls, role="ADMIN"):
        """
        Retrieves all historical audit log entries.
        Restricted: Only accessible by ADMIN role.
        """
        if str(role).upper() != "ADMIN":
            from backend.security.rbac import PermissionDeniedError
            raise PermissionDeniedError("Access Denied: Only ADMIN role can view audit logs.")

        if not os.path.exists(cls.LOG_FILEPATH):
            return []

        logs = []
        try:
            with open(cls.LOG_FILEPATH, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line:
                        logs.append(json.loads(line))
        except Exception as e:
            print(f"Error reading audit log: {e}")

        return logs
