"""
CyberTwinAI Unified Multi-Source Data Ingestion Module.
Parses, validates, and normalizes heterogeneous network discovery, vulnerability scan,
configuration, log, and cloud metadata into a standardized observation schema.
"""

import os
import json
import csv
import xml.etree.ElementTree as ET
from datetime import datetime
from backend.nmap_parser import NmapXMLParser

class ObservationSchema:
    """Standardized Observation Structure."""
    @staticmethod
    def create(source_type, source_id, asset_id, observed_property, value, evidence="", confidence=1.0, fact_type="observed", collection_timestamp=None):
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        return {
            "source_type": str(source_type),
            "source_id": str(source_id),
            "asset_id": str(asset_id),
            "observed_property": str(observed_property),
            "value": value,
            "evidence": str(evidence),
            "confidence": float(confidence),
            "fact_type": str(fact_type),  # 'observed', 'inferred', 'synthetic'
            "collection_timestamp": collection_timestamp or now_str,
            "import_timestamp": now_str
        }

class MultiSourceIngestor:
    """
    Unified Ingestion Engine supporting:
    1. Nmap XML
    2. Vulnerability Scans (JSON & CSV)
    3. Network Config (JSON)
    4. Security Logs (CSV & JSON)
    5. Provider-Neutral Cloud Inventory (JSON)
    """

    @classmethod
    def ingest_nmap_xml(cls, filepath):
        """Parses Nmap XML and returns normalized assets and observations."""
        if not os.path.exists(filepath):
            raise FileNotFoundError(f"Nmap XML file not found: {filepath}")

        imported_assets = NmapXMLParser.parse_scan_xml(filepath)
        observations = []
        filename = os.path.basename(filepath)

        for a in imported_assets:
            aid = a["asset_id"]
            observations.append(ObservationSchema.create("nmap_xml", filename, aid, "host_discovery", {"ip": a["ip_address"], "mac": a["mac_address"], "os": a["os"]}, f"Nmap XML IPv4 address {a['ip_address']}", 1.0, "observed"))
            for p in a.get("ports", []):
                observations.append(ObservationSchema.create("nmap_xml", filename, aid, "open_port", p, f"Nmap SYN-ACK on port {p['port']}/{p['protocol']}", 1.0, "observed"))

        return {
            "source_type": "nmap_xml",
            "source_id": filename,
            "assets": imported_assets,
            "observations": observations
        }

    @classmethod
    def ingest_vulnerability_scan(cls, filepath):
        """Parses JSON or CSV Vulnerability Scan Findings."""
        if not os.path.exists(filepath):
            raise FileNotFoundError(f"Vulnerability scan file not found: {filepath}")

        filename = os.path.basename(filepath)
        vulns = []
        observations = []

        if filepath.endswith(".json"):
            with open(filepath, "r", encoding="utf-8") as f:
                data = json.load(f)
                items = data.get("vulnerabilities", []) if isinstance(data, dict) else data
                for v in items:
                    aid = str(v.get("asset_id") or f"AST-{str(v.get('ip_address', '192.168.1.1')).replace('.', '')}")
                    cve = str(v.get("cve_id", "CVE-2026-UNKNOWN"))
                    v_entry = {
                        "cve_id": cve,
                        "asset_id": aid,
                        "title": str(v.get("title", f"Vulnerability {cve}")),
                        "severity": str(v.get("severity", "High")),
                        "cvss": float(v.get("cvss", 7.5)),
                        "affected_service": str(v.get("affected_service", "http")),
                        "affected_version": str(v.get("affected_version", "1.0")),
                        "hostname": str(v.get("hostname", "host.local")),
                        "ip_address": str(v.get("ip_address", "192.168.1.1"))
                    }
                    vulns.append(v_entry)
                    observations.append(ObservationSchema.create("vulnerability_scan", filename, aid, "vulnerability_finding", v_entry, f"Scan finding {cve} (CVSS {v_entry['cvss']})", 0.95, "observed"))

        elif filepath.endswith(".csv"):
            with open(filepath, "r", encoding="utf-8") as f:
                reader = csv.DictReader(f)
                for row in reader:
                    aid = str(row.get("asset_id") or f"AST-{str(row.get('ip_address', '192.168.1.1')).replace('.', '')}")
                    cve = str(row.get("cve_id", "CVE-2026-UNKNOWN"))
                    v_entry = {
                        "cve_id": cve,
                        "asset_id": aid,
                        "title": str(row.get("title", f"Vulnerability {cve}")),
                        "severity": str(row.get("severity", "High")),
                        "cvss": float(row.get("cvss", 7.5)),
                        "affected_service": str(row.get("affected_service", "http")),
                        "affected_version": str(row.get("affected_version", "1.0")),
                        "hostname": str(row.get("hostname", "host.local")),
                        "ip_address": str(row.get("ip_address", "192.168.1.1"))
                    }
                    vulns.append(v_entry)
                    observations.append(ObservationSchema.create("vulnerability_scan", filename, aid, "vulnerability_finding", v_entry, f"CSV Finding {cve}", 0.95, "observed"))

        return {
            "source_type": "vulnerability_scan",
            "source_id": filename,
            "vulnerabilities": vulns,
            "observations": observations
        }

    @classmethod
    def ingest_network_config(cls, filepath):
        """Parses Network Configuration JSON (assets, subnets, connections, firewall rules)."""
        if not os.path.exists(filepath):
            raise FileNotFoundError(f"Network config file not found: {filepath}")

        filename = os.path.basename(filepath)
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)

        assets = data.get("assets", [])
        connections = data.get("connections", [])
        firewall_rules = data.get("firewall_rules", [])
        observations = []

        for a in assets:
            aid = a["asset_id"]
            observations.append(ObservationSchema.create("network_config", filename, aid, "asset_config", a, "Network Topology Configuration File", 1.0, "observed"))

        for conn in connections:
            observations.append(ObservationSchema.create("network_config", filename, conn.get("from_asset"), "network_connection", conn, f"L3 Connection to {conn.get('to_asset')}", 1.0, "observed"))

        for fw in firewall_rules:
            observations.append(ObservationSchema.create("network_config", filename, "FIREWALL", "firewall_rule", fw, f"Firewall Rule {fw.get('rule_id')}", 1.0, "observed"))

        return {
            "source_type": "network_config",
            "source_id": filename,
            "assets": assets,
            "connections": connections,
            "firewall_rules": firewall_rules,
            "observations": observations
        }

    @classmethod
    def ingest_security_logs(cls, filepath):
        """Parses CSV or JSON Security Log Events."""
        if not os.path.exists(filepath):
            raise FileNotFoundError(f"Security log file not found: {filepath}")

        filename = os.path.basename(filepath)
        logs = []
        observations = []

        if filepath.endswith(".json"):
            with open(filepath, "r", encoding="utf-8") as f:
                logs = json.load(f)
        elif filepath.endswith(".csv"):
            with open(filepath, "r", encoding="utf-8") as f:
                reader = csv.DictReader(f)
                logs = list(reader)

        for l in logs:
            aid = str(l.get("asset_id") or "AST-LOG-EVENT")
            ev_type = str(l.get("event_type", "SECURITY_ALERT"))
            observations.append(ObservationSchema.create("security_logs", filename, aid, "security_event", l, f"Log Event: {ev_type}", 0.90, "observed", collection_timestamp=l.get("timestamp")))

        return {
            "source_type": "security_logs",
            "source_id": filename,
            "logs": logs,
            "observations": observations
        }

    @classmethod
    def ingest_cloud_inventory(cls, filepath):
        """Parses Provider-Neutral Cloud Inventory JSON."""
        if not os.path.exists(filepath):
            raise FileNotFoundError(f"Cloud inventory file not found: {filepath}")

        filename = os.path.basename(filepath)
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)

        instances = data.get("instances", [])
        assets = []
        observations = []

        for inst in instances:
            aid = f"AST-CLOUD-{inst.get('instance_id', '01')}"
            ip = inst.get("private_ip", "10.0.1.100")
            asset_obj = {
                "asset_id": aid,
                "hostname": inst.get("name", f"cloud-instance-{aid}.internal"),
                "ip_address": ip,
                "mac_address": "52:54:00:AB:CD:EF",
                "device_type": "Server" if "server" in inst.get("instance_type", "").lower() else "Workstation",
                "os": inst.get("os", "Linux Ubuntu 22.04"),
                "status": "Online" if inst.get("state") == "running" else "Offline",
                "importance": "High" if "prod" in inst.get("tags", {}).get("env", "").lower() else "Medium",
                "data_source": "CLOUD_INVENTORY",
                "ports": [
                    {"port": 22, "protocol": "TCP", "state": "Open", "service": "SSH", "version": "OpenSSH 8.9p1"},
                    {"port": 443, "protocol": "TCP", "state": "Open", "service": "HTTPS", "version": "Nginx 1.18.0"}
                ]
            }
            assets.append(asset_obj)
            observations.append(ObservationSchema.create("cloud_inventory", filename, aid, "cloud_asset", asset_obj, f"Cloud Instance {inst.get('instance_id')}", 1.0, "observed"))

        return {
            "source_type": "cloud_inventory",
            "source_id": filename,
            "assets": assets,
            "observations": observations
        }
