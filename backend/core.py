import os
import json
import ipaddress
from datetime import datetime
from mongodb import MongoManager
from backend.nmap_parser import NmapXMLParser
from backend.db_sqlite import SQLiteManager
from backend.ingestion import MultiSourceIngestor
from backend.reconciliation import ReconciliationEngine
from backend.vulnerability_matcher import VulnerabilityMatcher
from backend.security import (
    CryptoManager, Pseudonymizer, RBACManager, AuditLogger,
    TopologyProtector, IsolationAuditor, ThreatModel, PermissionDeniedError
)

class ReachabilityModel:
    """
    Subnet and network topology reachability analyzer.
    Distinguishes: 'reachable', 'not_reachable', 'unknown'.
    Uses IP/subnet prefix, open ports, device roles, and scan metadata.
    Strict Rule: 'unknown' reachability does NOT automatically become reachable.
    """
    @staticmethod
    def evaluate_reachability(asset_a, asset_b):
        ip_a = str(asset_a.get("ip_address", "0.0.0.0"))
        ip_b = str(asset_b.get("ip_address", "0.0.0.0"))

        if asset_a.get("asset_id") == asset_b.get("asset_id"):
            return "reachable", "Same Host Self-Loop", 1.0

        # Check explicit reachability_status overrides on assets
        if asset_a.get("reachability_status") == "not_reachable" or asset_b.get("reachability_status") == "not_reachable":
            return "not_reachable", "Explicit Subnet Isolation / Firewall Block", 0.0

        dev_type_a = str(asset_a.get("device_type", ""))
        dev_type_b = str(asset_b.get("device_type", ""))

        # 1. Router / Gateway device reachability
        if dev_type_a in ["Router", "Gateway"] or dev_type_b in ["Router", "Gateway"]:
            return "reachable", "Gateway Routing Connectivity", 0.95

        # 2. IP Subnet matching check
        try:
            net_a = ipaddress.ip_network(f"{ip_a}/24", strict=False)
            net_b = ipaddress.ip_network(f"{ip_b}/24", strict=False)
            if net_a == net_b:
                return "reachable", f"Same Subnet ({net_a}) Direct L2/L3 Reachability", 1.0
            else:
                return "not_reachable", f"Cross-Subnet Isolation ({net_a} vs {net_b})", 0.0
        except Exception:
            pass

        # 3. Fallback check for lab subnet (192.168.56.x) or demo subnet (192.168.1.x)
        if ("192.168.56." in ip_a and "192.168.56." in ip_b) or ("192.168.1." in ip_a and "192.168.1." in ip_b):
            return "reachable", "Local Subnet Network Segment", 1.0

        return "unknown", "Unknown Reachability (Blocked by Default)", 0.0


class DigitalTwinEngine:
    """
    Central Digital Twin Core Engine covering Modules 1 to 14.
    Maintains a single source of truth state dictionary:
    {
       "assets": [...],
       "services": [...],
       "vulnerabilities": [...],
       "risks": [...]
    }
    Supports continuous monitoring, Nmap XML import, deduplication, dataset filtering,
    change detection, risk simulation, automated security recommendations, alerting, and report generation.
    """

    def __init__(self, data_filepath=None, empty_startup=False):
        base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        if data_filepath is None and not empty_startup:
            data_filepath = os.path.join(base_dir, "data", "demo_data.json")
        
        self.data_filepath = data_filepath
        self.db_manager = MongoManager()
        self.sqlite_manager = SQLiteManager()
        self.raw_data = {"assets": [], "vulnerability_db": []} if empty_startup else self._load_data()
        
        self.previous_twin_state = None
        self.previous_active_mode = None
        self.twin_state = {"assets": [], "services": [], "vulnerabilities": [], "risks": []}
        self.detected_changes = []
        self.active_alerts = []
        self.twin_version = 0
        self.twin_history = []
        self.pseudonymizer = Pseudonymizer()
        self.active_role = "ADMIN"

        # Mode, Data Source & Traceability Tracking
        self.active_mode = "NO_DATA" if empty_startup else "DEMO_MODE"
        self.last_simulation_eval = None
        self.last_simulation_meta = None
        self.last_baseline_comparison = None
        self.active_source = "None (Awaiting Ingestion)" if empty_startup else (self.data_filepath or "data/demo_data.json")
        self.import_mode_option = "REPLACE"
        self.last_import_timestamp = None if empty_startup else "Built-in Synthetic Baseline"
        self.last_analysis_timestamp = None
        self.last_error = None
        self.last_import_summary = None
        self.is_demo_event_active = False

        if not empty_startup:
            self.refresh_digital_twin(initial_run=True)

    def reset_to_empty(self, role="ADMIN"):
        """
        Clears the Digital Twin state and resets to NO_DATA mode.
        Enforces RBAC authorization: requires LOAD_DEMO_DATA permission.
        """
        RBACManager.require_permission(role, "LOAD_DEMO_DATA")
        self.raw_data = {"assets": [], "vulnerability_db": []}
        self.twin_state = {"assets": [], "services": [], "vulnerabilities": [], "risks": []}
        self.previous_twin_state = None
        self.active_mode = "NO_DATA"
        self.active_source = "None (Awaiting Ingestion)"
        self.last_import_timestamp = None
        self.last_simulation_eval = None
        self.last_simulation_meta = None
        self.last_baseline_comparison = None
        self.last_import_summary = None
        self.detected_changes = []
        self.active_alerts = []
        self.twin_version += 1
        return True

    def _load_data(self):
        """Safely load initial json data with fallback defaults."""
        if os.path.exists(self.data_filepath):
            try:
                with open(self.data_filepath, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                pass
        return {"assets": [], "vulnerability_db": []}

    def load_demo_mode(self, role="ADMIN"):
        """
        Loads the baseline demonstration dataset (data/demo_data.json).
        Explicitly sets active mode to DEMO_MODE.
        Enforces RBAC authorization: requires LOAD_DEMO_DATA permission.
        """
        RBACManager.require_permission(role, "LOAD_DEMO_DATA")
        base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        demo_path = os.path.join(base_dir, "data", "demo_data.json")
        
        if os.path.exists(demo_path):
            with open(demo_path, "r", encoding="utf-8") as f:
                self.raw_data = json.load(f)
        else:
            self.raw_data = {"assets": [], "vulnerability_db": []}

        self.active_mode = "DEMO_MODE"
        self.active_scenario_key = "demo_baseline"
        self.active_source = "data/demo_data.json"
        self.import_mode_option = "REPLACE"
        self.last_import_timestamp = "Built-in Synthetic Baseline"
        self.last_error = None
        self.is_demo_event_active = False
        self.refresh_digital_twin()
        return True

    def simulate_demo_event(self, role="ADMIN"):
        """
        Applies a controlled, deterministic demo change event to demo data.
        Prevents duplicate host creation on repeated execution.
        Enforces RBAC authorization: requires SIMULATE_DEMO_EVENT permission.
        """
        RBACManager.require_permission(role, "SIMULATE_DEMO_EVENT")
        if self.active_mode != "DEMO_MODE":
            self.last_error = "Demo Event Simulation is available only in Demo Mode."
            return False

        import copy
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        assets = copy.deepcopy(self.raw_data.get("assets", []))
        
        target_iot = next((a for a in assets if a.get("asset_id") == "AST-006"), None)
        if not target_iot:
            assets.append({
                "asset_id": "AST-006",
                "hostname": "iot-camera-01.local",
                "ip_address": "192.168.1.45",
                "mac_address": "00:1A:2B:99:88:77",
                "device_type": "IoT Camera",
                "os": "Embedded Linux",
                "status": "Online",
                "importance": "High",
                "data_source": "DEMO_NETWORK",
                "ports": [
                    {"port": 554, "protocol": "TCP", "state": "Open", "service": "RTSP", "version": "Real Time Streaming 1.0"},
                    {"port": 80, "protocol": "TCP", "state": "Open", "service": "HTTP", "version": "Apache httpd 2.4.41"}
                ]
            })
            self.is_demo_event_active = True
        else:
            # Idempotent toggle of RTSP port status to prevent duplicate asset creation
            for p in target_iot.get("ports", []):
                if p.get("port") == 554:
                    p["state"] = "Closed" if p.get("state") == "Open" else "Open"

        self.raw_data["assets"] = assets
        self.last_import_timestamp = f"Demo Event Simulated at {now_str}"
        self.last_error = None
        self.refresh_digital_twin()
        return True

    @staticmethod
    def _suggest_import_troubleshooting(error_msg):
        """Generates clear, actionable next steps for failed scan imports."""
        err = str(error_msg).lower()
        if "file not found" in err:
            return "Verify that the XML file path exists on disk and is accessible to the application."
        elif "empty xml" in err:
            return "The XML file contains 0 bytes. Re-run your Nmap scan with output flag '-oX <file>.xml'."
        elif "syntax" in err or "malformed" in err:
            return "The XML file appears incomplete or truncated. Ensure the Nmap scan process finished completely."
        elif "invalid xml schema" in err or "root element" in err:
            return "The file is valid XML but not an Nmap report. Export your scan using Nmap's '-oX' parameter."
        elif "no active hosts" in err or "down" in err:
            return "No hosts were online. If ICMP ping is blocked on the target subnet, re-scan with 'nmap -Pn -oX <file>.xml'."
        else:
            return "Check the XML file content or test with one of the validated fixtures in data/fixture_a.xml."

    def import_nmap_scan_xml(self, xml_filepath=None, replace_mode=True, role="ADMIN"):
        """
        Imports Nmap XML scan into Digital Twin model.
        - replace_mode=True (Default): Clears previous scan/demo state and replaces Twin with imported XML.
        - replace_mode=False: Merges imported scan with current inventory.
        Enforces RBAC authorization: requires IMPORT_SCAN permission.
        Validates XML structure, prevents data corruption, and produces structured import summary.
        """
        RBACManager.require_permission(role, "IMPORT_SCAN")
        if xml_filepath is None:
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            xml_filepath = os.path.join(base_dir, "data", "scan.xml")

        # 1. Validate XML and parse assets
        parse_result = NmapXMLParser.validate_and_parse(xml_filepath)
        if not parse_result["success"]:
            self.last_error = parse_result["error"]
            self.last_import_summary = {
                "status": "FAILED",
                "error": parse_result["error"],
                "source_file": os.path.basename(xml_filepath) if xml_filepath else "scan.xml",
                "suggested_action": self._suggest_import_troubleshooting(parse_result["error"])
            }
            return False

        imported_assets = parse_result["assets"]
        warnings = list(parse_result.get("warnings", []))

        import copy
        existing_vuln_db = copy.deepcopy(self.raw_data.get("vulnerability_db", []))

        nmap_cve_rules = list(VulnerabilityMatcher.AUTHORITATIVE_CVE_CATALOG.values())

        existing_cve_ids = {v.get("cve_id") for v in existing_vuln_db}
        for rule in nmap_cve_rules:
            if rule["cve_id"] not in existing_cve_ids:
                existing_vuln_db.append(rule)

        if replace_mode:
            # Replacement Mode: Clear previous assets and load strictly imported scan assets
            new_assets = copy.deepcopy(imported_assets)
            self.import_mode_option = "REPLACE"
        else:
            # Merge Mode: Merge imported scan with existing raw_data
            existing_assets = copy.deepcopy(self.raw_data.get("assets", []))
            existing_map = {a.get("ip_address"): a for a in existing_assets}
            for imp in imported_assets:
                ip = imp["ip_address"]
                imp["data_source"] = "IMPORTED_LAB_SCAN"
                if ip in existing_map:
                    existing_map[ip]["ports"] = imp["ports"]
                    if imp["os"] != "Unknown OS":
                        existing_map[ip]["os"] = imp["os"]
                    existing_map[ip]["status"] = "Online"
                    existing_map[ip]["data_source"] = "IMPORTED_LAB_SCAN"
                else:
                    existing_assets.append(imp)
                    existing_map[ip] = imp
            new_assets = existing_assets
            self.import_mode_option = "MERGE"

        # 2. Atomic update with rollback preservation on unexpected failure
        backup_raw_data = copy.deepcopy(self.raw_data)
        backup_twin_state = copy.deepcopy(self.twin_state)
        backup_mode = self.active_mode
        backup_source = self.active_source
        backup_version = self.twin_version
        backup_changes = copy.deepcopy(self.detected_changes)

        try:
            self.raw_data = {
                "assets": new_assets,
                "vulnerability_db": existing_vuln_db
            }

            self.active_mode = "IMPORTED_SCAN_MODE"
            self.active_source = xml_filepath or "data/scan.xml"
            self.last_import_timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            self.last_error = None
            self.is_demo_event_active = False

            self.refresh_digital_twin()

            confirmed_cves = [v for v in self.twin_state["vulnerabilities"] if v.get("match_status") == VulnerabilityMatcher.STATUS_CONFIRMED]
            potential_cves = [v for v in self.twin_state["vulnerabilities"] if v.get("match_status") == VulnerabilityMatcher.STATUS_POTENTIAL]

            self.last_import_summary = {
                "status": "SUCCESS",
                "mode": self.import_mode_option,
                "source_file": os.path.basename(xml_filepath) if xml_filepath else "scan.xml",
                "assets_count": len(self.twin_state["assets"]),
                "assets_imported": len(imported_assets),
                "open_ports_count": len(self.twin_state["services"]),
                "confirmed_vulns_count": len(confirmed_cves),
                "potential_vulns_count": len(potential_cves),
                "warnings": warnings,
                "timestamp": self.last_import_timestamp
            }
            return True

        except Exception as e:
            # Atomic rollback: preserve exact prior state
            self.raw_data = backup_raw_data
            self.twin_state = backup_twin_state
            self.active_mode = backup_mode
            self.active_source = backup_source
            self.twin_version = backup_version
            self.detected_changes = backup_changes
            self.last_error = f"Import Processing Error: Failed to refresh digital twin ({str(e)}). Prior valid state preserved."
            self.last_import_summary = {
                "status": "FAILED",
                "error": self.last_error,
                "source_file": os.path.basename(xml_filepath) if xml_filepath else "scan.xml",
                "suggested_action": "The scan triggered a processing error. The prior valid twin state has been restored."
            }
            return False

    def add_simulated_attacker_host(self, ip_address=None, hostname="kali-attacker-01", role="ADMIN"):
        """
        Attaches a simulated attacker origin endpoint on the local network subnet
        to guarantee lateral attack simulation can run when an imported scan contains only 1 host.
        Enforces RBAC authorization: requires IMPORT_SCAN permission.
        """
        RBACManager.require_permission(role, "IMPORT_SCAN")

        existing_assets = self.raw_data.get("assets", [])
        if not ip_address:
            if existing_assets:
                first_ip = existing_assets[0].get("ip_address", "192.168.56.101")
                parts = first_ip.split(".")
                if len(parts) == 4:
                    prefix = f"{parts[0]}.{parts[1]}.{parts[2]}"
                    used_ips = {a.get("ip_address") for a in existing_assets}
                    candidate = f"{prefix}.100"
                    if candidate in used_ips:
                        candidate = f"{prefix}.200" if f"{prefix}.200" not in used_ips else f"{prefix}.99"
                    ip_address = candidate
            if not ip_address:
                ip_address = "192.168.56.100"

        clean_id_suffix = ip_address.replace(".", "-")
        attacker_asset = {
            "asset_id": f"AST-ATTACKER-{clean_id_suffix}",
            "hostname": f"{hostname} (Simulated Attacker)",
            "ip_address": ip_address,
            "mac_address": "08:00:27:AA:99:11",
            "device_type": "Simulated Attacker Machine",
            "os": "Kali Linux 2024.1 (Rolling)",
            "status": "Online",
            "importance": "High",
            "asset_criticality": "Critical",
            "reachability_status": "reachable",
            "evidence_source": "Simulated Attacker Origin [Synthetic Adversary Injection]",
            "confidence": 1.0,
            "data_source": "SIMULATED_ATTACKER_ORIGIN",
            "is_synthetic": True,
            "evidence_type": "SYNTHETIC_ATTACKER",
            "ports": [
                {"port": 22, "protocol": "TCP", "state": "Open", "service": "ssh", "version": "OpenSSH 9.6p1"},
                {"port": 4444, "protocol": "TCP", "state": "Open", "service": "metasploit-listener", "version": "Metasploit 6.3"}
            ]
        }

        updated_assets = [a for a in existing_assets if a.get("ip_address") != ip_address]
        updated_assets.insert(0, attacker_asset)
        self.raw_data["assets"] = updated_assets
        self.refresh_digital_twin()

        if self.last_import_summary:
            self.last_import_summary["assets_count"] = len(self.twin_state["assets"])
            self.last_import_summary["dual_input_attached"] = True
            self.last_import_summary["attacker_endpoint"] = ip_address

        AuditLogger.log_event(role, "ADD_ATTACKER_ORIGIN", "SUCCESS", self.twin_version, f"Attached simulated attacker host {ip_address}")
        return True

    def import_dual_scan(self, primary_file, secondary_source="simulated_attacker", replace_mode=True, role="ADMIN"):
        """
        Ingests two input sources (Primary scan + Secondary scan or Attacker origin),
        guaranteeing the digital twin has at least 2 distinct endpoints for lateral attack simulation.
        Enforces RBAC authorization: requires IMPORT_SCAN permission.
        """
        RBACManager.require_permission(role, "IMPORT_SCAN")
        ok1 = self.import_nmap_scan_xml(primary_file, replace_mode=replace_mode, role=role)
        if not ok1:
            return False

        if not secondary_source or secondary_source == "none":
            return True
        elif secondary_source == "simulated_attacker":
            return self.add_simulated_attacker_host(role=role)
        elif os.path.exists(secondary_source):
            ok2 = self.import_nmap_scan_xml(secondary_source, replace_mode=False, role=role)
            if ok2 and self.last_import_summary:
                self.last_import_summary["dual_sources"] = [
                    os.path.basename(primary_file),
                    os.path.basename(secondary_source)
                ]
                if len(self.twin_state.get("assets", [])) < 2:
                    p_name = os.path.basename(primary_file)
                    s_name = os.path.basename(secondary_source)
                    self.last_import_summary["warning"] = (
                        f"Both scan files ({p_name} and {s_name}) contain the same host IP and were merged into 1 asset. "
                        "Simulation requires at least 2 distinct endpoints. Attach an attacker endpoint or import a multi-host scan."
                    )
            return ok2
        return True

    def refresh_digital_twin(self, initial_run=False, simulated_scan=False):
        """
        Refreshes and recalculates Digital Twin state from self.raw_data.
        Does NOT inject fake events on dashboard refresh.
        """
        if not initial_run and self.twin_state.get("assets"):
            self.previous_twin_state = dict(self.twin_state)

        assets_raw = self.raw_data.get("assets", [])
        vuln_db = self.raw_data.get("vulnerability_db", [])

        processed_assets = []
        all_services = []
        all_matched_vulns = []
        all_risks = []

        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # Process initial asset objects and ports
        for idx, item in enumerate(assets_raw):
            asset_id = str(item.get("asset_id") or f"AST-DEF-{idx+1}")
            hostname = str(item.get("hostname") or "Unknown-Host")
            ip_address = str(item.get("ip_address") or "0.0.0.0")
            mac_address = str(item.get("mac_address") or "00:00:00:00:00:00")
            device_type = str(item.get("device_type") or "Generic Device")
            os_name = str(item.get("os") or "Unknown OS")
            status = str(item.get("status") or "Online")
            first_seen = str(item.get("first_seen") or now_str)
            last_seen = now_str if status == "Online" else str(item.get("last_seen") or now_str)
            importance = str(item.get("importance") or "Medium")
            data_src = str(item.get("data_source") or ("IMPORTED_LAB_SCAN" if "56.101" in ip_address else "DEMO_NETWORK"))

            # Module 2: Ports & Services
            ports_raw = item.get("ports", [])
            asset_ports = []
            for p in ports_raw:
                if not isinstance(p, dict):
                    continue
                port_num = int(p.get("port", 0))
                protocol = str(p.get("protocol", "TCP")).upper()
                state = str(p.get("state", "Open")).capitalize()
                service_name = str(p.get("service", "Unknown Service"))
                service_ver = str(p.get("version") if p.get("version") is not None else "")

                port_record = {
                    "asset_id": asset_id,
                    "hostname": hostname,
                    "ip_address": ip_address,
                    "port": port_num,
                    "protocol": protocol,
                    "state": state,
                    "service": service_name,
                    "version": service_ver,
                    "data_source": data_src
                }
                asset_ports.append(port_record)
                all_services.append(port_record)

            is_synth = bool(item.get("is_synthetic", False))
            if self.active_mode == "DEMO_MODE" or "demo" in str(data_src).lower() or "synthetic" in str(data_src).lower() or "attacker" in str(asset_id).lower():
                is_synth = True
            ev_type = "SYNTHETIC_ATTACKER" if (is_synth and "ATTACKER" in asset_id) else ("SYNTHETIC_SCENARIO" if is_synth else "AUTHENTIC_SCAN")

            asset_obj = {
                "asset_id": asset_id,
                "hostname": hostname,
                "ip_address": ip_address,
                "mac_address": mac_address,
                "device_type": device_type,
                "os": os_name,
                "status": status,
                "first_seen": first_seen,
                "last_seen": last_seen,
                "importance": importance,
                "asset_criticality": importance,
                "reachability_status": item.get("reachability_status", "reachable"),
                "evidence_source": item.get("evidence_source", "Nmap XML Scan" if data_src == "IMPORTED_LAB_SCAN" else "Demo Network Database"),
                "confidence": float(item.get("confidence", 1.0 if data_src == "IMPORTED_LAB_SCAN" else 0.85)),
                "data_source": data_src,
                "is_synthetic": is_synth,
                "evidence_type": ev_type,
                "ports": asset_ports,
                "open_ports_count": len(asset_ports)
            }
            processed_assets.append(asset_obj)

        # Synthesize stub assets for explicit vuln-scan entries whose host is not yet in assets_raw.
        # This handles the case where only a vulnerability_scan was ingested (no nmap XML / no asset inventory).
        existing_asset_ids = {a["asset_id"] for a in processed_assets}
        existing_ips = {a["ip_address"] for a in processed_assets}
        for v_entry in vuln_db:
            vid = str(v_entry.get("asset_id") or "")
            vip = str(v_entry.get("ip_address") or "")
            vhost = str(v_entry.get("hostname") or "Vulnerability-Scan-Host")
            if (vid and vid not in existing_asset_ids) or (vip and vip not in existing_ips and vip != ""):
                stub_id = vid if vid else f"AST-{vip.replace('.', '')}"
                if stub_id not in existing_asset_ids:
                    stub_asset = {
                        "asset_id": stub_id,
                        "hostname": vhost,
                        "ip_address": vip or "0.0.0.0",
                        "mac_address": "00:00:00:00:00:00",
                        "device_type": "Server (Vulnerability Scan Stub)",
                        "os": "Linux",
                        "status": "Online",
                        "first_seen": now_str,
                        "last_seen": now_str,
                        "importance": "High",
                        "asset_criticality": "High",
                        "reachability_status": "reachable",
                        "evidence_source": "Vulnerability Scan Ingestion",
                        "confidence": 0.90,
                        "data_source": "VULNERABILITY_SCAN",
                        "ports": [],
                        "open_ports_count": 0
                    }
                    processed_assets.append(stub_asset)
                    existing_asset_ids.add(stub_id)
                    if vip:
                        existing_ips.add(vip)

        # Evidence-Based Vulnerability Evaluation across all assets
        all_evaluated_vulns = VulnerabilityMatcher.evaluate_all_assets(processed_assets, vuln_db)
        
        # Only confirmed and potential findings constitute active vulnerabilities.
        # Unverified catalog checks are preserved in evaluated_findings but never injected as active vulnerabilities.
        active_vuln_records = [
            v for v in all_evaluated_vulns
            if v["match_status"] in [VulnerabilityMatcher.STATUS_CONFIRMED, VulnerabilityMatcher.STATUS_POTENTIAL]
        ]
        all_matched_vulns = active_vuln_records

        # Calculate asset risk scores based on evaluated vulnerabilities
        for a in processed_assets:
            aid = a["asset_id"]
            a_vulns = [v for v in all_matched_vulns if v["asset_id"] == aid]
            a["vuln_count"] = len([v for v in a_vulns if v.get("match_status") in [VulnerabilityMatcher.STATUS_CONFIRMED, VulnerabilityMatcher.STATUS_POTENTIAL]])

            risk_info = self._calculate_asset_risk(
                asset_id=aid,
                hostname=a["hostname"],
                ports=a["ports"],
                vulns=a_vulns,
                importance=a["importance"],
                confidence=a["confidence"],
                reachability_status=a["reachability_status"]
            )
            risk_info["data_source"] = a["data_source"]
            a["risk_score"] = risk_info["risk_score"]
            a["risk_level"] = risk_info["risk_level"]
            a["risk_factors"] = risk_info["risk_factors"]
            a["risk_details"] = risk_info
            all_risks.append(risk_info)

        self.twin_state = {
            "assets": processed_assets,
            "services": all_services,
            "vulnerabilities": all_matched_vulns,
            "evaluated_findings": all_evaluated_vulns,
            "risks": all_risks
        }

        # Module 9: Delta & Anomaly Detection
        self.detected_changes = self._compute_changes()

        # Module 13: Generate Alerts
        self.active_alerts = self._generate_alerts()

        # Invalidate previous simulation when twin structure changes
        if not initial_run:
            self.last_simulation_eval = None
            self.last_simulation_meta = None
            self.last_baseline_comparison = None

        # Versioning & Snapshot History Tracking
        import copy
        self.twin_version += 1
        confirmed_cnt = len([v for v in all_matched_vulns if v.get("match_status") == "CONFIRMED"])
        potential_cnt = len([v for v in all_matched_vulns if v.get("match_status") == "POTENTIAL"])
        unverified_cnt = len([v for v in all_matched_vulns if v.get("match_status") == "UNVERIFIED"])
        history_snapshot = {
            "version": self.twin_version,
            "timestamp": now_str,
            "data_source": self.active_source,
            "active_mode": self.active_mode,
            "asset_count": len(processed_assets),
            "open_ports_count": len(all_services),
            "vulnerabilities_count": len(all_matched_vulns),
            "confirmed_vulns_count": confirmed_cnt,
            "potential_vulns_count": potential_cnt,
            "unverified_vulns_count": unverified_cnt,
            "avg_risk_score": round(
                sum([a["risk_score"] for a in processed_assets]) / max(len(processed_assets), 1), 1
            ),
            "changes": self.detected_changes,
            "assets": copy.deepcopy(processed_assets)
        }
        self.twin_history.append(history_snapshot)

        # Save Scan Snapshot to Mongo & SQLite Persistent Database
        self.db_manager.save_scan_snapshot(self.twin_state, self.detected_changes, self.active_alerts)
        try:
            self.sqlite_manager.save_twin_state(self.twin_state, version=self.twin_version, changes=self.detected_changes)
        except Exception as e:
            print(f"SQLite save warning: {e}")

        self.last_analysis_timestamp = now_str
        self.previous_active_mode = self.active_mode

        return self.twin_state

    def ingest_multi_source_data(self, source_type, filepath, replace_mode=True, role="ADMIN"):
        """
        Multi-source ingestion pipeline supporting nmap_xml, vulnerability_scan,
        network_config, security_logs, and cloud_inventory.
        Enforces RBAC authorization: requires IMPORT_SCAN permission.
        """
        RBACManager.require_permission(role, "IMPORT_SCAN")
        if not os.path.exists(filepath):
            self.last_error = f"File Not Found Error: File '{filepath}' does not exist."
            return False

        try:
            if source_type == "nmap_xml":
                return self.import_nmap_scan_xml(filepath, replace_mode=replace_mode, role=role)

            elif source_type == "vulnerability_scan":
                res = MultiSourceIngestor.ingest_vulnerability_scan(filepath)
                new_vulns = res.get("vulnerabilities", [])
                if replace_mode:
                    self.raw_data["vulnerability_db"] = new_vulns
                else:
                    self.raw_data.setdefault("vulnerability_db", []).extend(new_vulns)
                self.sqlite_manager.save_observations(res["observations"])

            elif source_type == "network_config":
                res = MultiSourceIngestor.ingest_network_config(filepath)
                if replace_mode:
                    self.raw_data["assets"] = res.get("assets", [])
                else:
                    self.raw_data.setdefault("assets", []).extend(res.get("assets", []))
                self.sqlite_manager.save_observations(res["observations"])

            elif source_type == "security_logs":
                res = MultiSourceIngestor.ingest_security_logs(filepath)
                self.sqlite_manager.save_observations(res["observations"])

            elif source_type == "cloud_inventory":
                res = MultiSourceIngestor.ingest_cloud_inventory(filepath)
                if replace_mode:
                    self.raw_data["assets"] = res.get("assets", [])
                else:
                    self.raw_data.setdefault("assets", []).extend(res.get("assets", []))
                self.sqlite_manager.save_observations(res["observations"])

            else:
                self.last_error = f"Unsupported Source Type: {source_type}"
                return False

            self.active_mode = "IMPORTED_SCAN_MODE"
            self.active_source = f"{source_type.upper()}: {os.path.basename(filepath)}"
            self.last_import_timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            self.last_error = None
            self.refresh_digital_twin()

            confirmed_cves = [v for v in self.twin_state["vulnerabilities"] if v.get("match_status") == VulnerabilityMatcher.STATUS_CONFIRMED]
            potential_cves = [v for v in self.twin_state["vulnerabilities"] if v.get("match_status") == VulnerabilityMatcher.STATUS_POTENTIAL]
            imported_count = len(res.get("assets", [])) if isinstance(res, dict) and "assets" in res else len(self.twin_state["assets"])

            self.last_import_summary = {
                "status": "SUCCESS",
                "mode": "REPLACE" if replace_mode else "MERGE",
                "source_file": os.path.basename(filepath),
                "assets_count": len(self.twin_state["assets"]),
                "assets_imported": imported_count,
                "open_ports_count": len(self.twin_state["services"]),
                "confirmed_vulns_count": len(confirmed_cves),
                "potential_vulns_count": len(potential_cves),
                "warnings": [],
                "timestamp": self.last_import_timestamp
            }
            return True

        except Exception as e:
            self.last_error = f"Ingestion Error ({source_type}): {str(e)}"
            self.last_import_summary = {
                "status": "FAILED",
                "error": self.last_error,
                "source_file": os.path.basename(filepath),
                "suggested_action": f"Verify that '{filepath}' is formatted correctly for {source_type} ingestion."
            }
            return False

    def load_scenario(self, scenario_key, role="ADMIN"):
        """
        Loads a pre-configured offline network topology scenario from backend/scenarios.py.
        Allows testing reachability, attack paths, Q-learning, and What-If defenses offline.
        Enforces RBAC authorization: requires LOAD_SCENARIO permission.
        """
        RBACManager.require_permission(role, "LOAD_SCENARIO")
        from backend.scenarios import SCENARIOS
        if scenario_key not in SCENARIOS:
            self.last_error = f"Unknown Scenario Preset: {scenario_key}"
            return False

        import copy
        scen = SCENARIOS[scenario_key]
        self.raw_data["assets"] = copy.deepcopy(scen["assets"])
        self.active_mode = "DEMO_MODE"
        self.active_scenario_key = scenario_key
        self.active_source = f"Scenario Preset: {scen.get('name', scenario_key)}"
        self.last_import_timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.last_error = None
        self.refresh_digital_twin()
        return True

    def reset_twin_state(self, role="ADMIN"):
        """
        Resets digital twin state back to an empty baseline.
        Enforces RBAC authorization: requires RESET_STATE permission (ADMIN only).
        """
        RBACManager.require_permission(role, "RESET_STATE")
        self.raw_data = {"assets": [], "vulnerability_db": []}
        self.active_mode = "RESET"
        self.active_source = "None"
        self.last_error = None
        self.refresh_digital_twin()
        AuditLogger.log_event(role, "RESET_STATE", "SUCCESS", self.twin_version, "Digital Twin state reset to baseline.")
        return True

    def is_exploitable_condition(self, vuln, target_asset, source_asset=None):
        """
        Distinguishes 'vulnerability detected' from 'simulated exploitable condition'.
        A vulnerability is considered an exploitable condition ONLY if ALL of:
        1. match_status is CONFIRMED or POTENTIAL (UNVERIFIED findings are excluded)
        2. Confidence >= 0.70
        3. CVSS score > 4.0
        4. Target host reachability != 'not_reachable' (from source_asset if provided)
        """
        if not vuln or not target_asset:
            return False, "Invalid vulnerability or asset target"

        match_status = vuln.get("match_status", "CONFIRMED")
        if match_status == "UNVERIFIED":
            return False, "UNVERIFIED finding: insufficient product/version evidence for simulation"

        cvss = float(vuln.get("cvss", 0.0))
        confidence = float(vuln.get("confidence", target_asset.get("confidence", 0.85)))

        if cvss <= 4.0:
            return False, f"CVSS score ({cvss}) below exploitation threshold (4.0)"

        if confidence < 0.70:
            return False, f"Vulnerability match confidence ({confidence:.2f}) below 0.70 threshold"

        # Reachability check
        if source_asset:
            status, reason, _ = ReachabilityModel.evaluate_reachability(source_asset, target_asset)
            if status in ["not_reachable", "unknown"]:
                return False, f"Target host is {status} from source host: {reason}"

        return True, f"Valid simulated exploitable condition (status={match_status}, conf={confidence:.2f}, CVSS={cvss})"

    def get_version_history(self):
        """Returns history of Digital Twin versions and delta updates."""
        return self.twin_history

    def get_pseudonymized_twin_state(self):
        """Returns twin state where IP/hostname identities are masked into ASSET-001 format."""
        return self.pseudonymizer.pseudonymize_state(self.twin_state)

    def get_role_filtered_state(self, role="VIEWER"):
        """Returns twin state filtered according to RBAC role (e.g. VIEWER gets redacted IPs)."""
        return TopologyProtector.get_role_view(self.twin_state, role)

    def save_encrypted_snapshot(self, filepath="data/encrypted_twin.bin", key=None, role="ADMIN"):
        """Saves twin state payload using AES-256-GCM authenticated encryption."""
        RBACManager.check_permission(role, "MODIFY_SECURITY_CONFIG")
        res = CryptoManager.save_encrypted_twin(self.twin_state, filepath, key)
        AuditLogger.log_event(role, "CRYPTO_SAVE", "SUCCESS", self.twin_version, f"Saved encrypted snapshot to {filepath}")
        return res

    def load_encrypted_snapshot(self, filepath="data/encrypted_twin.bin", key=None, role="ADMIN"):
        """Loads twin state payload after AES-256-GCM integrity verification."""
        RBACManager.check_permission(role, "DECRYPT_SECRETS")
        state_dict = CryptoManager.load_encrypted_twin(filepath, key)
        self.twin_state = state_dict
        AuditLogger.log_event(role, "CRYPTO_LOAD", "SUCCESS", self.twin_version, f"Loaded encrypted snapshot from {filepath}")
        return self.twin_state

    def compare_versions(self, version1, version2):
        """Compares state between two Digital Twin snapshot versions."""
        v1_snap = next((h for h in self.twin_history if h["version"] == version1), None)
        v2_snap = next((h for h in self.twin_history if h["version"] == version2), None)
        if not v1_snap or not v2_snap:
            return None

        v1_assets = {a["asset_id"]: a for a in v1_snap.get("assets", [])}
        v2_assets = {a["asset_id"]: a for a in v2_snap.get("assets", [])}

        new_assets = [a for aid, a in v2_assets.items() if aid not in v1_assets]
        removed_assets = [a for aid, a in v1_assets.items() if aid not in v2_assets]

        return {
            "v1": version1,
            "v2": version2,
            "new_assets": new_assets,
            "removed_assets": removed_assets,
            "v1_asset_count": len(v1_assets),
            "v2_asset_count": len(v2_assets)
        }

    def get_filtered_twin_state(self, dataset_filter="ALL"):
        """
        Returns Digital Twin state filtered by dataset:
        - "ALL": All Assets
        - "DEMO": Demo Network Assets Only
        - "IMPORTED_LAB": Imported Lab Scan Assets (192.168.56.101) Only
        """
        if dataset_filter == "DEMO":
            filtered_assets = [a for a in self.twin_state["assets"] if a.get("data_source") == "DEMO_NETWORK"]
        elif dataset_filter == "IMPORTED_LAB":
            filtered_assets = [a for a in self.twin_state["assets"] if a.get("data_source") == "IMPORTED_LAB_SCAN"]
        else:
            return self.twin_state

        asset_ids = {a["asset_id"] for a in filtered_assets}
        return {
            "assets": filtered_assets,
            "services": [s for s in self.twin_state["services"] if s["asset_id"] in asset_ids],
            "vulnerabilities": [v for v in self.twin_state["vulnerabilities"] if v["asset_id"] in asset_ids],
            "risks": [r for r in self.twin_state["risks"] if r["asset_id"] in asset_ids]
        }

    def _inject_simulated_network_event(self, assets_raw):
        """Helper to simulate network changes for testing Module 8 & 9."""
        import copy
        modified = copy.deepcopy(assets_raw)
        if not any(a.get("asset_id") == "AST-006" for a in modified):
            modified.append({
                "asset_id": "AST-006",
                "hostname": "iot-camera-01.local",
                "ip_address": "192.168.1.45",
                "mac_address": "00:1A:2B:99:88:77",
                "device_type": "IoT Camera",
                "os": "Embedded Linux",
                "status": "Online",
                "importance": "High",
                "data_source": "DEMO_NETWORK",
                "ports": [
                    {"port": 554, "protocol": "TCP", "state": "Open", "service": "RTSP", "version": "Real Time Streaming 1.0"},
                    {"port": 80, "protocol": "TCP", "state": "Open", "service": "HTTP", "version": "Apache httpd 2.4.41"}
                ]
            })
        return modified

    def _calculate_asset_risk(self, asset_id, hostname, ports, vulns, importance, confidence=1.0, reachability_status="reachable"):
        """
        Custom host risk score formula (0-100). DISTINCT from CVSS scores (0-10).
        Formula: min(100, (VulnPts + PortPts + CritServicePts) x ImportanceWeight x Confidence x ReachabilityWeight)

        VulnPts: Based on highest CVSS of CONFIRMED matches (full weight) or POTENTIAL (50% weight)
        PortPts: min(count x 3.5, 15.0)
        CritServicePts: +15.0 if sensitive ports (22/21/23/445/3389/3306/6667) are open
        ImportanceWeight: Critical=1.25x, High=1.15x, Medium=1.0x, Low=0.85x
        ReachabilityWeight: reachable=1.0x, unknown=0.5x, not_reachable=0.1x
        """
        risk_factors = []
        base_score = 0.0

        # Deduplicate by CVE ID to prevent inflated scores from duplicate records
        seen_cves = set()
        confirmed_vulns, potential_vulns = [], []
        for v in vulns:
            cid = v.get("cve_id")
            if cid in seen_cves:
                continue
            seen_cves.add(cid)
            ms = v.get("match_status")
            if ms == "CONFIRMED" or ms is None:
                confirmed_vulns.append(v)
            elif ms == "POTENTIAL":
                potential_vulns.append(v)

        vuln_pts = 0.0
        if confirmed_vulns:
            max_cvss = max(float(v.get("cvss", 0.0)) for v in confirmed_vulns)
            vuln_pts = min(max_cvss * 5.5, 55.0)
            base_score += vuln_pts
            top = next((v["cve_id"] for v in confirmed_vulns if float(v.get("cvss", 0.0)) == max_cvss), "CVE")
            risk_factors.append(f"Confirmed Vulnerabilities: {len(confirmed_vulns)} CVE(s), Max CVSS {max_cvss} ({top}) → +{vuln_pts:.1f} pts")
        elif potential_vulns:
            max_cvss = max(float(v.get("cvss", 0.0)) for v in potential_vulns)
            vuln_pts = min(max_cvss * 2.75, 27.5)  # 50% weight — requires verification
            base_score += vuln_pts
            risk_factors.append(f"Potential Vulnerabilities: {len(potential_vulns)} candidate CVE(s) requiring audit, weighted CVSS {max_cvss} → +{vuln_pts:.1f} pts")
        else:
            risk_factors.append("No active confirmed or potential CVE matches found")

        port_count = len(ports)
        port_pts = 0.0
        if port_count > 0:
            port_pts = min(port_count * 3.5, 15.0)
            base_score += port_pts
            risk_factors.append(f"Open Ports: {port_count} port(s) → +{port_pts:.1f} pts")

        critical_ports = {22: "SSH", 445: "SMB", 3389: "RDP", 3306: "MySQL", 21: "FTP", 23: "Telnet", 6667: "UnrealIRCd"}
        exposed_crit = [p["service"] for p in ports if p.get("port") in critical_ports]
        crit_svc_pts = 15.0 if exposed_crit else 0.0
        if exposed_crit:
            base_score += crit_svc_pts
            risk_factors.append(f"Critical Service Exposure: {', '.join(set(exposed_crit))} → +15.0 pts")

        importance_weights = {"Critical": 1.25, "High": 1.15, "Medium": 1.0, "Low": 0.85}
        weight = importance_weights.get(importance, 1.0)
        reach_weight = 1.0 if reachability_status == "reachable" else (0.5 if reachability_status in ["unknown", "unknown_inferred"] else 0.1)

        final_score = min(max(round(base_score * weight * confidence * reach_weight, 1), 0.0), 100.0)
        risk_factors.append(f"Multipliers → Criticality: {importance} ({weight}x) | Confidence: {confidence} | Reachability: {reachability_status} ({reach_weight}x)")

        if final_score <= 20.0:
            risk_level = "Low"
        elif final_score <= 40.0:
            risk_level = "Moderate"
        elif final_score <= 60.0:
            risk_level = "Medium"
        elif final_score <= 80.0:
            risk_level = "High"
        else:
            risk_level = "Critical"

        return {
            "asset_id": asset_id,
            "hostname": hostname,
            "risk_score": final_score,
            "risk_level": risk_level,
            "risk_factors": risk_factors,
            "vuln_points": vuln_pts,
            "port_points": port_pts,
            "critical_service_points": crit_svc_pts,
            "critical_services_exposed": sorted(list(set(exposed_crit))),
            "base_score": base_score,
            "importance_weight": weight,
            "confidence_multiplier": confidence,
            "reachability_weight": reach_weight,
            "confirmed_cve_count": len(confirmed_vulns),
            "potential_cve_count": len(potential_vulns),
            "contributing_vulns": [
                {
                    "cve_id": v.get("cve_id"),
                    "title": v.get("title", ""),
                    "cvss": float(v.get("cvss", 0.0)),
                    "severity": v.get("severity", ""),
                    "match_status": v.get("match_status", "CONFIRMED"),
                    "evidence_source": v.get("evidence_source", "")
                }
                for v in (confirmed_vulns + potential_vulns)
            ]
        }

    def _compute_changes(self):
        """
        Module 9: Rule-based Change and Anomaly Detection Engine.
        Compares Previous Twin State vs Current Twin State.
        """
        if not self.previous_twin_state:
            return [{"type": "INFO", "category": "SCAN_INIT", "message": "Initial Digital Twin baseline snapshot established."}]

        changes = []
        prev_assets = {a["asset_id"]: a for a in self.previous_twin_state.get("assets", [])}
        curr_assets = {a["asset_id"]: a for a in self.twin_state.get("assets", [])}

        for aid, asset in curr_assets.items():
            if aid not in prev_assets:
                changes.append({
                    "type": "WARNING",
                    "category": "NEW_ASSET",
                    "message": f"NEW ASSET DETECTED: [{aid}] {asset['hostname']} ({asset['ip_address']}) - OS: {asset['os']}"
                })
            else:
                p_asset = prev_assets[aid]
                if asset["risk_score"] > p_asset["risk_score"]:
                    changes.append({
                        "type": "WARNING",
                        "category": "RISK_INCREASED",
                        "message": f"RISK SCORE INCREASED: {asset['hostname']} increased from {p_asset['risk_score']} to {asset['risk_score']} ({asset['risk_level']})"
                    })

        # Only report assets as removed when both snapshots share the same operational mode.
        # A mode switch (e.g., DEMO_MODE → IMPORTED_SCAN_MODE) means the asset set is
        # legitimately different — removal alerts in this case are false positives.
        same_mode = (self.previous_active_mode == self.active_mode)
        if same_mode:
            for aid, asset in prev_assets.items():
                if aid not in curr_assets:
                    changes.append({
                        "type": "INFO",
                        "category": "REMOVED_ASSET",
                        "message": f"ASSET REMOVED from snapshot: [{aid}] {asset['hostname']} ({asset['ip_address']})"
                    })

        prev_ports = {(s["asset_id"], s["port"]): s for s in self.previous_twin_state.get("services", [])}
        curr_ports = {(s["asset_id"], s["port"]): s for s in self.twin_state.get("services", [])}

        for p_key, port_info in curr_ports.items():
            if p_key not in prev_ports:
                changes.append({
                    "type": "WARNING",
                    "category": "NEW_OPEN_PORT",
                    "message": f"NEW OPEN PORT DETECTED: Port {port_info['port']}/{port_info['protocol']} ({port_info['service']}) opened on {port_info['hostname']}"
                })

        for p_key, port_info in prev_ports.items():
            if p_key not in curr_ports:
                changes.append({
                    "type": "INFO",
                    "category": "CLOSED_PORT",
                    "message": f"PORT CLOSED: Port {port_info['port']} ({port_info['service']}) on {port_info['hostname']} is no longer exposed"
                })

        prev_vulns = {(v["asset_id"], v["cve_id"]) for v in self.previous_twin_state.get("vulnerabilities", [])}
        curr_vulns = {(v["asset_id"], v["cve_id"]): v for v in self.twin_state.get("vulnerabilities", [])}

        for v_key, v_info in curr_vulns.items():
            if v_key not in prev_vulns:
                changes.append({
                    "type": "CRITICAL" if v_info["severity"] in ["Critical", "High"] else "WARNING",
                    "category": "NEW_VULNERABILITY",
                    "message": f"NEW VULNERABILITY DETECTED: [{v_info['cve_id']}] {v_info['title']} (CVSS {v_info['cvss']}) on {v_info['hostname']}"
                })

        if not changes:
            changes.append({"type": "INFO", "category": "NO_CHANGE", "message": "No anomalous state changes detected between scans."})

        return changes

    def _generate_alerts(self):
        """
        Module 13: Alert System based on twin vulnerabilities, high risk, and ports.
        """
        alerts = []
        for asset in self.twin_state.get("assets", []):
            if asset.get("risk_level") == "Critical":
                alerts.append({
                    "severity": "CRITICAL",
                    "asset_id": asset["asset_id"],
                    "hostname": asset["hostname"],
                    "title": "Critical Risk Threshold Exceeded",
                    "message": f"Asset {asset['hostname']} has a CRITICAL risk score of {asset['risk_score']}/100."
                })

        for v in self.twin_state.get("vulnerabilities", []):
            if v.get("severity") == "Critical":
                alerts.append({
                    "severity": "CRITICAL",
                    "asset_id": v["asset_id"],
                    "hostname": v["hostname"],
                    "title": f"Unpatched Critical CVE {v['cve_id']}",
                    "message": f"Vulnerability {v['cve_id']} (CVSS {v['cvss']}) detected on service {v['affected_service']}."
                })

        for srv in self.twin_state.get("services", []):
            if srv["port"] in [445, 3389, 21, 23, 1524, 6667]:
                alerts.append({
                    "severity": "HIGH",
                    "asset_id": srv["asset_id"],
                    "hostname": srv["hostname"],
                    "title": f"Exposed Sensitive Port {srv['port']}",
                    "message": f"Sensitive service {srv['service']} open on port {srv['port']}."
                })

        return alerts

    def simulate_risk_remediation(self, asset_id, fix_cve_ids=None, close_ports=None):
        """
        Module 10: What-If / Risk Remediation Simulation Engine.
        """
        fix_cve_ids = fix_cve_ids or []
        close_ports = close_ports or []

        target_asset = next((a for a in self.twin_state["assets"] if a["asset_id"] == asset_id), None)
        if not target_asset:
            return None

        asset_ports = [p for p in self.twin_state["services"] if p["asset_id"] == asset_id and p["port"] not in close_ports]
        asset_vulns = [v for v in self.twin_state["vulnerabilities"] if v["asset_id"] == asset_id and v["cve_id"] not in fix_cve_ids]

        simulated_risk = self._calculate_asset_risk(
            asset_id=target_asset["asset_id"],
            hostname=target_asset["hostname"],
            ports=asset_ports,
            vulns=asset_vulns,
            importance=target_asset["importance"]
        )

        orig_score = target_asset["risk_score"]
        sim_score = simulated_risk["risk_score"]
        reduction = round(orig_score - sim_score, 1)

        return {
            "asset_id": asset_id,
            "hostname": target_asset["hostname"],
            "original_score": orig_score,
            "original_level": target_asset["risk_level"],
            "simulated_score": sim_score,
            "simulated_level": simulated_risk["risk_level"],
            "risk_reduction": max(reduction, 0.0),
            "simulated_factors": simulated_risk["risk_factors"]
        }

    def get_security_recommendations(self):
        """
        Module 11: Evidence-based Security Recommendations Engine.
        Prioritizes confirmed vulnerabilities. Shows potential matches as requiring verification.
        Deduplicates recommendations where multiple findings share the same remediation.
        """
        recs = []
        vulns = self.twin_state.get("vulnerabilities", [])
        services = self.twin_state.get("services", [])
        assets = self.twin_state.get("assets", [])

        # 1. Confirmed CVEs — actionable remediations with specific evidence
        confirmed_vulns = [v for v in vulns if v.get("match_status") == "CONFIRMED"]
        seen_rem_keys = set()
        for v in confirmed_vulns:
            cve_id = v.get("cve_id", "CVE-UNKNOWN")
            sev = v.get("severity", "Medium")
            rem = v.get("remediation") or f"Apply vendor security update for {cve_id}."
            prio = "CRITICAL" if sev == "Critical" else ("HIGH" if sev == "High" else "MEDIUM")
            rem_key = (cve_id, rem)
            if rem_key in seen_rem_keys:
                continue
            seen_rem_keys.add(rem_key)
            affected_hosts = list(set(v2["hostname"] for v2 in confirmed_vulns if v2.get("cve_id") == cve_id))
            recs.append({
                "priority": prio,
                "action": f"Remediate Confirmed Vulnerability: [{cve_id}] ({v.get('cvss_version', 'CVSS')} {v.get('cvss', '?')})",
                "details": (
                    f"{rem} "
                    f"Affected host(s): {', '.join(affected_hosts)}. "
                    f"Evidence: {v.get('matching_reason', 'Product and version confirmed via service banner.')} "
                    f"Limitation: {v.get('verification_limitations', 'Apply patch and verify via local audit.')}"
                )
            })

        # 2. Potential matches — require verification before acting
        potential_vulns = [v for v in vulns if v.get("match_status") == "POTENTIAL"]
        if potential_vulns:
            p_cves = sorted(set(v.get("cve_id", "") for v in potential_vulns))
            p_hosts = sorted(set(v["hostname"] for v in potential_vulns))
            recs.append({
                "priority": "MEDIUM",
                "action": "Audit Required: Verify Candidate Vulnerability Matches",
                "details": (
                    f"The following CVE(s) are candidate matches that require local patch-level audit before taking remediation action: "
                    f"{', '.join(p_cves)} on host(s): {', '.join(p_hosts)}. "
                    "Service banners suggest possible applicability but exact patch version must be confirmed."
                )
            })

        # 3. Exposed sensitive ports
        exposed_ports = [s for s in services if s.get("port") in [445, 3389, 21, 23]]
        if exposed_ports:
            exp_hosts = sorted(set(s["hostname"] for s in exposed_ports))
            recs.append({
                "priority": "HIGH",
                "action": "Restrict Unauthenticated Access to Sensitive Administrative Ports",
                "details": (
                    f"Firewall rules should block external access to SMB (445), RDP (3389), Telnet (23) and FTP (21) "
                    f"on host(s): {', '.join(exp_hosts)}. These services are commonly exploited for lateral movement."
                )
            })

        # 4. Legacy/known-backdoored service versions
        legacy_srvs = [s for s in services if "vsftpd 2.3.4" in s.get("version", "") or "UnrealIRCd" in s.get("version", "") or "ProFTPD 1.3.1" in s.get("version", "")]
        if legacy_srvs:
            leg_hosts = sorted(set(s["hostname"] for s in legacy_srvs))
            recs.append({
                "priority": "HIGH",
                "action": "Upgrade Known-Backdoored Legacy Software",
                "details": (
                    f"Services matching known-backdoored versions (vsftpd 2.3.4, UnrealIRCd, ProFTPD 1.3.1) detected "
                    f"on host(s): {', '.join(leg_hosts)}. Upgrade to patched versions and verify binary checksum."
                )
            })

        # 5. High-risk asset isolation
        crit_assets = [a for a in assets if a.get("risk_level") in ["Critical", "High"]]
        if crit_assets:
            recs.append({
                "priority": "HIGH",
                "action": "Isolate High-Risk Assets into Restricted Network Segment",
                "details": (
                    f"Host(s) {', '.join(a['hostname'] for a in crit_assets)} carry a Critical or High custom risk score. "
                    "Place them into an isolated VLAN or apply micro-segmentation until confirmed vulnerabilities are patched."
                )
            })

        return recs

    def generate_vulnerabilities_csv(self, role=None):
        """
        Generates a downloadable CSV string of vulnerability findings from the latest Twin state.
        Includes CVE ID, Title, Severity, CVSS, Finding Status, Host, IP, Port, Evidence, and Remediation.
        Applies role-based redaction (e.g. VIEWER gets sanitized IP/MAC identifiers).
        """
        import csv
        import io

        state = self.get_role_filtered_state(role) if role else self.twin_state
        vulns = state.get("vulnerabilities", [])
        output = io.StringIO()
        fieldnames = [
            "cve_id",
            "title",
            "match_status",
            "severity",
            "cvss",
            "cvss_version",
            "hostname",
            "ip_address",
            "asset_id",
            "port",
            "protocol",
            "affected_service",
            "affected_version",
            "detected_product",
            "detected_version",
            "evidence_source",
            "matching_reason",
            "remediation",
            "verification_limitations"
        ]
        writer = csv.DictWriter(output, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for v in vulns:
            row = {k: v.get(k, "") for k in fieldnames}
            for k in row:
                if row[k] is None:
                    row[k] = ""
            writer.writerow(row)
        return output.getvalue()

    def generate_assessment_report_html(self, role=None, sim_eval=None, sim_meta=None, baseline_comparison=None):
        """
        Module 14: Cyber Twin Security Assessment HTML Report Generator.
        Generates comprehensive, auditable HTML security reports using latest twin state.
        Clearly distinguishes CONFIRMED from POTENTIAL and UNVERIFIED findings.
        Includes full deterministic risk scoring methodology and technical limitations.
        Applies role-based redaction (e.g. VIEWER gets sanitized IP/MAC identifiers).
        """
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        state = self.get_role_filtered_state(role) if role else self.twin_state
        assets = state.get("assets", [])
        services = state.get("services", [])
        vulns = state.get("vulnerabilities", [])

        confirmed_vulns = [v for v in vulns if v.get("match_status") == "CONFIRMED" or "match_status" not in v]
        potential_vulns = [v for v in vulns if v.get("match_status") == "POTENTIAL"]
        unverified_vulns = [v for v in state.get("evaluated_findings", []) if v.get("match_status") == "UNVERIFIED"]

        avg_risk = round(sum([a.get("risk_score", 0.0) for a in assets]) / len(assets), 1) if assets else 0.0

        asset_rows = "".join([
            f"""<tr>
                <td><code>{a.get('asset_id', '')}</code></td>
                <td><b>{a.get('hostname', '')}</b></td>
                <td>{a.get('ip_address', '')}</td>
                <td>{a.get('os', '')}</td>
                <td><span class="badge" style="background:#1e293b; color:{'#a78bfa' if a.get('evidence_type') == 'SYNTHETIC_ATTACKER' else ('#facc15' if a.get('is_synthetic') else '#34d399')}; border:1px solid currentColor;">{a.get('evidence_type', 'AUTHENTIC_SCAN').replace('_', ' ')}</span></td>
                <td><span class="badge badge-{str(a.get('importance', 'Medium')).lower()}">{a.get('importance', 'Medium')}</span></td>
                <td>{a.get('reachability_status', 'reachable')}</td>
                <td><span class="badge badge-{str(a.get('risk_level', 'Low')).lower()}">{a.get('risk_level', 'Low')}</span></td>
                <td><b>{a.get('risk_score', 0.0)}</b> / 100</td>
            </tr>"""
            for a in assets
        ]) or "<tr><td colspan='9' style='text-align:center; color:#94a3b8;'>No monitored assets loaded in current digital twin state.</td></tr>"

        def format_vuln_row(v):
            ms = v.get("match_status", "CONFIRMED")
            ms_badge = f'<span class="badge badge-{"confirmed" if ms == "CONFIRMED" else ("potential" if ms == "POTENTIAL" else "unverified")}">{ms}</span>'
            sev = v.get("severity", "Medium")
            sev_badge = f'<span class="badge badge-{sev.lower()}">{sev}</span>'
            cvss_str = f"{v.get('cvss_version', '')} {v.get('cvss', 0.0)}".strip()
            port_info = f"Port {v.get('port')}/{v.get('protocol', 'TCP')}" if v.get("port") else "Host Level"
            prod_info = f"{v.get('detected_product', '')} {v.get('detected_version', '')}".strip() or "No banner"
            limit_html = f"<div class='limit-note'>⚠️ <b>Limitation:</b> {v.get('verification_limitations')}</div>" if v.get("verification_limitations") else ""

            return f"""<tr>
                <td><b>{v.get('cve_id', 'CVE')}</b><br><small>{v.get('title', '')}</small></td>
                <td>{v.get('hostname', '')}<br><small>({v.get('ip_address', '')})</small></td>
                <td>{port_info}<br><small>{v.get('affected_service', '')}</small></td>
                <td>{sev_badge}<br><small>{cvss_str}</small></td>
                <td>{ms_badge}</td>
                <td><b>Observed:</b> {prod_info}<br><small>{v.get('matching_reason', '')}</small>{limit_html}</td>
                <td><small>{v.get('remediation', 'Apply latest vendor security patch.')}</small></td>
            </tr>"""

        confirmed_rows = "".join([format_vuln_row(v) for v in confirmed_vulns]) if confirmed_vulns else "<tr><td colspan='7' style='text-align:center; color:#94a3b8;'>No confirmed vulnerabilities detected in the current twin state.</td></tr>"
        potential_rows = "".join([format_vuln_row(v) for v in potential_vulns]) if potential_vulns else "<tr><td colspan='7' style='text-align:center; color:#94a3b8;'>No potential vulnerabilities detected.</td></tr>"

        # Fetch simulation and benchmark context if not explicitly passed
        active_eval = sim_eval if sim_eval is not None else getattr(self, "last_simulation_eval", None)
        active_meta = sim_meta if sim_meta is not None else getattr(self, "last_simulation_meta", None)
        active_bench = baseline_comparison if baseline_comparison is not None else getattr(self, "last_baseline_comparison", None)

        # Asset map for role-sanitized label resolution
        asset_label_map = {str(a.get("asset_id")): f"{a.get('hostname')} ({a.get('ip_address')})" for a in assets}

        # ── Build Simulation Section HTML ──
        if active_eval:
            outcome_cat = active_eval.get("outcome_category", "UNKNOWN")
            outcome_title = active_eval.get("outcome_title", "Simulation Evaluated")
            outcome_expl = active_eval.get("outcome_explanation", "")
            succ_rate = active_eval.get("success_rate", 0.0)
            avg_steps = active_eval.get("avg_steps", 0.0)
            entry_id = (active_eval.get("entry_node") or "").replace("asset:", "")
            target_id = (active_eval.get("target_node") or "").replace("asset:", "")
            entry_display = asset_label_map.get(entry_id, entry_id)
            target_display = asset_label_map.get(target_id, target_id)

            badge_color = "#34d399" if outcome_cat == "VALID_PATH_FOUND" else ("#facc15" if outcome_cat == "NO_TOPOLOGICAL_PATH" else "#f87171")
            
            # Format confirmed path if present
            path_nodes = active_eval.get("evaluated_path", [])
            if outcome_cat == "VALID_PATH_FOUND" and len(path_nodes) > 1:
                hops_html = " ➔ ".join([f"<b style='color:#38bdf8;'>{asset_label_map.get(p.replace('asset:', ''), p)}</b>" for p in path_nodes])
                path_block = f"""<div style='background:#0f172a; border-left:4px solid #10b981; padding:10px 14px; border-radius:4px; margin:10px 0;'>
                    <b style='color:#34d399;'>Confirmed Compromise Traversal Path ({len(path_nodes)-1} Hops):</b><br>
                    <div style='margin-top:4px; font-family:monospace; font-size:0.9rem;'>{hops_html}</div>
                </div>"""
            elif outcome_cat == "NO_TOPOLOGICAL_PATH":
                path_block = "<div class='callout' style='border-left-color:#34d399;'><b>Defensive Segmentation Active:</b> No traversal route exists between the selected entry and target due to network isolation/firewall boundary rules.</div>"
            elif outcome_cat == "INSUFFICIENT_ENDPOINTS":
                path_block = "<div class='callout' style='border-left-color:#94a3b8;'><b>Single Discovered Host:</b> Attack simulation was paused because lateral movement models propagation between 2 distinct hosts. Discovered host was successfully modeled.</div>"
            else:
                path_block = f"<div class='callout' style='border-left-color:#f87171;'><b>Simulation Status:</b> {outcome_expl}</div>"

            meta_info = ""
            if active_meta:
                meta_info = f" | Episodes: {active_meta.get('episodes', 50)} | α={active_meta.get('alpha', 0.1)} | γ={active_meta.get('gamma', 0.9)} | Duration: {active_meta.get('duration', 0)}s"

            simulation_section_html = f"""
            <div style="background:#131c2e; border:1px solid #1e293b; border-radius:8px; padding:16px 20px; margin:14px 0;">
                <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px; margin-bottom:10px;">
                    <div><b>Infiltration Entry:</b> <span style="color:#facc15;">{entry_display}</span> &nbsp;|&nbsp; <b>Destination Target:</b> <span style="color:#f87171;">{target_display}</span></div>
                    <div><span class="badge" style="background:rgba(255,255,255,0.1); color:{badge_color}; border:1px solid {badge_color};">{outcome_cat}</span></div>
                </div>
                <div style="font-size:0.85rem; color:#cbd5e1; margin-bottom:8px;">
                    <b>Outcome:</b> {outcome_title} — {outcome_expl}
                </div>
                <div style="font-size:0.8rem; color:#94a3b8;">
                    <b>Evaluated Success Rate:</b> <b style="color:{badge_color};">{succ_rate}%</b> | <b>Average Traversal Steps:</b> {avg_steps}{meta_info}
                </div>
                {path_block}
            </div>
            """
            sim_endpoint_badge = f"<span style='color:#34d399;'>✓ Selected</span> ({entry_display} ➔ {target_display})"
            sim_run_badge = f"<span style='color:{badge_color};'>✓ Evaluated ({outcome_cat})</span>"
        else:
            simulation_section_html = "<div class='callout'>No lateral attack simulation has been executed in the current session. Run a simulation on the AI Attack Simulation page to incorporate dynamic traversal metrics into this report.</div>"
            sim_endpoint_badge = "<span style='color:#94a3b8;'>⏳ Pending Run</span>"
            sim_run_badge = "<span style='color:#94a3b8;'>⏳ Pending Run</span>"

        # ── Build Algorithm Comparison HTML ──
        if active_bench and isinstance(active_bench, list) and len(active_bench) > 0:
            bench_rows = "".join([
                f"""<tr>
                    <td><b>{b.get('algorithm', '')}</b></td>
                    <td><span class="badge" style="background:#1e293b; color:#38bdf8;">{'REINFORCEMENT LEARNING' if 'Q-Learning' in b.get('algorithm','') else 'GRAPH SHORTEST-PATH'}</span></td>
                    <td>{'<span class="badge badge-confirmed">YES (COMPROMISED)</span>' if b.get('target_reached') else '<span class="badge badge-unverified">NO (BLOCKED)</span>'}</td>
                    <td>{b.get('path_hops', b.get('length', 0))} Hops</td>
                    <td>{round(float(b.get('time_taken_sec', 0.0))*1000, 2)} ms</td>
                    <td><b>{b.get('cost', b.get('metric_value', 'N/A'))}</b></td>
                </tr>"""
                for b in active_bench
            ])
            comparison_section_html = f"""
            <table>
                <tr>
                    <th>Algorithm</th>
                    <th>Computational Paradigm</th>
                    <th>Target Compromised</th>
                    <th>Path Length / Hops</th>
                    <th>Execution Time</th>
                    <th>Metric / Cumulative Score</th>
                </tr>
                {bench_rows}
            </table>
            <p style="font-size:0.8rem; color:#94a3b8; margin-top:-10px;">
                BFS finds topological shortest hop count; Dijkstra evaluates minimum cumulative edge traversal resistance; Tabular Q-Learning learns dynamic reward maximization and privilege state transitions (NONE ➔ USER ➔ ROOT).
            </p>
            """
            bench_run_badge = "<span style='color:#34d399;'>✓ Compared</span> (Q-Learning vs. BFS vs. Dijkstra)"
        else:
            comparison_section_html = "<div class='callout'>Baseline pathfinding comparison (BFS vs. Dijkstra vs. Q-Learning) not yet executed for active endpoints.</div>"
            bench_run_badge = "<span style='color:#94a3b8;'>⏳ Pending Run</span>"

        # ── Build Prioritized Recommendations HTML ──
        recs = self.get_security_recommendations()
        if recs:
            rec_rows = "".join([
                f"""<tr>
                    <td><span class="badge badge-{'critical' if r.get('priority')=='CRITICAL' else ('high' if r.get('priority')=='HIGH' else 'medium')}">{r.get('priority')}</span></td>
                    <td><b>{r.get('action')}</b></td>
                    <td><code>{asset_label_map.get(str(r.get('target_asset')), str(r.get('target_asset')))}</code></td>
                    <td><small>{r.get('details')}</small></td>
                </tr>"""
                for r in recs[:8]
            ])
            recommendations_section_html = f"""
            <table>
                <tr>
                    <th>Priority</th>
                    <th>Recommended Defensive Action</th>
                    <th>Target Host</th>
                    <th>Remediation Details & Justification</th>
                </tr>
                {rec_rows}
            </table>
            """
        else:
            recommendations_section_html = "<div class='callout'>No automated security recommendations generated for current twin state.</div>"
        
        html_content = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
    <title>CyberTwinAI Security Assessment & Risk Intelligence Report</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; background-color: #0b0f19; color: #e2e8f0; padding: 32px; line-height: 1.5; }}
        h1 {{ color: #38bdf8; border-bottom: 2px solid #334155; padding-bottom: 12px; margin-bottom: 16px; font-size: 1.8rem; }}
        h2 {{ color: #60a5fa; margin-top: 32px; margin-bottom: 12px; font-size: 1.3rem; border-bottom: 1px solid #1e293b; padding-bottom: 6px; }}
        h3 {{ color: #cbd5e1; margin-top: 20px; font-size: 1.05rem; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 12px; margin-bottom: 24px; font-size: 0.88rem; }}
        th, td {{ border: 1px solid #334155; padding: 10px 12px; text-align: left; vertical-align: top; }}
        th {{ background-color: #1e293b; color: #38bdf8; font-weight: 600; text-transform: uppercase; font-size: 0.78rem; letter-spacing: 0.5px; }}
        tr:nth-child(even) {{ background-color: #0f172a; }}
        tr:hover {{ background-color: #1a2234; }}
        .summary-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; margin: 18px 0; }}
        .summary-card {{ background: #1e293b; padding: 14px 18px; border-radius: 8px; border: 1px solid #334155; }}
        .summary-card .label {{ font-size: 0.75rem; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.5px; font-weight: 600; }}
        .summary-card .value {{ font-size: 1.6rem; color: #ffffff; font-weight: 700; margin-top: 4px; font-family: monospace; }}
        .callout {{ background: #0f172a; border-left: 4px solid #38bdf8; padding: 14px 18px; border-radius: 4px; margin: 16px 0; font-size: 0.88rem; }}
        .methodology {{ background: #131c2e; border: 1px solid #1e293b; border-radius: 8px; padding: 16px 20px; margin: 16px 0; font-size: 0.88rem; }}
        .methodology code {{ background: #0b0f19; padding: 2px 6px; border-radius: 4px; color: #38bdf8; font-family: monospace; }}
        .badge {{ display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 0.72rem; font-weight: 700; text-transform: uppercase; }}
        .badge-confirmed {{ background: rgba(16,185,129,0.2); color: #34d399; border: 1px solid #059669; }}
        .badge-potential {{ background: rgba(245,158,11,0.2); color: #facc15; border: 1px solid #d97706; }}
        .badge-unverified {{ background: rgba(100,116,139,0.2); color: #94a3b8; border: 1px solid #475569; }}
        .badge-critical {{ background: rgba(239,68,68,0.2); color: #f87171; border: 1px solid #dc2626; }}
        .badge-high {{ background: rgba(249,115,22,0.2); color: #fb923c; border: 1px solid #ea580c; }}
        .badge-medium {{ background: rgba(234,179,8,0.2); color: #facc15; border: 1px solid #ca8a04; }}
        .badge-low {{ background: rgba(34,197,94,0.2); color: #4ade80; border: 1px solid #16a34a; }}
        .badge-moderate {{ background: rgba(59,130,246,0.2); color: #60a5fa; border: 1px solid #2563eb; }}
        .limit-note {{ color: #fb923c; font-size: 0.78rem; margin-top: 4px; }}
        code {{ background: #1e293b; padding: 2px 6px; border-radius: 4px; color: #38bdf8; font-family: monospace; font-size: 0.85rem; }}
    </style>
</head>
<body>
    <h1>🛡️ CyberTwinAI — Executive Security Assessment & Risk Intelligence Report</h1>
    
    <div class="summary-grid">
        <div class="summary-card">
            <div class="label">Report Generated</div>
            <div class="value" style="font-size:1.05rem; color:#38bdf8;">{now}</div>
        </div>
        <div class="summary-card">
            <div class="label">Digital Twin Version</div>
            <div class="value" style="color:#ffffff;">v{self.twin_version}</div>
        </div>
        <div class="summary-card">
            <div class="label">Monitored Assets</div>
            <div class="value" style="color:#38bdf8;">{len(assets)}</div>
        </div>
        <div class="summary-card">
            <div class="label">Open Ports Discovered</div>
            <div class="value" style="color:#60a5fa;">{len(services)}</div>
        </div>
        <div class="summary-card">
            <div class="label">Confirmed Vulnerabilities</div>
            <div class="value" style="color:#34d399;">{len(confirmed_vulns)}</div>
        </div>
        <div class="summary-card">
            <div class="label">Potential (Audit Req.)</div>
            <div class="value" style="color:#facc15;">{len(potential_vulns)}</div>
        </div>
        <div class="summary-card">
            <div class="label">Network Average Risk</div>
            <div class="value" style="color:#fb923c;">{avg_risk} <span style="font-size:0.8rem; color:#94a3b8;">/ 100</span></div>
        </div>
    </div>

    <div class="callout">
        <b>Data Provenance & Source:</b> Generated from active digital twin state mode: <code>{self.active_mode}</code> 
        (Source: <code>{self.active_source}</code>, Last Import: <code>{self.last_import_timestamp or 'Initial Baseline'}</code>).
    </div>

    <h2>📐 Deterministic Risk Scoring Methodology & Technical Limitations</h2>
    <div class="methodology">
        <p><b>Deterministic Risk Formulation:</b><br>
        <code>Host Risk = min(100.0, (VulnPts + PortExposurePts + CritServicePts) × AssetImportance × Confidence × Reachability)</code></p>
        <ul>
            <li><b>Vulnerability Weighting (Max 55.0 pts):</b> Based on highest CVSS score among detected findings. 
                <code>CONFIRMED</code> findings receive full 5.5× CVSS weight (max 55.0). 
                <code>POTENTIAL</code> findings (version evidence ambiguous or absent) receive 50% weight (2.75× CVSS, max 27.5). 
                <code>UNVERIFIED</code> findings contribute 0.0 points.</li>
            <li><b>Port Exposure (Max 15.0 pts):</b> <code>min(OpenPorts × 3.5, 15.0)</code> reflecting attack surface breadth.</li>
            <li><b>Critical Service Exposure (+15.0 pts):</b> Added when administrative or database listener services (SSH, Telnet, FTP, SMB, RDP, MySQL, IRC) are exposed.</li>
            <li><b>Multipliers:</b> Asset Criticality (Critical: 1.25×, High: 1.15×, Medium: 1.0×, Low: 0.85×) | Reachability (Reachable: 1.0×, Unknown: 0.5×, Isolated: 0.1×) | Confidence factor (0.0 to 1.0).</li>
        </ul>
        <p><b>Technical Boundaries & Limitations:</b></p>
        <ol style="margin-bottom:0; padding-left:20px; color:#cbd5e1;">
            <li><b>Passive Banner Fingerprinting:</b> Vulnerability detection correlates service banners, CPEs, and declared software versions from Nmap probes against authoritative NVD CVE catalogs. It does not perform active exploit verification or local patch backport audits (e.g., vendor backported security fixes without version changes).</li>
            <li><b>Subnet-Level Reachability:</b> Topological reachability is evaluated at Layer 2/3 subnet boundaries. Endpoint-level host firewalls (e.g. Windows Defender, iptables) or zero-trust microsegmentation rules outside the twin configuration may further constrain attack paths.</li>
            <li><b>Relative Defensive Prioritization:</b> The 0–100 host risk score is a deterministic relative risk index engineered for enterprise defensive remediation prioritization, strictly distinct from raw 0–10 CVSS base metrics.</li>
        </ol>
    </div>

    <h2>🖥️ Monitored Assets & Risk Posture Overview</h2>
    <table>
        <tr>
            <th>Asset ID</th>
            <th>Hostname</th>
            <th>IP Address</th>
            <th>Operating System</th>
            <th>Evidence Classification</th>
            <th>Importance</th>
            <th>Reachability</th>
            <th>Risk Level</th>
            <th>Risk Score</th>
        </tr>
        {asset_rows}
    </table>

    <h2>🎯 Confirmed Vulnerability Findings</h2>
    <p style="font-size:0.85rem; color:#94a3b8; margin-top:-6px;">
        Findings where both software product and exact vulnerable version (or version range) have been verified through banner evidence.
    </p>
    <table>
        <tr>
            <th>CVE ID & Title</th>
            <th>Affected Host</th>
            <th>Service / Port</th>
            <th>Severity (CVSS)</th>
            <th>Status</th>
            <th>Observed Evidence & Match Reason</th>
            <th>Recommended Remediation</th>
        </tr>
        {confirmed_rows}
    </table>

    <h2>⚠️ Potential Vulnerability Findings (Local Verification Required)</h2>
    <p style="font-size:0.85rem; color:#94a3b8; margin-top:-6px;">
        Findings where the product family was identified but version evidence was absent, unconfirmed, or reported solely via an external scan file without local service banner corroboration.
    </p>
    <table>
        <tr>
            <th>CVE ID & Title</th>
            <th>Affected Host</th>
            <th>Service / Port</th>
            <th>Severity (CVSS)</th>
            <th>Status</th>
            <th>Observed Evidence & Limitations</th>
            <th>Recommended Remediation</th>
        </tr>
        {potential_rows}
    </table>

    <!-- ── Section 4: AI Attack Simulation & Lateral Traversal ──────────────── -->
    <h2>🎯 AI Attack Simulation & Lateral Traversal Analysis</h2>
    {simulation_section_html}

    <!-- ── Section 5: Algorithm Comparison Benchmark ────────────────────────── -->
    <h2>⚖️ Pathfinding Algorithm Comparison (RL vs. BFS vs. Dijkstra)</h2>
    {comparison_section_html}

    <!-- ── Section 6: Prioritized Defensive Recommendations ──────────────────── -->
    <h2>🛡️ Prioritized Defensive Recommendations</h2>
    {recommendations_section_html}

    <!-- ── Section 7: End-to-End Workflow & Provenance Disclosure ────────────── -->
    <h2>📋 End-to-End Workflow Verification & Provenance Disclosure</h2>
    <div class="methodology">
        <p><b>Digital Twin Assessment Verification Status:</b></p>
        <ul style="margin-bottom:8px;">
            <li><b>Stage A — Observation Ingestion:</b> <span style="color:#34d399;">✓ Verified</span> ({self.active_source} | Mode: {self.active_mode})</li>
            <li><b>Stage B — Digital Twin Model:</b> <span style="color:#34d399;">✓ Built v{self.twin_version}</span> ({len(assets)} assets, {len(services)} services)</li>
            <li><b>Stage C — Topological Graph:</b> <span style="color:#34d399;">✓ Modeled</span> (Subnet reachability & Layer 2/3 boundaries)</li>
            <li><b>Stage D — Vulnerability Matching:</b> <span style="color:#34d399;">✓ Evaluated</span> ({len(confirmed_vulns)} confirmed, {len(potential_vulns)} candidate findings)</li>
            <li><b>Stage E — Endpoint Selection:</b> {sim_endpoint_badge}</li>
            <li><b>Stage F — Attack Simulation:</b> {sim_run_badge}</li>
            <li><b>Stage G — Algorithm Comparison:</b> {bench_run_badge}</li>
            <li><b>Stage H — Assessment Report:</b> <span style="color:#34d399;">✓ Compiled</span> (Timestamp: {now})</li>
        </ul>
        <p><b>Algorithmic & AI Provenance Disclosure:</b></p>
        <p style="color:#94a3b8; font-size:0.82rem; line-height:1.6; margin-bottom:0;">
            All attack simulations operate strictly as tabular Q-learning reinforcement learning on local graph representations. 
            Vulnerability detection correlates service metadata against authoritative NVD CVE dictionaries via deterministic regex matching. 
            Shortest-path baselines are evaluated deterministically via NetworkX BFS and Dijkstra algorithms. 
            No external cloud LLM APIs, live packet generation, or physical socket exploitation are executed.
        </p>
    </div>
</body>
</html>
        """
        return html_content

    def get_digital_twin_state(self):
        return self.twin_state

    def get_twin_fingerprint(self):
        """Returns deterministic fingerprint of current Digital Twin state."""
        from backend.ai.attack_simulator import QAttackAgent
        return QAttackAgent.compute_fingerprint(self.get_digital_twin_state())
