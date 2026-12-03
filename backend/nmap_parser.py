"""
Module for importing and parsing Nmap XML discovery scans (data/scan.xml).
Converts XML host, port, service, and OS data into CyberTwin Digital Twin assets.
Provides strict structural validation, deduplication, error handling, and import statistics.
"""

import os
import xml.etree.ElementTree as ET
from datetime import datetime


class NmapXMLParser:
    """
    Module for importing and validating Nmap XML discovery scans.
    Converts XML host, port, service, and OS data into CyberTwin Digital Twin assets.
    """

    last_error = None
    last_warnings = []
    last_stats = {}

    @classmethod
    def validate_and_parse(cls, xml_filepath=None):
        """
        Validates the structure and content of an Nmap XML scan file and extracts assets.

        Returns a dictionary:
        {
            "success": bool,
            "assets": list of asset dicts,
            "error": str or None,
            "warnings": list of warning strings,
            "stats": dict of summary metrics
        }
        """
        if xml_filepath is None:
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            xml_filepath = os.path.join(base_dir, "data", "scan.xml")

        # 1. Existence Check
        if not os.path.exists(xml_filepath):
            err = f"File Not Found Error: XML file '{xml_filepath}' does not exist."
            cls.last_error = err
            cls.last_warnings = []
            cls.last_stats = {}
            return {"success": False, "assets": [], "error": err, "warnings": [], "stats": {}}

        # 2. Empty File Check (0 bytes)
        try:
            if os.path.getsize(xml_filepath) == 0:
                err = f"Empty XML File: File '{os.path.basename(xml_filepath)}' contains 0 bytes."
                cls.last_error = err
                cls.last_warnings = []
                cls.last_stats = {}
                return {"success": False, "assets": [], "error": err, "warnings": [], "stats": {}}
        except OSError as oe:
            err = f"File Read Error: Unable to access '{xml_filepath}' ({str(oe)})."
            cls.last_error = err
            return {"success": False, "assets": [], "error": err, "warnings": [], "stats": {}}

        # 3. XML Parsing & Syntax Validation
        try:
            tree = ET.parse(xml_filepath)
            root = tree.getroot()
        except ET.ParseError as pe:
            line, col = (pe.position[0], pe.position[1]) if hasattr(pe, "position") and pe.position else ("?", "?")
            err = f"XML Syntax Error: Malformed XML structure in '{os.path.basename(xml_filepath)}' at line {line}, col {col} ({str(pe)})."
            cls.last_error = err
            cls.last_warnings = []
            cls.last_stats = {}
            return {"success": False, "assets": [], "error": err, "warnings": [], "stats": {}}
        except Exception as e:
            err = f"XML Read Error: Failed to parse '{os.path.basename(xml_filepath)}' ({str(e)})."
            cls.last_error = err
            cls.last_warnings = []
            cls.last_stats = {}
            return {"success": False, "assets": [], "error": err, "warnings": [], "stats": {}}

        # 4. XML Root Element Validation
        if root.tag not in ["nmaprun", "nmapoutput"]:
            err = f"Invalid XML Schema: Root element is <{root.tag}> instead of <nmaprun>. The file does not appear to be an Nmap XML scan export."
            cls.last_error = err
            cls.last_warnings = []
            cls.last_stats = {}
            return {"success": False, "assets": [], "error": err, "warnings": [], "stats": {}}

        # 5. Host Elements Validation
        host_nodes = root.findall("host")
        if not host_nodes:
            err = f"Empty Scan Result: No <host> elements found in '{os.path.basename(xml_filepath)}'. The scan contains no target host records."
            cls.last_error = err
            cls.last_warnings = []
            cls.last_stats = {}
            return {"success": False, "assets": [], "error": err, "warnings": [], "stats": {}}

        assets_by_ip = {}
        warnings = []
        down_hosts_count = 0
        missing_ip_count = 0
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        for host in host_nodes:
            # Check host status
            status_elem = host.find("status")
            if status_elem is not None and status_elem.get("state") != "up":
                down_hosts_count += 1
                continue

            # Extract IP & MAC addresses
            ip_addr = "0.0.0.0"
            mac_addr = "00:00:00:00:00:00"
            for addr in host.findall("address"):
                addr_type = addr.get("addrtype")
                if addr_type == "ipv4":
                    ip_addr = addr.get("addr")
                elif addr_type == "ipv6" and (ip_addr == "0.0.0.0" or not ip_addr):
                    ip_addr = addr.get("addr")
                elif addr_type == "mac":
                    mac_addr = addr.get("addr")

            if not ip_addr or ip_addr == "0.0.0.0":
                missing_ip_count += 1
                continue

            # Extract Hostname (without fabricating fake hostnames)
            hostname = f"host-{ip_addr.replace('.', '-')}.local"
            hostnames_elem = host.find("hostnames")
            if hostnames_elem is not None:
                h_node = hostnames_elem.find("hostname")
                if h_node is not None and h_node.get("name"):
                    raw_h = h_node.get("name").strip()
                    if raw_h:
                        hostname = raw_h

            # Extract Operating System info
            os_name = "Unknown OS"
            os_elem = host.find("os")
            if os_elem is not None:
                os_match = os_elem.find("osmatch")
                if os_match is not None and os_match.get("name"):
                    os_name = os_match.get("name")

            # Fallback OS check from service ostype/cpe
            if os_name == "Unknown OS":
                for port in host.findall(".//port"):
                    srv = port.find("service")
                    if srv is not None:
                        ostype = srv.get("ostype")
                        if ostype:
                            os_name = f"{ostype.capitalize()} OS"
                            break
                        cpe = srv.find("cpe")
                        if cpe is not None and cpe.text and "linux" in cpe.text.lower():
                            os_name = "Linux OS"
                            break

            # Extract Open Ports & Services
            asset_ports = []
            seen_ports_on_host = set()
            ports_elem = host.find("ports")
            if ports_elem is not None:
                for port in ports_elem.findall("port"):
                    port_id = port.get("portid")
                    if not port_id or not str(port_id).isdigit():
                        continue
                    port_num = int(port_id)
                    if port_num < 1 or port_num > 65535:
                        continue

                    protocol = port.get("protocol", "tcp").upper()
                    if protocol not in ["TCP", "UDP", "SCTP"]:
                        protocol = "TCP"

                    state_elem = port.find("state")
                    if state_elem is None or state_elem.get("state") != "open":
                        continue

                    port_key = (port_num, protocol)
                    if port_key in seen_ports_on_host:
                        continue
                    seen_ports_on_host.add(port_key)

                    srv_elem = port.find("service")
                    srv_name = "unknown"
                    srv_version = ""

                    if srv_elem is not None:
                        srv_name = srv_elem.get("name", "unknown")
                        product = srv_elem.get("product", "")
                        version = srv_elem.get("version", "")
                        extrainfo = srv_elem.get("extrainfo", "")

                        version_parts = [p.strip() for p in [product, version, extrainfo] if p and p.strip()]
                        if version_parts:
                            srv_version = " ".join(version_parts)
                        else:
                            srv_version = ""

                    asset_ports.append({
                        "port": port_num,
                        "protocol": protocol,
                        "state": "Open",
                        "service": srv_name.upper() if len(srv_name) <= 4 else srv_name.capitalize(),
                        "version": srv_version
                    })

            # Check if this IP was already encountered in this scan (duplicate host entry in XML)
            if ip_addr in assets_by_ip:
                existing_asset = assets_by_ip[ip_addr]
                warnings.append(f"Duplicate host entry for IP '{ip_addr}' in scan XML; combined open port records.")
                existing_port_keys = {(p["port"], p["protocol"]) for p in existing_asset["ports"]}
                for p in asset_ports:
                    if (p["port"], p["protocol"]) not in existing_port_keys:
                        existing_asset["ports"].append(p)
                        existing_port_keys.add((p["port"], p["protocol"]))
                if existing_asset["os"] == "Unknown OS" and os_name != "Unknown OS":
                    existing_asset["os"] = os_name
                if existing_asset["hostname"].startswith("host-") and not hostname.startswith("host-"):
                    existing_asset["hostname"] = hostname
                # Re-calculate device type and importance
                device_type = "Server" if len(existing_asset["ports"]) > 3 or "server" in existing_asset["hostname"].lower() else "Workstation"
                existing_asset["device_type"] = device_type
                if "server" in existing_asset["hostname"].lower() or len(existing_asset["ports"]) > 10 or any(p["port"] in [3306, 5432, 1521, 8080, 6667] for p in existing_asset["ports"]):
                    existing_asset["importance"] = "Critical"
                    existing_asset["asset_criticality"] = "Critical"
                elif device_type == "Server" or len(existing_asset["ports"]) > 3:
                    existing_asset["importance"] = "High"
                    existing_asset["asset_criticality"] = "High"
                continue

            device_type = "Server" if len(asset_ports) > 3 or "server" in hostname.lower() else "Workstation"
            asset_id = f"AST-{ip_addr.replace('.', '')}"

            if "server" in hostname.lower() or len(asset_ports) > 10 or any(p["port"] in [3306, 5432, 1521, 8080, 6667] for p in asset_ports):
                criticality = "Critical"
            elif device_type == "Server" or len(asset_ports) > 3:
                criticality = "High"
            elif device_type == "Workstation":
                criticality = "Medium"
            else:
                criticality = "Low"

            asset_obj = {
                "asset_id": asset_id,
                "hostname": hostname,
                "ip_address": ip_addr,
                "mac_address": mac_addr,
                "device_type": device_type,
                "os": os_name,
                "status": "Online",
                "first_seen": now_str,
                "last_seen": now_str,
                "importance": criticality,
                "asset_criticality": criticality,
                "reachability_status": "reachable",
                "evidence_source": f"Nmap XML Scan ({os.path.basename(xml_filepath)})",
                "confidence": 1.0,
                "data_source": "IMPORTED_LAB_SCAN",
                "ports": asset_ports
            }
            assets_by_ip[ip_addr] = asset_obj

        imported_assets = list(assets_by_ip.values())

        if not imported_assets:
            reasons = []
            if down_hosts_count > 0:
                reasons.append(f"{down_hosts_count} host(s) reported status 'down'")
            if missing_ip_count > 0:
                reasons.append(f"{missing_ip_count} host(s) lacked valid IP addresses")
            detail = f" ({', '.join(reasons)})" if reasons else ""
            err = f"No Active Hosts Found: Scan contained {len(host_nodes)} host record(s), but none were eligible online assets{detail}."
            cls.last_error = err
            cls.last_warnings = warnings
            cls.last_stats = {}
            return {"success": False, "assets": [], "error": err, "warnings": warnings, "stats": {}}

        total_open_ports = sum(len(a["ports"]) for a in imported_assets)
        stats = {
            "hosts_discovered": len(imported_assets),
            "total_open_ports": total_open_ports,
            "hosts_with_open_ports": sum(1 for a in imported_assets if len(a["ports"]) > 0),
            "hosts_down": down_hosts_count
        }

        cls.last_error = None
        cls.last_warnings = warnings
        cls.last_stats = stats

        return {
            "success": True,
            "assets": imported_assets,
            "error": None,
            "warnings": warnings,
            "stats": stats
        }

    @classmethod
    def parse_scan_xml(cls, xml_filepath=None):
        """
        Backward-compatible parse method returning list of assets on success,
        or empty list on any validation or parsing failure.
        """
        res = cls.validate_and_parse(xml_filepath)
        return res["assets"] if res["success"] else []
