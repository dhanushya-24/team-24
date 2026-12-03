"""
Automated Test Suite for CyberTwinAI Phase 7:
Nmap Import Reliability, Structural Validation & Data Quality.

Verifies:
1. Valid Nmap XML parsing, statistics extraction, and summary generation.
2. Empty (0-byte) and malformed XML handling with clear, actionable diagnostics.
3. Invalid schema detection (non-Nmap XML).
4. Missing product/version banner handling without evidence fabrication.
5. Duplicate host handling within scans and merge/replace idempotency.
6. Atomic failure preservation of prior valid Digital Twin state.
7. Clean scan verification with zero fabricated active vulnerabilities.
8. Unauthorized RBAC role rejection on scan import.
"""

import os
import tempfile
import unittest
from backend.core import DigitalTwinEngine
from backend.nmap_parser import NmapXMLParser
from backend.security import PermissionDeniedError


class TestNmapReliabilityPhase7(unittest.TestCase):

    def setUp(self):
        self.temp_db = "data/test_phase7_temp.json"
        if os.path.exists(self.temp_db):
            os.remove(self.temp_db)
        self.engine = DigitalTwinEngine(data_filepath=self.temp_db)
        self.temp_files = []

    def tearDown(self):
        if os.path.exists(self.temp_db):
            os.remove(self.temp_db)
        for tf in self.temp_files:
            if os.path.exists(tf):
                try:
                    os.remove(tf)
                except OSError:
                    pass

    def _create_temp_xml(self, content):
        fd, path = tempfile.mkstemp(suffix=".xml", prefix="nmap_test_")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
        self.temp_files.append(path)
        return path

    def test_01_valid_nmap_xml_import(self):
        """Valid Nmap XML import succeeds and populates rich summary statistics."""
        valid_xml = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sV -sS 192.168.1.100" version="7.94">
  <host>
    <status state="up" reason="arp-response"/>
    <address addr="192.168.1.100" addrtype="ipv4"/>
    <address addr="00:11:22:33:44:55" addrtype="mac"/>
    <hostnames>
      <hostname name="web-prod-01.corp" type="user"/>
    </hostnames>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="Apache httpd" version="2.4.41" method="probed"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="open" reason="syn-ack"/>
        <service name="https" product="Apache httpd" version="2.4.41" extrainfo="OpenSSL/1.1.1d" method="probed"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""
        path = self._create_temp_xml(valid_xml)

        # 1. Test parser directly
        res = NmapXMLParser.validate_and_parse(path)
        self.assertTrue(res["success"])
        self.assertEqual(len(res["assets"]), 1)
        self.assertEqual(res["stats"]["hosts_discovered"], 1)
        self.assertEqual(res["stats"]["total_open_ports"], 2)

        # 2. Test engine import
        success = self.engine.import_nmap_scan_xml(path, replace_mode=True, role="ADMIN")
        self.assertTrue(success)
        self.assertEqual(self.engine.active_mode, "IMPORTED_SCAN_MODE")
        self.assertEqual(len(self.engine.twin_state["assets"]), 1)

        summary = self.engine.last_import_summary
        self.assertIsNotNone(summary)
        self.assertEqual(summary["status"], "SUCCESS")
        self.assertEqual(summary["assets_imported"], 1)
        self.assertEqual(summary["open_ports_count"], 2)

    def test_02_empty_xml_handling(self):
        """0-byte XML file fails gracefully with clear diagnosis and suggested next step."""
        empty_path = self._create_temp_xml("")

        # Parser
        res = NmapXMLParser.validate_and_parse(empty_path)
        self.assertFalse(res["success"])
        self.assertIn("Empty XML File", res["error"])

        # Engine import
        ok = self.engine.import_nmap_scan_xml(empty_path, role="ADMIN")
        self.assertFalse(ok)
        self.assertIn("Empty XML File", self.engine.last_error)
        self.assertEqual(self.engine.last_import_summary["status"], "FAILED")
        self.assertIn("0 bytes", self.engine.last_import_summary["suggested_action"])

    def test_03_malformed_and_invalid_schema_xml(self):
        """Malformed XML and non-Nmap XML exports are safely rejected with helpful guidance."""
        # 1. Truncated XML
        truncated = """<nmaprun><host><status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/><ports>"""
        t_path = self._create_temp_xml(truncated)
        res_t = NmapXMLParser.validate_and_parse(t_path)
        self.assertFalse(res_t["success"])
        self.assertIn("XML Syntax Error", res_t["error"])

        # 2. Non-Nmap XML root
        non_nmap = """<?xml version="1.0"?><inventory><device ip="10.0.0.1"/></inventory>"""
        nn_path = self._create_temp_xml(non_nmap)
        res_nn = NmapXMLParser.validate_and_parse(nn_path)
        self.assertFalse(res_nn["success"])
        self.assertIn("Invalid XML Schema", res_nn["error"])
        self.assertIn("<inventory>", res_nn["error"])

        # 3. Empty hosts
        no_hosts = """<?xml version="1.0"?><nmaprun scanner="nmap"></nmaprun>"""
        nh_path = self._create_temp_xml(no_hosts)
        res_nh = NmapXMLParser.validate_and_parse(nh_path)
        self.assertFalse(res_nh["success"])
        self.assertIn("No <host> elements", res_nh["error"])

    def test_04_missing_product_version_evidence_unfabricated(self):
        """Missing product names, versions, or service tags are not fabricated."""
        unversioned_xml = """<nmaprun scanner="nmap">
  <host>
    <status state="up"/>
    <address addr="10.10.10.5" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http"/>
      </port>
      <port protocol="tcp" portid="8080">
        <state state="open"/>
      </port>
    </ports>
  </host>
</nmaprun>"""
        path = self._create_temp_xml(unversioned_xml)
        res = NmapXMLParser.validate_and_parse(path)
        self.assertTrue(res["success"])

        asset = res["assets"][0]
        port80 = next(p for p in asset["ports"] if p["port"] == 80)
        port8080 = next(p for p in asset["ports"] if p["port"] == 8080)

        # Port 80 had service name "http" but no version or product
        self.assertEqual(port80["service"], "HTTP")
        self.assertEqual(port80["version"], "")

        # Port 8080 had no service element at all
        self.assertEqual(port8080["service"], "Unknown")
        self.assertEqual(port8080["version"], "")

    def test_05_duplicate_hosts_and_merge_replace_behavior(self):
        """Duplicate host entries within scan are combined, and merge mode adds without duplicating."""
        dup_xml = """<nmaprun scanner="nmap">
  <host>
    <status state="up"/>
    <address addr="192.168.1.50" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.2"/></port>
    </ports>
  </host>
  <host>
    <status state="up"/>
    <address addr="192.168.1.50" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx" version="1.18.0"/></port>
    </ports>
  </host>
</nmaprun>"""
        path = self._create_temp_xml(dup_xml)
        res = NmapXMLParser.validate_and_parse(path)
        self.assertTrue(res["success"])
        # Exactly one asset for 192.168.1.50 with both ports 22 and 80
        self.assertEqual(len(res["assets"]), 1)
        ports = [p["port"] for p in res["assets"][0]["ports"]]
        self.assertIn(22, ports)
        self.assertIn(80, ports)
        self.assertTrue(any("Duplicate host entry" in w for w in res["warnings"]))

        # Now test Merge mode vs Replace mode
        self.engine.import_nmap_scan_xml(path, replace_mode=True, role="ADMIN")
        self.assertEqual(len(self.engine.twin_state["assets"]), 1)

        # Second XML with new host
        second_xml = """<nmaprun scanner="nmap">
  <host>
    <status state="up"/>
    <address addr="192.168.1.51" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port>
    </ports>
  </host>
</nmaprun>"""
        path2 = self._create_temp_xml(second_xml)
        self.engine.import_nmap_scan_xml(path2, replace_mode=False, role="ADMIN")
        # Merge mode combines: now 2 assets
        self.assertEqual(len(self.engine.twin_state["assets"]), 2)
        ips = [a["ip_address"] for a in self.engine.twin_state["assets"]]
        self.assertIn("192.168.1.50", ips)
        self.assertIn("192.168.1.51", ips)

    def test_06_failed_import_preserves_valid_twin_state(self):
        """A failed import (0 bytes or malformed) never corrupts or empties existing valid twin state."""
        # 1. Establish valid baseline in Demo Mode
        self.engine.load_demo_mode(role="ADMIN")
        initial_count = len(self.engine.twin_state["assets"])
        initial_version = self.engine.twin_version
        initial_mode = self.engine.active_mode
        self.assertGreater(initial_count, 0)

        # 2. Attempt failed imports
        empty_path = self._create_temp_xml("")
        ok1 = self.engine.import_nmap_scan_xml(empty_path, role="ADMIN")
        self.assertFalse(ok1)
        # Verify twin state unchanged
        self.assertEqual(len(self.engine.twin_state["assets"]), initial_count)
        self.assertEqual(self.engine.twin_version, initial_version)
        self.assertEqual(self.engine.active_mode, initial_mode)

        # 3. Attempt malformed import
        malformed_path = self._create_temp_xml("<nmaprun><host>")
        ok2 = self.engine.import_nmap_scan_xml(malformed_path, role="ADMIN")
        self.assertFalse(ok2)
        # Verify twin state STILL unchanged
        self.assertEqual(len(self.engine.twin_state["assets"]), initial_count)
        self.assertEqual(self.engine.twin_version, initial_version)
        self.assertEqual(self.engine.active_mode, initial_mode)

    def test_07_clean_scan_produces_zero_fabricated_findings(self):
        """Clean Nmap scan with non-vulnerable services yields zero active vulnerabilities."""
        clean_xml = """<nmaprun scanner="nmap">
  <host>
    <status state="up"/>
    <address addr="10.20.30.40" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="ModernNginxServer" version="1.25.4"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="open"/>
        <service name="https" product="ModernNginxServer" version="1.25.4"/>
      </port>
    </ports>
  </host>
</nmaprun>"""
        path = self._create_temp_xml(clean_xml)
        ok = self.engine.import_nmap_scan_xml(path, replace_mode=True, role="ADMIN")
        self.assertTrue(ok)

        # Verify zero active vulnerabilities
        active_vulns = self.engine.twin_state["vulnerabilities"]
        self.assertEqual(len(active_vulns), 0, "Clean scan must have zero active vulnerabilities")

        asset = self.engine.twin_state["assets"][0]
        self.assertEqual(asset["vuln_count"], 0)

        summary = self.engine.last_import_summary
        self.assertEqual(summary["confirmed_vulns_count"], 0)
        self.assertEqual(summary["potential_vulns_count"], 0)

    def test_08_unauthorized_scan_import_rejected(self):
        """Roles lacking IMPORT_SCAN permission are rejected and cannot modify twin state."""
        self.engine.load_demo_mode(role="ADMIN")
        initial_count = len(self.engine.twin_state["assets"])

        # ANALYST rejected
        with self.assertRaises(PermissionDeniedError):
            self.engine.import_nmap_scan_xml("data/scan.xml", role="ANALYST")

        # VIEWER rejected
        with self.assertRaises(PermissionDeniedError):
            self.engine.import_nmap_scan_xml("data/scan.xml", role="VIEWER")

        # Existing state untouched
        self.assertEqual(len(self.engine.twin_state["assets"]), initial_count)


if __name__ == "__main__":
    unittest.main()
