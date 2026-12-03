"""
tests/test_reports_and_export_phase4.py

Focused unit tests for Phase 4:
- HTML assessment report generation using latest Twin state
- Clear distinction of CONFIRMED vs POTENTIAL findings
- Inclusion of risk-scoring methodology and technical limitations
- Downloadable CSV export of vulnerability findings
- Graceful handling of empty Twin state
"""

import unittest
import csv
import io
from backend.core import DigitalTwinEngine


class TestPhase4ReportGeneration(unittest.TestCase):
    """Unit tests for HTML assessment report and CSV vulnerability export."""

    def setUp(self):
        self.engine = DigitalTwinEngine()

    def test_html_report_uses_latest_twin_state(self):
        """Report must incorporate active assets, version, and data source."""
        self.engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True)
        html_report = self.engine.generate_assessment_report_html()

        self.assertIn("CyberTwinAI — Executive Security Assessment", html_report)
        self.assertIn(f"v{self.engine.twin_version}", html_report)
        self.assertIn("192.168.56.101", html_report)
        self.assertIn("Deterministic Risk Scoring Methodology", html_report)
        self.assertIn("Technical Boundaries & Limitations", html_report)

    def test_html_report_distinguishes_confirmed_from_potential(self):
        """Confirmed findings must be clearly separated from potential findings."""
        self.engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True)
        html_report = self.engine.generate_assessment_report_html()

        # Both section headers must exist
        self.assertIn("Confirmed Vulnerability Findings", html_report)
        self.assertIn("Potential Vulnerability Findings", html_report)

        # vsftpd 2.3.4 (CVE-2011-2523) must be marked CONFIRMED
        self.assertIn("CVE-2011-2523", html_report)
        self.assertIn("badge-confirmed", html_report)

    def test_html_report_includes_methodology_and_limitations(self):
        """Report must describe the formula, weighting, and technical boundaries."""
        html_report = self.engine.generate_assessment_report_html()

        # Methodology formulas
        self.assertIn("Host Risk = min(100.0", html_report)
        self.assertIn("VulnPts + PortExposurePts + CritServicePts", html_report)
        self.assertIn("5.5×", html_report)
        self.assertIn("Passive Banner Fingerprinting", html_report)
        self.assertIn("Subnet-Level Reachability", html_report)

    def test_vulnerabilities_csv_export_format_and_headers(self):
        """CSV export must include all required fields and valid CSV formatting."""
        self.engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True)
        csv_str = self.engine.generate_vulnerabilities_csv()

        self.assertIsInstance(csv_str, str)
        reader = csv.DictReader(io.StringIO(csv_str))
        headers = reader.fieldnames

        required_headers = [
            "cve_id", "title", "match_status", "severity", "cvss", "cvss_version",
            "hostname", "ip_address", "asset_id", "port", "protocol",
            "affected_service", "detected_product", "detected_version",
            "evidence_source", "matching_reason", "remediation", "verification_limitations"
        ]
        for rh in required_headers:
            self.assertIn(rh, headers, f"Missing header '{rh}' in vulnerability CSV export")

        rows = list(reader)
        self.assertGreater(len(rows), 0, "CSV export should contain findings after scan import")
        vsftpd_row = next((r for r in rows if r["cve_id"] == "CVE-2011-2523"), None)
        self.assertIsNotNone(vsftpd_row)
        self.assertEqual(vsftpd_row["match_status"], "CONFIRMED")
        self.assertEqual(vsftpd_row["port"], "21")

    def test_empty_twin_state_reports_cleanly(self):
        """When twin state has no vulnerabilities, report and CSV must generate without error."""
        self.engine.twin_state = {
            "assets": [],
            "services": [],
            "vulnerabilities": [],
            "evaluated_findings": [],
            "risks": []
        }
        html_report = self.engine.generate_assessment_report_html()
        self.assertIn("No confirmed vulnerabilities detected", html_report)

        csv_str = self.engine.generate_vulnerabilities_csv()
        reader = csv.DictReader(io.StringIO(csv_str))
        rows = list(reader)
        self.assertEqual(len(rows), 0)


if __name__ == "__main__":
    unittest.main()
