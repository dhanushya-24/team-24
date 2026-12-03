"""
tests/test_dashboard_consistency_phase5.py

Targeted regression tests for Phase 5:
- Data consistency across assets, vulnerabilities, and risk totals
- Absence of invented catalog findings in real-data mode
- Preservation of synthetic demo data in demo mode
- Consistent role-filtered sanitization across all state elements
- Network average risk score consistency
"""

import unittest
from backend.core import DigitalTwinEngine
from backend.security import TopologyProtector


class TestDashboardDataConsistencyPhase5(unittest.TestCase):
    """Verifies that all dashboard pages and data structures maintain strict data consistency."""

    def setUp(self):
        self.engine = DigitalTwinEngine()

    def test_asset_and_risk_list_counts_match(self):
        """Every monitored asset must have an associated risk record with identical score."""
        self.engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True)
        state = self.engine.twin_state
        assets = state["assets"]
        risks = state["risks"]

        self.assertEqual(len(assets), len(risks), "Assets count must exactly match risks records count")
        risk_map = {r["asset_id"]: r["risk_score"] for r in risks}
        for a in assets:
            self.assertIn(a["asset_id"], risk_map)
            self.assertEqual(a["risk_score"], risk_map[a["asset_id"]],
                             f"Asset {a['asset_id']} risk_score must match risk record score")

    def test_no_invented_findings_in_clean_scan(self):
        """In real-data mode, an asset without matching vulnerabilities must have 0 active vulnerabilities."""
        # Synthetic clean host with only non-vulnerable open port
        self.engine.raw_data = {
            "assets": [
                {
                    "asset_id": "AST-CLEAN-01",
                    "hostname": "clean-proxy.corp",
                    "ip_address": "10.0.0.50",
                    "os": "Linux",
                    "status": "Online",
                    "importance": "Medium",
                    "ports": [{"port": 80, "service": "nginx", "version": "nginx 1.25.0", "protocol": "TCP"}]
                }
            ],
            "vulnerability_db": []
        }
        self.engine.active_mode = "IMPORTED_SCAN_MODE"
        self.engine.refresh_digital_twin()

        vulns = self.engine.twin_state["vulnerabilities"]
        self.assertEqual(len(vulns), 0, "Clean asset in real-data mode must NOT invent catalog vulnerabilities")
        # Evaluated findings still preserve catalog rules for auditability
        eval_findings = self.engine.twin_state.get("evaluated_findings", [])
        self.assertGreater(len(eval_findings), 0, "Evaluated findings should record evaluated rules as UNVERIFIED")
        for ef in eval_findings:
            self.assertEqual(ef["match_status"], "UNVERIFIED")

    def test_demo_mode_preserves_synthetic_data_and_label(self):
        """Demo mode must load synthetic baseline and explicitly label active mode as DEMO_MODE."""
        self.engine.load_demo_mode()
        self.assertEqual(self.engine.active_mode, "DEMO_MODE")
        self.assertIn("demo_data.json", self.engine.active_source)
        state = self.engine.twin_state
        self.assertGreater(len(state["assets"]), 0, "Demo mode must populate synthetic assets")
        self.assertGreater(len(state["vulnerabilities"]), 0, "Demo mode must populate synthetic vulnerabilities")

    def test_viewer_role_filtering_sanitizes_all_state_elements(self):
        """VIEWER role must sanitize IP addresses across assets, services, vulnerabilities, and evaluated findings."""
        self.engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True)
        viewer_state = TopologyProtector.get_role_view(self.engine.twin_state, role="VIEWER")

        for a in viewer_state.get("assets", []):
            self.assertIn("(Redacted)", a["ip_address"])
            self.assertIn("(Redacted)", a["mac_address"])

        for s in viewer_state.get("services", []):
            self.assertIn("(Redacted)", s["ip_address"])

        for v in viewer_state.get("vulnerabilities", []):
            self.assertIn("(Redacted)", v["ip_address"])

        for ef in viewer_state.get("evaluated_findings", []):
            self.assertIn("(Redacted)", ef["ip_address"])

        # Ensure original twin state was NOT mutated
        raw_assets = self.engine.twin_state["assets"]
        self.assertNotIn("(Redacted)", raw_assets[0]["ip_address"])

    def test_average_risk_consistency_across_views(self):
        """Average risk score must match between raw assets sum and snapshot history."""
        self.engine.import_nmap_scan_xml("data/scan.xml", replace_mode=True)
        assets = self.engine.twin_state["assets"]
        calc_avg = round(sum(a["risk_score"] for a in assets) / max(len(assets), 1), 1)

        latest_snap = self.engine.twin_history[-1]
        self.assertEqual(calc_avg, latest_snap["avg_risk_score"],
                         "Calculated average risk score must match snapshot history avg_risk_score")


if __name__ == "__main__":
    unittest.main()
