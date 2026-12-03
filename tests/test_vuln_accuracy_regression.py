"""
tests/test_vuln_accuracy_regression.py

Regression tests covering all requirements from the CyberTwinAI vulnerability
accuracy and evidence-based validation specification:

  1. CVE catalog correctness (CVSS scores, versions, severity)
  2. Deduplication — stable (asset_id, cve_id) key, merge not discard
  3. Recommendation evidence — no fabricated RCE claims
  4. Risk-score formula — deterministic, bounded 0-100, dup-inflation proof
  5. Monitoring / snapshot accuracy — confirmed+potential counts, provenance
  6. Specific CVE matching rules and exclusions
  7. Vuln-only and Nmap-only imports
  8. Data-source switching without false removal alerts

All fixtures are synthetic — no real hosts are scanned.
"""

import os
import copy
import unittest

from backend.vulnerability_matcher import VulnerabilityMatcher, AUTHORITATIVE_CVE_CATALOG
from backend.core import DigitalTwinEngine, ReachabilityModel
from backend.ai.attack_simulator import QAttackAgent


# ---------------------------------------------------------------------------
# Shared synthetic helpers
# ---------------------------------------------------------------------------

def _asset(asset_id, ip="10.0.0.1", hostname="test-host", os_name="Linux", ports=None,
           importance="Medium", reachability_status="reachable", data_source="TEST"):
    return {
        "asset_id": asset_id,
        "ip_address": ip,
        "hostname": hostname,
        "os": os_name,
        "ports": ports or [],
        "importance": importance,
        "reachability_status": reachability_status,
        "data_source": data_source,
        "confidence": 1.0,
    }


def _port(port, service, version="", protocol="tcp"):
    return {"port": port, "service": service, "version": version, "protocol": protocol}


# ---------------------------------------------------------------------------
# 1. CVE Catalog correctness
# ---------------------------------------------------------------------------

class TestCatalogCVSSCorrectness(unittest.TestCase):
    """All 8 catalog entries must carry exact CVSS scores, versions, and severity."""

    EXPECTED = {
        "CVE-2011-2523": {"cvss": 10.0, "cvss_version": "CVSS v2",   "severity": "High"},
        "CVE-2008-0166":  {"cvss": 7.8,  "cvss_version": "CVSS v2",   "severity": "High"},
        "CVE-2007-2447":  {"cvss": 9.8,  "cvss_version": "CVSS v3.1", "severity": "Critical"},
        "CVE-2010-4221":  {"cvss": 10.0, "cvss_version": "CVSS v2",   "severity": "High"},
        "CVE-2010-2075":  {"cvss": 7.5,  "cvss_version": "CVSS v2",   "severity": "High"},
        "CVE-2020-0796":  {"cvss": 10.0, "cvss_version": "CVSS v3.1", "severity": "Critical"},
        "CVE-2024-21626": {"cvss": 8.6,  "cvss_version": "CVSS v3.1", "severity": "High"},
        "CVE-2021-44228": {"cvss": 10.0, "cvss_version": "CVSS v3.1", "severity": "Critical"},
    }

    def test_all_expected_cves_present(self):
        for cve_id in self.EXPECTED:
            self.assertIn(cve_id, AUTHORITATIVE_CVE_CATALOG, f"{cve_id} missing from catalog")

    def test_cvss_scores_correct(self):
        for cve_id, exp in self.EXPECTED.items():
            entry = AUTHORITATIVE_CVE_CATALOG[cve_id]
            self.assertAlmostEqual(entry["cvss"], exp["cvss"], places=1,
                msg=f"{cve_id}: expected {exp['cvss']}, got {entry['cvss']}")

    def test_cvss_versions_correct(self):
        for cve_id, exp in self.EXPECTED.items():
            entry = AUTHORITATIVE_CVE_CATALOG[cve_id]
            self.assertEqual(entry["cvss_version"], exp["cvss_version"],
                msg=f"{cve_id}: expected '{exp['cvss_version']}', got '{entry['cvss_version']}'")

    def test_severity_labels_correct(self):
        for cve_id, exp in self.EXPECTED.items():
            entry = AUTHORITATIVE_CVE_CATALOG[cve_id]
            self.assertEqual(entry["severity"], exp["severity"],
                msg=f"{cve_id}: expected '{exp['severity']}', got '{entry['severity']}'")

    def test_cvss_v2_never_labelled_critical(self):
        """NVD CVSS v2 has no 'Critical' label — max is 'High'."""
        for cve_id, entry in AUTHORITATIVE_CVE_CATALOG.items():
            if entry.get("cvss_version") == "CVSS v2":
                self.assertNotEqual(entry.get("severity"), "Critical",
                    f"{cve_id} is CVSS v2 but labelled Critical — NVD v2 max severity is High")

    def test_authoritative_source_present(self):
        for cve_id, entry in AUTHORITATIVE_CVE_CATALOG.items():
            self.assertIn("authoritative_source", entry,
                f"{cve_id} missing authoritative_source URL")
            self.assertTrue(entry["authoritative_source"].startswith("http"),
                f"{cve_id} authoritative_source is not a URL")

    def test_catalog_score_overrides_raw_scan_score(self):
        """A raw scan entry with wrong CVSS score must be corrected by the catalog."""
        bad_scan_entry = {
            "cve_id": "CVE-2024-21626",
            "cvss": 9.8,              # incorrect — authoritative is 8.6
            "cvss_version": "CVSS v3.1",
            "severity": "Critical",   # incorrect — authoritative is High
            "asset_id": "AST-X",
            "ip_address": "10.99.99.1",
            "affected_service": "docker",
        }
        asset = _asset("AST-X", ip="10.99.99.1", ports=[_port(2375, "docker", "Docker 24.0.0")])
        result = VulnerabilityMatcher.evaluate_vulnerability(asset, bad_scan_entry)
        self.assertAlmostEqual(result["cvss"], 8.6, places=1,
            msg="Catalog authoritative CVSS 8.6 must override raw scan entry 9.8")
        self.assertEqual(result["cvss_version"], "CVSS v3.1")
        self.assertEqual(result["severity"], "High",
            msg="Catalog authoritative severity 'High' must override raw scan 'Critical'")


# ---------------------------------------------------------------------------
# 2. Deduplication
# ---------------------------------------------------------------------------

class TestDeduplication(unittest.TestCase):
    """(asset_id, cve_id) deduplication — merge evidence, keep separate assets."""

    def test_same_asset_same_cve_deduped(self):
        """Two identical catalog entries for the same asset must produce one finding."""
        asset = _asset("AST-DUP", ports=[_port(21, "ftp", "vsftpd 2.3.4")])
        vuln_db = [
            {**AUTHORITATIVE_CVE_CATALOG["CVE-2011-2523"], "source": "scan-a"},
            {**AUTHORITATIVE_CVE_CATALOG["CVE-2011-2523"], "source": "scan-b"},
        ]
        results = VulnerabilityMatcher.evaluate_all_assets([asset], vuln_db)
        cve_hits = [(r["asset_id"], r["cve_id"]) for r in results]
        self.assertEqual(len(cve_hits), len(set(cve_hits)),
            "Duplicate (asset_id, cve_id) pairs found after deduplication")

    def test_different_assets_same_cve_kept_separate(self):
        """Same CVE on two different assets must produce two separate findings."""
        a1 = _asset("AST-A", ip="10.0.0.1", ports=[_port(21, "ftp", "vsftpd 2.3.4")])
        a2 = _asset("AST-B", ip="10.0.0.2", ports=[_port(21, "ftp", "vsftpd 2.3.4")])
        vuln_entry = AUTHORITATIVE_CVE_CATALOG["CVE-2011-2523"]
        results = VulnerabilityMatcher.evaluate_all_assets([a1, a2], [vuln_entry])
        vsftpd_hits = [r for r in results if r["cve_id"] == "CVE-2011-2523"]
        asset_ids = {r["asset_id"] for r in vsftpd_hits}
        self.assertIn("AST-A", asset_ids)
        self.assertIn("AST-B", asset_ids)

    def test_multi_port_same_cve_deduped_keeps_best_status(self):
        """Asset with two FTP ports must produce one CONFIRMED finding, not two."""
        asset = _asset("AST-MULTI", ports=[
            _port(21,   "ftp", "vsftpd 2.3.4"),
            _port(2121, "ftp", "vsftpd 2.3.4"),
        ])
        results = VulnerabilityMatcher.evaluate_all_assets(
            [asset], list(AUTHORITATIVE_CVE_CATALOG.values())
        )
        vsftpd = [r for r in results if r["cve_id"] == "CVE-2011-2523"
                  and r["asset_id"] == "AST-MULTI"]
        self.assertEqual(len(vsftpd), 1, "Dedup must keep exactly one finding per (asset, CVE)")
        self.assertEqual(vsftpd[0]["match_status"], "CONFIRMED")

    def test_scan_reported_plus_catalog_merge_to_higher_status(self):
        """If port evidence gives CONFIRMED and scan-file gives POTENTIAL, CONFIRMED must win."""
        asset = _asset("AST-MERGE", ip="10.1.1.1", ports=[
            _port(21, "ftp", "vsftpd 2.3.4"),
        ])
        scan_entry = {
            "cve_id": "CVE-2011-2523",
            "ip_address": "10.1.1.1",     # scan-reported
            "affected_service": "vsftpd",
        }
        catalog_entry = AUTHORITATIVE_CVE_CATALOG["CVE-2011-2523"]
        results = VulnerabilityMatcher.evaluate_all_assets([asset], [scan_entry, catalog_entry])
        vsftpd = [r for r in results if r["cve_id"] == "CVE-2011-2523"
                  and r["asset_id"] == "AST-MERGE"]
        self.assertEqual(len(vsftpd), 1)
        self.assertEqual(vsftpd[0]["match_status"], "CONFIRMED",
            "Port-banner CONFIRMED must beat scan-reported POTENTIAL after merge")


# ---------------------------------------------------------------------------
# 3. Specific CVE matching rules
# ---------------------------------------------------------------------------

class TestVsftpdMatching(unittest.TestCase):
    def test_vsftpd_234_confirmed(self):
        asset = _asset("A1", ports=[_port(21, "ftp", "vsftpd 2.3.4")])
        r = VulnerabilityMatcher.evaluate_vulnerability(asset, AUTHORITATIVE_CVE_CATALOG["CVE-2011-2523"])
        self.assertEqual(r["match_status"], "CONFIRMED", r["matching_reason"])
        self.assertAlmostEqual(r["cvss"], 10.0, places=1)
        self.assertEqual(r["cvss_version"], "CVSS v2")

    def test_vsftpd_no_version_not_confirmed(self):
        """Empty version string must not produce CONFIRMED."""
        asset = _asset("A2", ports=[_port(21, "ftp", "")])
        r = VulnerabilityMatcher.evaluate_vulnerability(asset, AUTHORITATIVE_CVE_CATALOG["CVE-2011-2523"])
        self.assertNotEqual(r["match_status"], "CONFIRMED",
            "Empty version must not yield CONFIRMED")

    def test_vsftpd_other_version_potential_or_unverified(self):
        """vsftpd 3.0.3 is not in the affected version — should not be CONFIRMED."""
        asset = _asset("A3", ports=[_port(21, "ftp", "vsftpd 3.0.3")])
        r = VulnerabilityMatcher.evaluate_vulnerability(asset, AUTHORITATIVE_CVE_CATALOG["CVE-2011-2523"])
        self.assertNotEqual(r["match_status"], "CONFIRMED",
            "vsftpd 3.0.3 must not be CONFIRMED for CVE-2011-2523 (only 2.3.4 is affected)")


class TestLog4ShellRules(unittest.TestCase):
    def test_apache_httpd_unverified(self):
        asset = _asset("A4", ports=[_port(80, "http", "Apache httpd 2.4.49")])
        r = VulnerabilityMatcher.evaluate_vulnerability(asset, AUTHORITATIVE_CVE_CATALOG["CVE-2021-44228"])
        self.assertEqual(r["match_status"], "UNVERIFIED",
            "Apache httpd without Java/log4j must be UNVERIFIED for Log4Shell")

    def test_tomcat_with_log4j_banner_not_unverified(self):
        asset = _asset("A5", ports=[_port(8080, "http", "Apache Tomcat 9.0.52 log4j-2.14")])
        r = VulnerabilityMatcher.evaluate_vulnerability(asset, AUTHORITATIVE_CVE_CATALOG["CVE-2021-44228"])
        self.assertIn(r["match_status"], ["CONFIRMED", "POTENTIAL"],
            "Tomcat with log4j-2.14 in version banner should not be UNVERIFIED")

    def test_log4shell_cvss_correct(self):
        asset = _asset("A6", ports=[_port(8080, "http", "Apache Tomcat 9.0.52 log4j-2.14")])
        r = VulnerabilityMatcher.evaluate_vulnerability(asset, AUTHORITATIVE_CVE_CATALOG["CVE-2021-44228"])
        self.assertAlmostEqual(r["cvss"], 10.0, places=1)
        self.assertEqual(r["cvss_version"], "CVSS v3.1")


class TestSambaMatching(unittest.TestCase):
    def test_samba_30x_confirmed_or_potential(self):
        asset = _asset("A7", ports=[_port(445, "microsoft-ds", "Samba 3.0.20")])
        r = VulnerabilityMatcher.evaluate_vulnerability(asset, AUTHORITATIVE_CVE_CATALOG["CVE-2007-2447"])
        self.assertIn(r["match_status"], ["CONFIRMED", "POTENTIAL"],
            f"Samba 3.0.20 must match CVE-2007-2447: {r['matching_reason']}")

    def test_samba_4x_not_confirmed(self):
        """Samba 4.x is NOT affected by the Samba 3.0 username-map-script CVE."""
        asset = _asset("A8", ports=[_port(445, "microsoft-ds", "Samba 4.17.0")])
        r = VulnerabilityMatcher.evaluate_vulnerability(asset, AUTHORITATIVE_CVE_CATALOG["CVE-2007-2447"])
        self.assertNotEqual(r["match_status"], "CONFIRMED",
            "Samba 4.x must not be CONFIRMED for Samba 3.0.x CVE")

    def test_samba_cvss_correct(self):
        # NVD CVSS v3.1: 9.8 Critical
        entry = AUTHORITATIVE_CVE_CATALOG["CVE-2007-2447"]
        self.assertAlmostEqual(entry["cvss"], 9.8, places=1)
        self.assertEqual(entry["cvss_version"], "CVSS v3.1")
        self.assertEqual(entry["severity"], "Critical")


class TestSMBGhostExclusion(unittest.TestCase):
    """CVE-2020-0796 (SMBGhost) is Windows-only. Linux assets must be UNVERIFIED."""

    def test_linux_samba_unverified(self):
        asset = _asset("A9", os_name="Linux Debian", ports=[_port(445, "microsoft-ds", "Samba 3.0.20")])
        r = VulnerabilityMatcher.evaluate_vulnerability(asset, AUTHORITATIVE_CVE_CATALOG["CVE-2020-0796"])
        self.assertEqual(r["match_status"], "UNVERIFIED",
            "Linux Samba host must be UNVERIFIED for CVE-2020-0796 (Windows SMBv3 only)")

    def test_windows_smb_not_excluded_by_linux_rule(self):
        """CVE-2020-0796 Linux exclusion must not apply to Windows hosts.
        The finding may still be UNVERIFIED if the exact Windows 10 version can't be
        confirmed from the banner alone, but it must NOT be excluded by the Linux rule.
        """
        # Windows host: the Linux exclusion rule must not fire
        asset_win = _asset("A10", os_name="Windows 10 1903",
                           ports=[_port(445, "microsoft-ds", "Windows 10.0 1903")])
        r = VulnerabilityMatcher.evaluate_vulnerability(
            asset_win, AUTHORITATIVE_CVE_CATALOG["CVE-2020-0796"])
        # The matching_reason must NOT mention the Linux exclusion
        self.assertNotIn("Linux Samba is not affected", r.get("matching_reason", ""),
            "Linux exclusion rule must not fire for a Windows host")

    def test_linux_smb_excluded_reason_mentions_linux(self):
        asset_linux = _asset("A10b", os_name="Linux Debian",
                             ports=[_port(445, "microsoft-ds", "Samba 3.0.20")])
        r = VulnerabilityMatcher.evaluate_vulnerability(
            asset_linux, AUTHORITATIVE_CVE_CATALOG["CVE-2020-0796"])
        self.assertEqual(r["match_status"], "UNVERIFIED")
        self.assertIn("Linux", r.get("matching_reason", ""),
            "Linux exclusion reason must mention Linux")

    def test_smb_ghost_cvss_correct(self):
        entry = AUTHORITATIVE_CVE_CATALOG["CVE-2020-0796"]
        self.assertAlmostEqual(entry["cvss"], 10.0, places=1)
        self.assertEqual(entry["cvss_version"], "CVSS v3.1")
        self.assertEqual(entry["severity"], "Critical")


class TestOpenSSHDebianCVE(unittest.TestCase):
    def test_non_debian_openssh_not_confirmed(self):
        asset = _asset("A11", os_name="CentOS 7", ports=[_port(22, "ssh", "OpenSSH 4.7p1")])
        r = VulnerabilityMatcher.evaluate_vulnerability(asset, AUTHORITATIVE_CVE_CATALOG["CVE-2008-0166"])
        self.assertNotEqual(r["match_status"], "CONFIRMED",
            "Non-Debian OpenSSH 4.7p1 must not be CONFIRMED for Debian-specific CVE-2008-0166")

    def test_debian_openssh_confirmed_or_potential(self):
        asset = _asset("A12", os_name="Debian 4.0", ports=[
            _port(22, "ssh", "OpenSSH 4.7p1 Debian 8ubuntu3")
        ])
        r = VulnerabilityMatcher.evaluate_vulnerability(asset, AUTHORITATIVE_CVE_CATALOG["CVE-2008-0166"])
        self.assertIn(r["match_status"], ["CONFIRMED", "POTENTIAL"])


class TestRuncCVE(unittest.TestCase):
    """CVE-2024-21626: NVD CVSS v3.1 is 8.6 HIGH — must not be inflated to 9.8."""

    def test_catalog_score_is_86(self):
        entry = AUTHORITATIVE_CVE_CATALOG["CVE-2024-21626"]
        self.assertAlmostEqual(entry["cvss"], 8.6, places=1)
        self.assertEqual(entry["cvss_version"], "CVSS v3.1")
        self.assertEqual(entry["severity"], "High")

    def test_scan_reported_raises_to_potential_not_confirmed(self):
        """External scan file associating runc CVE with asset → POTENTIAL (not CONFIRMED)."""
        scan_entry = {
            "cve_id": "CVE-2024-21626",
            "asset_id": "AST-RUNC",
            "ip_address": "10.5.5.5",
            "cvss": 9.8,              # incorrect score in raw scan
            "cvss_version": "CVSS v3.1",
            "severity": "Critical",
            "affected_service": "docker",
            "affected_version": "runc < 1.1.12",
        }
        # Asset has no explicit runc/docker port — only an asset_id match
        asset = _asset("AST-RUNC", ip="10.5.5.5", ports=[])
        r = VulnerabilityMatcher.evaluate_vulnerability(asset, scan_entry)
        self.assertEqual(r["match_status"], "POTENTIAL",
            "Scan-reported evidence without port confirmation must be POTENTIAL, not CONFIRMED")
        self.assertAlmostEqual(r["cvss"], 8.6, places=1,
            msg="Catalog authoritative CVSS 8.6 must override raw scan 9.8")


# ---------------------------------------------------------------------------
# 4. Risk score formula
# ---------------------------------------------------------------------------

class TestRiskScoreFormula(unittest.TestCase):
    """Risk score must be deterministic, 0-100, and not inflated by duplicate CVEs."""

    def setUp(self):
        self.engine = DigitalTwinEngine(data_filepath="data/test_risk_regression.json")

    def tearDown(self):
        if os.path.exists("data/test_risk_regression.json"):
            os.remove("data/test_risk_regression.json")

    def _risk(self, ports, vulns, importance="Medium", reachability="reachable"):
        return self.engine._calculate_asset_risk(
            asset_id="TEST-ASSET",
            hostname="test",
            ports=ports,
            vulns=vulns,
            importance=importance,
            confidence=1.0,
            reachability_status=reachability,
        )

    def test_empty_asset_risk_is_zero(self):
        r = self._risk(ports=[], vulns=[])
        self.assertEqual(r["risk_score"], 0.0, "Asset with no ports and no vulns must score 0")

    def test_risk_bounded_0_to_100(self):
        """Even a fully saturated asset must not exceed 100."""
        many_vulns = [
            {"cve_id": f"CVE-FAKE-{i}", "cvss": 10.0, "match_status": "CONFIRMED"}
            for i in range(20)
        ]
        many_ports = [{"port": i, "service": "svc", "version": "1.0"} for i in range(50)]
        r = self._risk(ports=many_ports, vulns=many_vulns, importance="Critical",
                       reachability="reachable")
        self.assertLessEqual(r["risk_score"], 100.0)
        self.assertGreaterEqual(r["risk_score"], 0.0)

    def test_duplicate_cvs_do_not_inflate_score(self):
        """Duplicate vuln records for the same CVE must not inflate the score."""
        single_vuln = [{"cve_id": "CVE-2011-2523", "cvss": 10.0, "match_status": "CONFIRMED"}]
        duped_vuln  = single_vuln * 5
        ports = [_port(21, "ftp", "vsftpd 2.3.4")]
        r_single = self._risk(ports=ports, vulns=single_vuln)
        r_duped  = self._risk(ports=ports, vulns=duped_vuln)
        self.assertEqual(r_single["risk_score"], r_duped["risk_score"],
            "Duplicate CVE records must not inflate risk score")

    def test_confirmed_higher_than_potential(self):
        """CONFIRMED finding scores higher than equivalent POTENTIAL finding."""
        base_vuln = {"cve_id": "CVE-TEST-1", "cvss": 7.0}
        r_conf = self._risk(ports=[], vulns=[{**base_vuln, "match_status": "CONFIRMED"}])
        r_pot  = self._risk(ports=[], vulns=[{**base_vuln, "match_status": "POTENTIAL"}])
        self.assertGreater(r_conf["risk_score"], r_pot["risk_score"],
            "CONFIRMED findings must produce a higher risk score than equivalent POTENTIAL")

    def test_unverified_does_not_contribute_to_risk(self):
        """UNVERIFIED findings must not add vuln points."""
        r_none = self._risk(ports=[], vulns=[])
        r_unver = self._risk(ports=[], vulns=[
            {"cve_id": "CVE-X", "cvss": 10.0, "match_status": "UNVERIFIED"}
        ])
        self.assertEqual(r_none["risk_score"], r_unver["risk_score"],
            "UNVERIFIED findings must not contribute to risk score")

    def test_risk_score_deterministic(self):
        """Same inputs must always produce the same score."""
        vulns = [{"cve_id": "CVE-2011-2523", "cvss": 10.0, "match_status": "CONFIRMED"}]
        ports = [_port(21, "ftp", "vsftpd 2.3.4")]
        r1 = self._risk(ports=ports, vulns=vulns)
        r2 = self._risk(ports=ports, vulns=vulns)
        self.assertEqual(r1["risk_score"], r2["risk_score"])

    def test_risk_factors_present_in_output(self):
        """Risk output must include a risk_factors list so reviewers can trace the score."""
        vulns = [{"cve_id": "CVE-2011-2523", "cvss": 10.0, "match_status": "CONFIRMED"}]
        r = self._risk(ports=[_port(21, "ftp", "vsftpd 2.3.4")], vulns=vulns)
        self.assertIn("risk_factors", r, "risk output must include risk_factors")
        self.assertIsInstance(r["risk_factors"], list)
        self.assertGreater(len(r["risk_factors"]), 0)

    def test_not_reachable_reduces_risk(self):
        """not_reachable host should score lower than reachable host."""
        vulns = [{"cve_id": "CVE-T", "cvss": 8.0, "match_status": "CONFIRMED"}]
        ports = [_port(21, "ftp", "vsftpd 2.3.4")]
        r_reach = self._risk(ports=ports, vulns=vulns, reachability="reachable")
        r_block = self._risk(ports=ports, vulns=vulns, reachability="not_reachable")
        self.assertGreater(r_reach["risk_score"], r_block["risk_score"])


# ---------------------------------------------------------------------------
# 5. Snapshot history accuracy
# ---------------------------------------------------------------------------

class TestSnapshotHistory(unittest.TestCase):
    """Snapshot records must carry provenance and accurate confirmed/potential counts."""

    def setUp(self):
        self.db_path = "data/test_snapshot_hist.json"
        if os.path.exists(self.db_path):
            os.remove(self.db_path)
        self.engine = DigitalTwinEngine(data_filepath=self.db_path)

    def tearDown(self):
        if os.path.exists(self.db_path):
            os.remove(self.db_path)

    def test_snapshot_has_provenance_fields(self):
        self.engine.import_nmap_scan_xml("data/fixture_a.xml", replace_mode=True)
        snap = self.engine.twin_history[-1]
        self.assertIn("data_source", snap, "Snapshot must record data_source")
        self.assertIn("active_mode", snap, "Snapshot must record active_mode")

    def test_snapshot_confirmed_count_consistent(self):
        self.engine.import_nmap_scan_xml("data/fixture_a.xml", replace_mode=True)
        snap = self.engine.twin_history[-1]
        self.assertIn("confirmed_vulns_count", snap)
        self.assertIn("potential_vulns_count", snap)
        self.assertIn("unverified_vulns_count", snap)
        total = snap["confirmed_vulns_count"] + snap["potential_vulns_count"] + snap["unverified_vulns_count"]
        self.assertEqual(total, snap["vulnerabilities_count"],
            "confirmed + potential + unverified must equal vulnerabilities_count")

    def test_demo_mode_label(self):
        self.engine.load_demo_mode()
        snap = self.engine.twin_history[-1]
        self.assertEqual(snap["active_mode"], "DEMO_MODE",
            "Demo mode snapshots must be labelled DEMO_MODE")

    def test_imported_scan_mode_label(self):
        self.engine.import_nmap_scan_xml("data/fixture_a.xml", replace_mode=True)
        snap = self.engine.twin_history[-1]
        self.assertEqual(snap["active_mode"], "IMPORTED_SCAN_MODE",
            "Imported scan snapshots must be labelled IMPORTED_SCAN_MODE")

    def test_no_false_removal_on_source_switch(self):
        """Switching from demo to imported scan must not raise asset-removed alerts."""
        self.engine.load_demo_mode()
        self.engine.import_nmap_scan_xml("data/fixture_a.xml", replace_mode=True)
        removal_alerts = [c for c in self.engine.detected_changes
                         if c.get("category") == "REMOVED_ASSET"]
        self.assertEqual(len(removal_alerts), 0,
            "Switching data source must not produce false REMOVED_ASSET alerts")


# ---------------------------------------------------------------------------
# 6. Recommendation quality
# ---------------------------------------------------------------------------

class TestRecommendationQuality(unittest.TestCase):
    """Recommendations must be evidence-based and must not fabricate RCE claims."""

    def setUp(self):
        self.db_path = "data/test_recs_quality.json"
        if os.path.exists(self.db_path):
            os.remove(self.db_path)
        self.engine = DigitalTwinEngine(data_filepath=self.db_path)

    def tearDown(self):
        if os.path.exists(self.db_path):
            os.remove(self.db_path)

    def test_no_recommendations_on_empty_twin(self):
        recs = self.engine.get_security_recommendations()
        # Empty engine should return empty recs or an empty-state message
        confirmed_urgent = [r for r in recs if "URGENT" in r.get("priority", "").upper()
                            and r.get("match_status") == "CONFIRMED"]
        self.assertEqual(len(confirmed_urgent), 0,
            "No urgent confirmed recommendations should exist for empty twin")

    def test_confirmed_finding_produces_recommendation(self):
        self.engine.import_nmap_scan_xml("data/fixture_a.xml", replace_mode=True)
        recs = self.engine.get_security_recommendations()
        self.assertIsInstance(recs, list)
        # There must be at least one recommendation after importing a scan with known vulns
        self.assertGreater(len(recs), 0, "At least one recommendation expected after scan import")

    def test_recommendations_have_evidence_fields(self):
        self.engine.import_nmap_scan_xml("data/fixture_a.xml", replace_mode=True)
        recs = self.engine.get_security_recommendations()
        for rec in recs[:5]:  # spot-check first 5
            # Recommendations use priority/action/details structure
            self.assertTrue(
                "hostname" in rec or "action" in rec or "recommendation" in rec or "details" in rec,
                f"Recommendation must have at least one evidence field: {list(rec.keys())}"
            )

    def test_unverified_finding_no_urgent_rec(self):
        """UNVERIFIED findings must not generate urgent confirmed recommendations."""
        self.engine.import_nmap_scan_xml("data/fixture_a.xml", replace_mode=True)
        recs = self.engine.get_security_recommendations()
        unverified_urgent = [
            r for r in recs
            if r.get("match_status") == "UNVERIFIED"
            and "URGENT" in r.get("priority", "").upper()
        ]
        self.assertEqual(len(unverified_urgent), 0,
            "UNVERIFIED findings must not produce URGENT recommendations")


# ---------------------------------------------------------------------------
# 7. Vuln-only and Nmap-only imports
# ---------------------------------------------------------------------------

class TestVulnOnlyIngestion(unittest.TestCase):
    """Ingesting only a vulnerability scan (no Nmap XML) must still produce findings."""

    def setUp(self):
        self.db_path = "data/test_vuln_only.json"
        if os.path.exists(self.db_path):
            os.remove(self.db_path)
        self.engine = DigitalTwinEngine(data_filepath=self.db_path)

    def tearDown(self):
        if os.path.exists(self.db_path):
            os.remove(self.db_path)

    def test_vuln_scan_produces_findings(self):
        vuln_scan_path = "data/samples/sample_vuln_scan.json"
        if not os.path.exists(vuln_scan_path):
            self.skipTest("data/samples/sample_vuln_scan.json not present")
        result = self.engine.ingest_multi_source_data("vulnerability_scan", vuln_scan_path)
        self.assertTrue(result, "Vulnerability scan ingestion must return True")
        vulns = self.engine.twin_state.get("vulnerabilities", [])
        self.assertGreater(len(vulns), 0, "Vuln-scan ingestion must populate vulnerabilities")

    def test_vuln_scan_findings_preserved_in_snapshot(self):
        vuln_scan_path = "data/samples/sample_vuln_scan.json"
        if not os.path.exists(vuln_scan_path):
            self.skipTest("data/samples/sample_vuln_scan.json not present")
        self.engine.ingest_multi_source_data("vulnerability_scan", vuln_scan_path)
        snap = self.engine.twin_history[-1]
        self.assertGreater(snap["vulnerabilities_count"], 0)


class TestNmapOnlyImport(unittest.TestCase):
    """Nmap-only import (no separate vuln scan) must produce matched vulns from catalog."""

    def setUp(self):
        self.db_path = "data/test_nmap_only.json"
        if os.path.exists(self.db_path):
            os.remove(self.db_path)
        self.engine = DigitalTwinEngine(data_filepath=self.db_path)

    def tearDown(self):
        if os.path.exists(self.db_path):
            os.remove(self.db_path)

    def test_nmap_import_produces_confirmed_vulns(self):
        self.engine.import_nmap_scan_xml("data/fixture_a.xml", replace_mode=True)
        vulns = self.engine.twin_state.get("vulnerabilities", [])
        confirmed = [v for v in vulns if v.get("match_status") == "CONFIRMED"]
        self.assertGreater(len(confirmed), 0,
            "Nmap-only import with vsftpd 2.3.4 must produce at least one CONFIRMED finding")

    def test_nmap_import_vsftpd_cvss_correct(self):
        self.engine.import_nmap_scan_xml("data/fixture_a.xml", replace_mode=True)
        vulns = self.engine.twin_state.get("vulnerabilities", [])
        vsftpd = next((v for v in vulns if v.get("cve_id") == "CVE-2011-2523"
                       and v.get("match_status") == "CONFIRMED"), None)
        self.assertIsNotNone(vsftpd, "CVE-2011-2523 CONFIRMED finding must exist after fixture_a import")
        self.assertAlmostEqual(vsftpd["cvss"], 10.0, places=1)
        self.assertEqual(vsftpd["cvss_version"], "CVSS v2")


# ---------------------------------------------------------------------------
# 8. is_exploitable_condition respects UNVERIFIED
# ---------------------------------------------------------------------------

class TestExploitableCondition(unittest.TestCase):
    """is_exploitable_condition must reject UNVERIFIED and accept CONFIRMED/POTENTIAL."""

    def setUp(self):
        self.db_path = "data/test_exploit_cond.json"
        if os.path.exists(self.db_path):
            os.remove(self.db_path)
        self.engine = DigitalTwinEngine(data_filepath=self.db_path)
        self.engine.import_nmap_scan_xml("data/fixture_a.xml", replace_mode=True)
        self.assets = self.engine.twin_state["assets"]

    def tearDown(self):
        if os.path.exists(self.db_path):
            os.remove(self.db_path)

    def _dummy_asset(self):
        return self.assets[0] if self.assets else _asset("DUMMY")

    def test_confirmed_high_cvss_is_exploitable(self):
        vuln = {"cve_id": "CVE-TEST", "cvss": 9.0, "confidence": 0.95,
                "match_status": "CONFIRMED"}
        is_exp, reason = self.engine.is_exploitable_condition(vuln, self._dummy_asset())
        self.assertTrue(is_exp, f"CONFIRMED high-CVSS finding must be exploitable: {reason}")

    def test_unverified_is_not_exploitable(self):
        vuln = {"cve_id": "CVE-TEST", "cvss": 10.0, "confidence": 0.99,
                "match_status": "UNVERIFIED"}
        is_exp, reason = self.engine.is_exploitable_condition(vuln, self._dummy_asset())
        self.assertFalse(is_exp, "UNVERIFIED finding must never be exploitable")

    def test_low_confidence_is_not_exploitable(self):
        vuln = {"cve_id": "CVE-TEST", "cvss": 9.0, "confidence": 0.30,
                "match_status": "CONFIRMED"}
        is_exp, reason = self.engine.is_exploitable_condition(vuln, self._dummy_asset())
        self.assertFalse(is_exp, "Confidence < 0.70 must not be exploitable")

    def test_low_cvss_is_not_exploitable(self):
        vuln = {"cve_id": "CVE-TEST", "cvss": 3.0, "confidence": 0.95,
                "match_status": "CONFIRMED"}
        is_exp, reason = self.engine.is_exploitable_condition(vuln, self._dummy_asset())
        self.assertFalse(is_exp, "CVSS <= 4.0 must not be exploitable")


class TestSimulationExecutionAccuracy(unittest.TestCase):
    """Verifies that QAttackAgent trains, updates Q-tables, obeys random seeds, and produces genuine trajectories."""

    def setUp(self):
        self.db_path = "data/test_sim_exec_tmp.json"
        if os.path.exists(self.db_path):
            os.remove(self.db_path)
        self.engine = DigitalTwinEngine(data_filepath=self.db_path)
        self.engine.load_demo_mode()

    def tearDown(self):
        if os.path.exists(self.db_path):
            os.remove(self.db_path)

    def test_reproducible_seed_training(self):
        """Identical random seeds produce identical training rewards."""
        agent1 = QAttackAgent(self.engine.twin_state, alpha=0.1, gamma=0.9, epsilon=0.2, seed=1234)
        hist1 = agent1.train(episodes=20, seed=1234)

        agent2 = QAttackAgent(self.engine.twin_state, alpha=0.1, gamma=0.9, epsilon=0.2, seed=1234)
        hist2 = agent2.train(episodes=20, seed=1234)

        rewards1 = [h["reward"] for h in hist1]
        rewards2 = [h["reward"] for h in hist2]
        self.assertEqual(rewards1, rewards2, "Identical random seeds must produce deterministic training rewards")

    def test_q_table_updates_with_training(self):
        """Training actually populates and modifies the Q-table."""
        agent = QAttackAgent(self.engine.twin_state, alpha=0.1, gamma=0.9, epsilon=0.2, seed=42)
        self.assertEqual(len(agent.q_table), 0, "Untrained agent must start with empty Q-table")
        agent.train(episodes=15, seed=42)
        self.assertGreater(len(agent.q_table), 0, "Trained agent must populate state-action entries in Q-table")

    def test_evaluation_trajectory_extraction(self):
        """evaluate_agent returns genuine evaluated_path and last_trajectory trace."""
        agent = QAttackAgent(self.engine.twin_state, alpha=0.1, gamma=0.9, epsilon=0.2, seed=42)
        agent.train(episodes=25, seed=42)
        res = agent.evaluate_agent(episodes=5)
        self.assertIn("evaluated_path", res)
        self.assertIn("last_trajectory", res)
        self.assertIsInstance(res["evaluated_path"], list)
        self.assertGreater(len(res["evaluated_path"]), 0)


if __name__ == "__main__":
    unittest.main()
