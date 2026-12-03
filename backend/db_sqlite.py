"""
CyberTwinAI Local SQLite Persistent Datastore Module.
Provides SQLite database persistence for Digital Twin assets, services, vulnerabilities,
observations, version history, risk records, and What-If experiment results.
Ensures state survives Streamlit application restarts.
"""

import os
import json
import sqlite3
from datetime import datetime

class SQLiteManager:
    """
    SQLite persistence manager for CyberTwinAI.
    Database stored at data/cybertwin.db.
    """

    DB_PATH = os.path.join("data", "cybertwin.db")

    def __init__(self, db_path=None):
        self.db_path = db_path or self.DB_PATH
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self.init_db()

    def get_connection(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def init_db(self):
        """Initializes database schema tables."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS assets (
                asset_id TEXT PRIMARY KEY,
                hostname TEXT,
                ip_address TEXT,
                mac_address TEXT,
                device_type TEXT,
                os TEXT,
                status TEXT,
                importance TEXT,
                risk_score REAL,
                risk_level TEXT,
                data_source TEXT,
                updated_at TEXT
            )
            """)

            cursor.execute("""
            CREATE TABLE IF NOT EXISTS services (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                asset_id TEXT,
                port INTEGER,
                protocol TEXT,
                service TEXT,
                version TEXT,
                state TEXT,
                updated_at TEXT,
                FOREIGN KEY(asset_id) REFERENCES assets(asset_id)
            )
            """)

            cursor.execute("""
            CREATE TABLE IF NOT EXISTS vulnerabilities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                cve_id TEXT,
                asset_id TEXT,
                title TEXT,
                severity TEXT,
                cvss REAL,
                affected_service TEXT,
                affected_version TEXT,
                updated_at TEXT,
                FOREIGN KEY(asset_id) REFERENCES assets(asset_id)
            )
            """)

            cursor.execute("""
            CREATE TABLE IF NOT EXISTS observations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source_type TEXT,
                source_id TEXT,
                asset_id TEXT,
                observed_property TEXT,
                value_json TEXT,
                evidence TEXT,
                confidence REAL,
                fact_type TEXT,
                import_timestamp TEXT
            )
            """)

            cursor.execute("""
            CREATE TABLE IF NOT EXISTS twin_versions (
                version INTEGER PRIMARY KEY,
                timestamp TEXT,
                asset_count INTEGER,
                open_ports_count INTEGER,
                vulnerabilities_count INTEGER,
                avg_risk_score REAL,
                changes_json TEXT
            )
            """)

            cursor.execute("""
            CREATE TABLE IF NOT EXISTS risk_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                avg_risk_score REAL,
                total_assets INTEGER,
                critical_assets_count INTEGER
            )
            """)

            cursor.execute("""
            CREATE TABLE IF NOT EXISTS whatif_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                target_asset TEXT,
                defense_action TEXT,
                parameter TEXT,
                before_risk REAL,
                after_risk REAL,
                risk_reduction REAL,
                paths_broken INTEGER
            )
            """)

            conn.commit()

    def save_twin_state(self, twin_state, version=1, changes=None):
        """Saves current twin state dictionary to SQLite tables inside a transaction."""
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        assets = twin_state.get("assets", [])
        services = twin_state.get("services", [])
        vulnerabilities = twin_state.get("vulnerabilities", [])

        with self.get_connection() as conn:
            cursor = conn.cursor()

            # Replace assets for active twin state
            cursor.execute("DELETE FROM assets")
            for a in assets:
                cursor.execute("""
                INSERT INTO assets (asset_id, hostname, ip_address, mac_address, device_type, os, status, importance, risk_score, risk_level, data_source, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    a["asset_id"], a.get("hostname"), a.get("ip_address"), a.get("mac_address"),
                    a.get("device_type"), a.get("os"), a.get("status"), a.get("importance"),
                    float(a.get("risk_score", 0.0)), a.get("risk_level"), a.get("data_source"), now_str
                ))

            # Replace services for active assets
            cursor.execute("DELETE FROM services")
            for s in services:
                cursor.execute("""
                INSERT INTO services (asset_id, port, protocol, service, version, state, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """, (
                    s["asset_id"], int(s["port"]), s.get("protocol", "TCP"),
                    s.get("service"), s.get("version"), s.get("state", "Open"), now_str
                ))

            # Replace vulnerabilities for active assets
            cursor.execute("DELETE FROM vulnerabilities")
            for v in vulnerabilities:
                cursor.execute("""
                INSERT INTO vulnerabilities (cve_id, asset_id, title, severity, cvss, affected_service, affected_version, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    v["cve_id"], v["asset_id"], v.get("title"), v.get("severity"),
                    float(v.get("cvss", 5.0)), v.get("affected_service"), v.get("affected_version"), now_str
                ))

            # Record version history
            avg_risk = round(sum([a.get("risk_score", 0.0) for a in assets]) / max(len(assets), 1), 1)
            cursor.execute("""
            INSERT INTO twin_versions (version, timestamp, asset_count, open_ports_count, vulnerabilities_count, avg_risk_score, changes_json)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(version) DO UPDATE SET
                timestamp=excluded.timestamp,
                asset_count=excluded.asset_count,
                open_ports_count=excluded.open_ports_count,
                vulnerabilities_count=excluded.vulnerabilities_count,
                avg_risk_score=excluded.avg_risk_score,
                changes_json=excluded.changes_json
            """, (
                int(version), now_str, len(assets), len(services), len(vulnerabilities), avg_risk, json.dumps(changes or [])
            ))

            # Record risk history entry
            crit_count = len([a for a in assets if a.get("risk_level") in ["High", "Critical"]])
            cursor.execute("""
            INSERT INTO risk_history (timestamp, avg_risk_score, total_assets, critical_assets_count)
            VALUES (?, ?, ?, ?)
            """, (now_str, avg_risk, len(assets), crit_count))

            conn.commit()
        return True

    def save_observations(self, observations):
        """Applies batch observations into SQLite observations table."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            for obs in observations:
                cursor.execute("""
                INSERT INTO observations (source_type, source_id, asset_id, observed_property, value_json, evidence, confidence, fact_type, import_timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    obs["source_type"], obs["source_id"], obs["asset_id"], obs["observed_property"],
                    json.dumps(obs["value"]), obs["evidence"], obs["confidence"], obs["fact_type"], obs["import_timestamp"]
                ))
            conn.commit()

    def load_twin_state(self):
        """Reconstructs current Digital Twin state from SQLite tables."""
        with self.get_connection() as conn:
            cursor = conn.cursor()

            # Load assets
            cursor.execute("SELECT * FROM assets")
            asset_rows = cursor.fetchall()
            if not asset_rows:
                return None

            assets = [dict(row) for row in asset_rows]

            # Load services
            cursor.execute("SELECT * FROM services")
            service_rows = cursor.fetchall()
            services = [dict(row) for row in service_rows]

            # Load vulnerabilities
            cursor.execute("SELECT * FROM vulnerabilities")
            vuln_rows = cursor.fetchall()
            vulnerabilities = [dict(row) for row in vuln_rows]

            # Attach ports list to each asset
            srv_by_asset = {}
            for s in services:
                aid = s["asset_id"]
                if aid not in srv_by_asset:
                    srv_by_asset[aid] = []
                srv_by_asset[aid].append({
                    "port": s["port"],
                    "protocol": s["protocol"],
                    "state": s["state"],
                    "service": s["service"],
                    "version": s["version"]
                })

            for a in assets:
                a["ports"] = srv_by_asset.get(a["asset_id"], [])
                a["open_ports_count"] = len(a["ports"])

            return {
                "assets": assets,
                "services": services,
                "vulnerabilities": vulnerabilities,
                "risks": []
            }

    def get_version_history(self):
        """Retrieves twin version history."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM twin_versions ORDER BY version DESC")
            return [dict(row) for row in cursor.fetchall()]

    def query_table(self, table_name, limit=50):
        """Read-only helper to query any SQLite table."""
        allowed_tables = ["assets", "services", "vulnerabilities", "observations", "twin_versions", "risk_history", "whatif_results"]
        if table_name not in allowed_tables:
            raise ValueError(f"Invalid table name: {table_name}")
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(f"SELECT * FROM {table_name} LIMIT ?", (limit,))
            return [dict(row) for row in cursor.fetchall()]
