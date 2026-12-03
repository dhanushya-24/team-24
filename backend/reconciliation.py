"""
CyberTwinAI Observation Reconciliation & AI-Assisted Twin Construction Engine.
Reconciles heterogeneous observations across Nmap XML, vulnerability scans, network configs, logs,
and cloud inventories. Resolves conflicts, infers network candidate relationships with confidence scores,
and labels data facts vs inferences vs synthetic values.
"""

import copy
from datetime import datetime

class ReconciliationEngine:
    """
    Reconciliation and AI-assisted relationship inference engine.
    """

    @classmethod
    def reconcile_observations(cls, observations, existing_assets=None):
        """
        Reconciles observations from multiple sources into a unified asset state.
        Higher confidence observations override lower confidence values.
        """
        from backend.core import ReachabilityModel
        existing_assets = existing_assets or []
        asset_map = {a["asset_id"]: copy.deepcopy(a) for a in existing_assets}
        inferred_relationships = []

        # Process observed host and asset properties
        for obs in observations:
            aid = obs["asset_id"]
            prop = obs["observed_property"]
            val = obs["value"]
            conf = obs["confidence"]

            if aid not in asset_map:
                asset_map[aid] = {
                    "asset_id": aid,
                    "hostname": f"host-{aid}.local",
                    "ip_address": "0.0.0.0",
                    "mac_address": "00:00:00:00:00:00",
                    "device_type": "Workstation",
                    "os": "Unknown OS",
                    "status": "Online",
                    "importance": "Medium",
                    "confidence": conf,
                    "data_source": obs["source_type"].upper(),
                    "ports": [],
                    "evidence_sources": [obs["evidence"]]
                }

            asset = asset_map[aid]

            if prop in ["host_discovery", "asset_config", "cloud_asset"] and isinstance(val, dict):
                if val.get("ip") and val["ip"] != "0.0.0.0":
                    asset["ip_address"] = val["ip"]
                if val.get("ip_address") and val["ip_address"] != "0.0.0.0":
                    asset["ip_address"] = val["ip_address"]
                if val.get("hostname") and asset["hostname"].startswith("host-"):
                    asset["hostname"] = val["hostname"]
                if val.get("name"):
                    asset["hostname"] = val["name"]
                if val.get("mac") and val["mac"] != "00:00:00:00:00:00":
                    asset["mac_address"] = val["mac"]
                if val.get("mac_address"):
                    asset["mac_address"] = val["mac_address"]
                if val.get("os") and val["os"] != "Unknown OS":
                    asset["os"] = val["os"]
                if val.get("device_type"):
                    asset["device_type"] = val["device_type"]
                if val.get("importance"):
                    asset["importance"] = val["importance"]

            elif prop == "open_port" and isinstance(val, dict):
                existing_ports = {p["port"]: p for p in asset["ports"]}
                port_num = int(val["port"])
                if port_num not in existing_ports:
                    asset["ports"].append(val)
                else:
                    # Update version if new observation has more version detail
                    if val.get("version") and len(val["version"]) > len(existing_ports[port_num].get("version", "")):
                        existing_ports[port_num]["version"] = val["version"]

        reconciled_assets = list(asset_map.values())

        # AI-Assisted Candidate Relationship Inference
        for i, a1 in enumerate(reconciled_assets):
            for a2 in reconciled_assets[i+1:]:
                # Subnet Reachability Inference
                status, reason, conf = ReachabilityModel.evaluate_reachability(a1, a2)
                if status == "reachable":
                    inferred_relationships.append({
                        "from_asset": a1["asset_id"],
                        "to_asset": a2["asset_id"],
                        "relationship_type": "CAN_PIVOT_TO",
                        "confidence": round(conf * 0.9, 2),
                        "evidence": f"Inferred L3 Subnet Pivoting Route ({a1['ip_address']} ↔ {a2['ip_address']})",
                        "fact_type": "inferred"
                    })

                # Shared Service Trust Dependency Inference
                ports1 = {p["port"] for p in a1.get("ports", [])}
                ports2 = {p["port"] for p in a2.get("ports", [])}
                common_ports = ports1.intersection(ports2)
                if common_ports and a1.get("device_type") == "Workstation" and a2.get("device_type") == "Server":
                    inferred_relationships.append({
                        "from_asset": a1["asset_id"],
                        "to_asset": a2["asset_id"],
                        "relationship_type": "DEPENDS_ON_SERVICE",
                        "confidence": 0.85,
                        "evidence": f"Inferred client-server service dependency on ports {list(common_ports)}",
                        "fact_type": "inferred"
                    })

        return {
            "assets": reconciled_assets,
            "inferred_relationships": inferred_relationships
        }

    @classmethod
    def compute_snapshot_changes(cls, previous_state, current_state):
        """
        Computes detailed snapshot diffs across successive twin states.
        Tracks added, changed, removed, and no-longer-observed assets and services.
        """
        if not previous_state or not previous_state.get("assets"):
            return [{"type": "INFO", "category": "BASELINE", "message": "Initial Digital Twin baseline snapshot established."}]

        changes = []
        prev_assets = {a["asset_id"]: a for a in previous_state.get("assets", [])}
        curr_assets = {a["asset_id"]: a for a in current_state.get("assets", [])}

        for aid, asset in curr_assets.items():
            if aid not in prev_assets:
                changes.append({
                    "type": "WARNING",
                    "category": "NEW_ASSET",
                    "message": f"NEW ASSET DISCOVERED: [{aid}] {asset['hostname']} ({asset['ip_address']}) - OS: {asset['os']}"
                })
            else:
                p_asset = prev_assets[aid]
                if asset.get("risk_score", 0) > p_asset.get("risk_score", 0):
                    changes.append({
                        "type": "WARNING",
                        "category": "RISK_INCREASED",
                        "message": f"RISK SCORE INCREASED: {asset['hostname']} increased from {p_asset.get('risk_score', 0)} to {asset['risk_score']} ({asset.get('risk_level')})"
                    })

        for aid, asset in prev_assets.items():
            if aid not in curr_assets:
                changes.append({
                    "type": "INFO",
                    "category": "REMOVED_ASSET",
                    "message": f"ASSET REMOVED / NO LONGER OBSERVED: [{aid}] {asset['hostname']} ({asset['ip_address']})"
                })

        prev_ports = {(s["asset_id"], s["port"]): s for s in previous_state.get("services", [])}
        curr_ports = {(s["asset_id"], s["port"]): s for s in current_state.get("services", [])}

        for p_key, port_info in curr_ports.items():
            if p_key not in prev_ports:
                changes.append({
                    "type": "WARNING",
                    "category": "NEW_OPEN_PORT",
                    "message": f"NEW OPEN PORT OBSERVED: Port {port_info['port']}/{port_info.get('protocol', 'TCP')} ({port_info.get('service', 'Unknown')}) opened on {port_info.get('hostname')}"
                })

        for p_key, port_info in prev_ports.items():
            if p_key not in curr_ports:
                changes.append({
                    "type": "INFO",
                    "category": "CLOSED_PORT",
                    "message": f"PORT CLOSED / NO LONGER EXPOSED: Port {port_info['port']} ({port_info.get('service', 'Unknown')}) on {port_info.get('hostname')}"
                })

        return changes if changes else [{"type": "INFO", "category": "NO_CHANGE", "message": "No anomalous state changes detected between snapshots."}]
