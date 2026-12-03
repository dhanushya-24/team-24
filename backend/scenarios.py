"""
CyberTwinAI Offline Network Topology Scenario Generator.
Provides reproducible local scenarios for testing reachability, attack paths, Q-learning, and What-If defenses.
Requires zero external network connections or cloud dependencies.
"""

SCENARIOS = {
    "flat_network": {
        "name": "Flat Network Topology (Unsegmented)",
        "description": "All workstation and server hosts reside on a single unsegmented subnet (192.168.1.0/24) with full internal L2/L3 reachability.",
        "assets": [
            {
                "asset_id": "AST-FLAT-01",
                "hostname": "gateway-router.local",
                "ip_address": "192.168.1.1",
                "mac_address": "00:11:22:33:44:55",
                "device_type": "Router",
                "os": "Cisco IOS",
                "status": "Online",
                "importance": "High",
                "asset_criticality": "High",
                "reachability_status": "reachable",
                "evidence_source": "Scenario Config (Flat Network)",
                "confidence": 1.0,
                "data_source": "SCENARIO_PRESET",
                "ports": [
                    {"port": 22, "protocol": "TCP", "state": "Open", "service": "SSH", "version": "OpenSSH 7.6p1"},
                    {"port": 80, "protocol": "TCP", "state": "Open", "service": "HTTP", "version": "Cisco Web UI"}
                ]
            },
            {
                "asset_id": "AST-FLAT-02",
                "hostname": "user-workstation-01.local",
                "ip_address": "192.168.1.15",
                "mac_address": "00:11:22:33:44:66",
                "device_type": "Workstation",
                "os": "Windows 10 Pro",
                "status": "Online",
                "importance": "Medium",
                "asset_criticality": "Medium",
                "reachability_status": "reachable",
                "evidence_source": "Scenario Config (Flat Network)",
                "confidence": 1.0,
                "data_source": "SCENARIO_PRESET",
                "ports": [
                    {"port": 445, "protocol": "TCP", "state": "Open", "service": "SMB", "version": "Microsoft Windows SMBv2"}
                ]
            },
            {
                "asset_id": "AST-FLAT-03",
                "hostname": "internal-webserver.local",
                "ip_address": "192.168.1.50",
                "mac_address": "00:11:22:33:44:77",
                "device_type": "Server",
                "os": "Ubuntu Linux 20.04",
                "status": "Online",
                "importance": "Critical",
                "asset_criticality": "Critical",
                "reachability_status": "reachable",
                "evidence_source": "Scenario Config (Flat Network)",
                "confidence": 1.0,
                "data_source": "SCENARIO_PRESET",
                "ports": [
                    {"port": 80, "protocol": "TCP", "state": "Open", "service": "HTTP", "version": "Apache httpd 2.4.41"},
                    {"port": 21, "protocol": "TCP", "state": "Open", "service": "FTP", "version": "vsftpd 2.3.4"}
                ]
            }
        ]
    },
    "segmented_network": {
        "name": "Segmented Subnet Topology (DMZ vs Internal)",
        "description": "Multi-subnet enterprise network separating public DMZ servers (192.168.1.0/24) from isolated internal database subnets (10.0.2.0/24).",
        "assets": [
            {
                "asset_id": "AST-SEG-01",
                "hostname": "firewall-gateway.local",
                "ip_address": "192.168.1.1",
                "mac_address": "00:AA:BB:CC:DD:01",
                "device_type": "Router",
                "os": "pfSense FreeBSD",
                "status": "Online",
                "importance": "Critical",
                "asset_criticality": "Critical",
                "reachability_status": "reachable",
                "evidence_source": "Scenario Config (Segmented Network)",
                "confidence": 1.0,
                "data_source": "SCENARIO_PRESET",
                "ports": [
                    {"port": 443, "protocol": "TCP", "state": "Open", "service": "HTTPS", "version": "pfSense WebGUI"}
                ]
            },
            {
                "asset_id": "AST-SEG-02",
                "hostname": "public-dmz-web.local",
                "ip_address": "192.168.1.20",
                "mac_address": "00:AA:BB:CC:DD:02",
                "device_type": "Server",
                "os": "Debian Linux",
                "status": "Online",
                "importance": "High",
                "asset_criticality": "High",
                "reachability_status": "reachable",
                "evidence_source": "Scenario Config (Segmented Network)",
                "confidence": 1.0,
                "data_source": "SCENARIO_PRESET",
                "ports": [
                    {"port": 80, "protocol": "TCP", "state": "Open", "service": "HTTP", "version": "nginx 1.18.0"},
                    {"port": 8080, "protocol": "TCP", "state": "Open", "service": "HTTP-Proxy", "version": "Apache Tomcat 9.0"}
                ]
            },
            {
                "asset_id": "AST-SEG-03",
                "hostname": "isolated-db-server.local",
                "ip_address": "10.0.2.100",
                "mac_address": "00:AA:BB:CC:DD:03",
                "device_type": "Server",
                "os": "Red Hat Enterprise Linux 8",
                "status": "Online",
                "importance": "Critical",
                "asset_criticality": "Critical",
                "reachability_status": "not_reachable",
                "evidence_source": "Scenario Config (Segmented Network)",
                "confidence": 1.0,
                "data_source": "SCENARIO_PRESET",
                "ports": [
                    {"port": 3306, "protocol": "TCP", "state": "Open", "service": "MySQL", "version": "MySQL 8.0.25"}
                ]
            }
        ]
    },
    "vulnerable_web_server": {
        "name": "High-Vulnerability Web & IRC Server",
        "description": "Lab environment hosting critical legacy backdoors (vsftpd 2.3.4, UnrealIRCd, ProFTPD) matching Metasploitable2 vulnerabilities.",
        "assets": [
            {
                "asset_id": "AST-VULN-01",
                "hostname": "attacker-entry-pc.local",
                "ip_address": "192.168.56.102",
                "mac_address": "08:00:27:11:22:33",
                "device_type": "Workstation",
                "os": "Kali Linux",
                "status": "Online",
                "importance": "Medium",
                "asset_criticality": "Medium",
                "reachability_status": "reachable",
                "evidence_source": "Scenario Config (Vulnerable Server)",
                "confidence": 1.0,
                "data_source": "SCENARIO_PRESET",
                "ports": [
                    {"port": 22, "protocol": "TCP", "state": "Open", "service": "SSH", "version": "OpenSSH 8.4p1"}
                ]
            },
            {
                "asset_id": "AST-VULN-02",
                "hostname": "metasploitable2.local",
                "ip_address": "192.168.56.101",
                "mac_address": "08:00:27:88:99:AA",
                "device_type": "Server",
                "os": "Linux 2.6.x (Metasploitable)",
                "status": "Online",
                "importance": "Critical",
                "asset_criticality": "Critical",
                "reachability_status": "reachable",
                "evidence_source": "Scenario Config (Vulnerable Server)",
                "confidence": 1.0,
                "data_source": "SCENARIO_PRESET",
                "ports": [
                    {"port": 21, "protocol": "TCP", "state": "Open", "service": "FTP", "version": "vsftpd 2.3.4"},
                    {"port": 22, "protocol": "TCP", "state": "Open", "service": "SSH", "version": "OpenSSH 4.7p1"},
                    {"port": 6667, "protocol": "TCP", "state": "Open", "service": "IRC", "version": "UnrealIRCd"},
                    {"port": 139, "protocol": "TCP", "state": "Open", "service": "Samba", "version": "Samba 3.X"}
                ]
            }
        ]
    },
    "compromised_workstation": {
        "name": "Compromised Employee Workstation Pivot",
        "description": "Models a lateral movement scenario where an infected employee workstation attempts privilege escalation towards the Active Directory Domain Controller.",
        "assets": [
            {
                "asset_id": "AST-COMP-01",
                "hostname": "finance-pc-04.local",
                "ip_address": "192.168.1.42",
                "mac_address": "00:50:56:AA:BB:CC",
                "device_type": "Workstation",
                "os": "Windows 10 Enterprise",
                "status": "Online",
                "importance": "High",
                "asset_criticality": "High",
                "reachability_status": "reachable",
                "evidence_source": "Scenario Config (Compromised Workstation)",
                "confidence": 1.0,
                "data_source": "SCENARIO_PRESET",
                "ports": [
                    {"port": 445, "protocol": "TCP", "state": "Open", "service": "SMB", "version": "SMBv2 Microsoft"}
                ]
            },
            {
                "asset_id": "AST-COMP-02",
                "hostname": "corp-dc-01.local",
                "ip_address": "192.168.1.10",
                "mac_address": "00:50:56:DD:EE:FF",
                "device_type": "Server",
                "os": "Windows Server 2019",
                "status": "Online",
                "importance": "Critical",
                "asset_criticality": "Critical",
                "reachability_status": "reachable",
                "evidence_source": "Scenario Config (Compromised Workstation)",
                "confidence": 1.0,
                "data_source": "SCENARIO_PRESET",
                "ports": [
                    {"port": 88, "protocol": "TCP", "state": "Open", "service": "Kerberos", "version": "Microsoft Windows Kerberos"},
                    {"port": 389, "protocol": "TCP", "state": "Open", "service": "LDAP", "version": "Active Directory LDAP"}
                ]
            }
        ]
    },
    "protected_database": {
        "name": "Protected Corporate Database",
        "description": "High-security database zone protected behind reverse proxy application servers.",
        "assets": [
            {
                "asset_id": "AST-PROT-01",
                "hostname": "app-gateway-01.local",
                "ip_address": "192.168.1.100",
                "mac_address": "00:1E:67:11:22:33",
                "device_type": "Server",
                "os": "Red Hat Enterprise Linux 8",
                "status": "Online",
                "importance": "High",
                "asset_criticality": "High",
                "reachability_status": "reachable",
                "evidence_source": "Scenario Config (Protected DB)",
                "confidence": 1.0,
                "data_source": "SCENARIO_PRESET",
                "ports": [
                    {"port": 443, "protocol": "TCP", "state": "Open", "service": "HTTPS", "version": "Nginx Reverse Proxy 1.20"}
                ]
            },
            {
                "asset_id": "AST-PROT-02",
                "hostname": "oracle-master-db.local",
                "ip_address": "10.0.3.50",
                "mac_address": "00:1E:67:44:55:66",
                "device_type": "Server",
                "os": "Oracle Linux 8",
                "status": "Online",
                "importance": "Critical",
                "asset_criticality": "Critical",
                "reachability_status": "not_reachable",
                "evidence_source": "Scenario Config (Protected DB)",
                "confidence": 1.0,
                "data_source": "SCENARIO_PRESET",
                "ports": [
                    {"port": 1521, "protocol": "TCP", "state": "Open", "service": "Oracle-TNS", "version": "Oracle TNS Listener 19c"}
                ]
            }
        ]
    },
    "routed_pivot_network": {
        "name": "Routed Subnet Pivot (Multi-Hop)",
        "description": "Multi-subnet enterprise network where external web server (192.168.1.50) must route through Gateway Router (192.168.1.1) to reach internal workstation (10.0.2.15) on a separate subnet.",
        "assets": [
            {
                "asset_id": "AST-ROUTE-01",
                "hostname": "internal-webserver.local",
                "ip_address": "192.168.1.50",
                "mac_address": "00:11:22:33:44:77",
                "device_type": "Server",
                "os": "Ubuntu Linux 20.04",
                "status": "Online",
                "importance": "High",
                "asset_criticality": "High",
                "reachability_status": "reachable",
                "evidence_source": "Scenario Config (Routed Pivot)",
                "confidence": 1.0,
                "data_source": "SCENARIO_PRESET",
                "ports": [
                    {"port": 80, "protocol": "TCP", "state": "Open", "service": "HTTP", "version": "Apache httpd 2.4.41"},
                    {"port": 21, "protocol": "TCP", "state": "Open", "service": "FTP", "version": "vsftpd 2.3.4"}
                ]
            },
            {
                "asset_id": "AST-ROUTE-02",
                "hostname": "gateway-router.local",
                "ip_address": "192.168.1.1",
                "mac_address": "00:11:22:33:44:55",
                "device_type": "Router",
                "os": "Cisco IOS",
                "status": "Online",
                "importance": "Critical",
                "asset_criticality": "Critical",
                "reachability_status": "reachable",
                "evidence_source": "Scenario Config (Routed Pivot)",
                "confidence": 1.0,
                "data_source": "SCENARIO_PRESET",
                "ports": [
                    {"port": 22, "protocol": "TCP", "state": "Open", "service": "SSH", "version": "OpenSSH 7.6p1"},
                    {"port": 80, "protocol": "TCP", "state": "Open", "service": "HTTP", "version": "Cisco Web UI"}
                ]
            },
            {
                "asset_id": "AST-ROUTE-03",
                "hostname": "user-workstation-01.local",
                "ip_address": "10.0.2.15",
                "mac_address": "00:11:22:33:44:66",
                "device_type": "Workstation",
                "os": "Windows 10 Pro",
                "status": "Online",
                "importance": "Medium",
                "asset_criticality": "Medium",
                "reachability_status": "reachable",
                "evidence_source": "Scenario Config (Routed Pivot)",
                "confidence": 1.0,
                "data_source": "SCENARIO_PRESET",
                "ports": [
                    {"port": 445, "protocol": "TCP", "state": "Open", "service": "SMB", "version": "Microsoft Windows SMBv2"}
                ]
            }
        ]
    }
}
