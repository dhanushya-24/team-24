import os, glob
base = r"C:\Users\dhanu\.gemini\antigravity\scratch\CyberTwinAI"
from backend.nmap_parser import NmapXMLParser
for f in glob.glob(os.path.join(base, "data", "*.xml")):
    res = NmapXMLParser.validate_and_parse(f)
    print(os.path.basename(f), "-> success:", res['success'], "count:", len(res['assets']), "IPs:", [a['ip_address'] for a in res['assets']])
