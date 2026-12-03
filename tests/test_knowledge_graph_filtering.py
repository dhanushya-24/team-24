import unittest
from backend.core import DigitalTwinEngine
from backend.knowledge_graph import DigitalTwinKnowledgeGraph
from backend.topology import TopologyVisualizer

class TestKnowledgeGraphFiltering(unittest.TestCase):
    def setUp(self):
        self.engine = DigitalTwinEngine()
        self.engine.import_nmap_scan_xml("data/scan.xml")
        self.twin_state = self.engine.get_digital_twin_state()
        self.kg = DigitalTwinKnowledgeGraph(self.twin_state)
        self.g = self.kg.get_graph()

    def test_vulnerability_node_detection_not_zero(self):
        """Ensures vulnerability nodes are counted correctly and not zero when vulnerabilities exist."""
        vuln_nodes = [
            n for n, d in self.g.nodes(data=True)
            if d.get("node_type", "").lower() in ["vulnerability", "vuln"]
            or str(n).startswith(("vuln:", "cve:"))
        ]
        self.assertGreater(len(vuln_nodes), 0, "Vulnerability nodes should be detected in knowledge graph")

    def test_entity_filters_produce_distinct_subgraphs(self):
        """Verifies that selecting different filters produces different node counts and graphs."""
        # All entities
        all_nodes = set(self.g.nodes())

        # Hosts only
        hosts_nodes = set(
            n for n, d in self.g.nodes(data=True)
            if d.get("node_type", "").lower() in ["asset", "host", "ip", "os", "risk"]
            or str(n).startswith(("asset:", "ip:", "os:", "risk:"))
        )

        # Hosts and services
        hosts_services_nodes = set(
            n for n, d in self.g.nodes(data=True)
            if d.get("node_type", "").lower() in ["asset", "host", "ip", "os", "risk", "port", "service"]
            or str(n).startswith(("asset:", "ip:", "os:", "risk:", "port:", "service:"))
        )

        # Vulnerabilities only (vulnerability chain)
        v_nodes = [
            n for n, d in self.g.nodes(data=True)
            if d.get("node_type", "").lower() in ["vulnerability", "vuln"]
            or str(n).startswith(("vuln:", "cve:"))
        ]
        vuln_chain = set(v_nodes)
        for vn in v_nodes:
            vuln_chain.update(self.g.predecessors(vn))

        self.assertNotEqual(len(all_nodes), len(hosts_nodes))
        self.assertNotEqual(len(all_nodes), len(vuln_chain))
        self.assertGreater(len(all_nodes), len(hosts_services_nodes))
        self.assertGreater(len(hosts_services_nodes), len(hosts_nodes))
        self.assertGreater(len(vuln_chain), 0)

        # Plotly figures generate successfully for each subgraph
        fig_all = TopologyVisualizer.create_knowledge_graph_figure(self.g.subgraph(all_nodes))
        fig_vuln = TopologyVisualizer.create_knowledge_graph_figure(self.g.subgraph(vuln_chain))
        self.assertIsNotNone(fig_all)
        self.assertIsNotNone(fig_vuln)

if __name__ == "__main__":
    unittest.main()
