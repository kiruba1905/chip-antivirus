import networkx as nx
from .scoap_engine import SCOAPEngine

class ThreatDetector:
    def __init__(self, graph: nx.DiGraph):
        self.graph = graph
        self.scoap = SCOAPEngine(graph)

    def analyze(self):
        cc0, cc1 = self.scoap.compute_metrics()
        findings = []

        for node, data in self.graph.nodes(data=True):
            if data.get("category") == "gate":
                in_pins = data.get("inputs", [])
                fan_in = len(in_pins)
                c0 = cc0.get(node, 1)
                c1 = cc1.get(node, 1)
                rarity_score = c0 * c1

                if fan_in >= 4 and rarity_score >= 12:
                    findings.append({
                        "id": f"HT-TRIG-{node}",
                        "type": "Hardware Trojan Trigger",
                        "severity": "CRITICAL",
                        "target_node": node,
                        "details": f"Rare activation condition detected (Fan-in: {fan_in}, SCOAP CC0*CC1: {rarity_score}).",
                        "remediation": f"Isolate trigger inputs or comment out instance \x27{node}\x27."
                    })

        visited_inverters = set()
        for node, data in self.graph.nodes(data=True):
            if data.get("type") == "NOT" and node not in visited_inverters:
                chain = [node]
                curr = node
                while True:
                    visited_inverters.add(curr)
                    out_wire = self.graph.nodes[curr].get("output")
                    if not out_wire: break
                    next_gates = [
                        tgt for _, tgt, _ in self.graph.out_edges(out_wire, data=True)
                        if self.graph.nodes[tgt].get("type") == "NOT"
                    ]
                    if next_gates:
                        curr = next_gates[0]
                        chain.append(curr)
                    else:
                        break

                if len(chain) >= 4:
                    findings.append({
                        "id": f"SC-DELAY-{chain[0]}",
                        "type": "Timing Side-Channel Delay Line",
                        "severity": "HIGH",
                        "target_node": chain[0],
                        "details": f"Cascading delay chain detected ({len(chain)} sequential inverters: {' -> '.join(chain)}).",
                        "remediation": f"Bypass covert delay buffer chain starting at \x27{chain[0]}\x27."
                    })
        return findings
