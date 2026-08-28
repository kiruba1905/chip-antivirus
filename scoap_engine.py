import networkx as nx

class SCOAPEngine:
    def __init__(self, graph: nx.DiGraph):
        self.graph = graph
        self.cc0 = {}
        self.cc1 = {}

    def compute_metrics(self):
        for node, data in self.graph.nodes(data=True):
            if data.get("category") == "input":
                self.cc0[node] = 1
                self.cc1[node] = 1
            else:
                self.cc0[node] = 1_000_000
                self.cc1[node] = 1_000_000

        changed = True
        iterations = 0
        while changed and iterations < 50:
            changed = False
            iterations += 1
            for node, data in self.graph.nodes(data=True):
                if data.get("category") == "gate":
                    gtype = data.get("type", "").lower()
                    in_pins = data.get("inputs", [])
                    in_cc0 = [self.cc0.get(p, 1_000_000) for p in in_pins]
                    in_cc1 = [self.cc1.get(p, 1_000_000) for p in in_pins]
                    old_0, old_1 = self.cc0[node], self.cc1[node]
                    new_0, new_1 = old_0, old_1

                    if gtype == "and":
                        new_0 = min(in_cc0) + 1 if in_cc0 else 1
                        new_1 = sum(in_cc1) + 1 if in_cc1 else 1
                    elif gtype == "nand":
                        new_0 = sum(in_cc1) + 1 if in_cc1 else 1
                        new_1 = min(in_cc0) + 1 if in_cc0 else 1
                    elif gtype == "or":
                        new_0 = sum(in_cc0) + 1 if in_cc0 else 1
                        new_1 = min(in_cc1) + 1 if in_cc1 else 1
                    elif gtype == "nor":
                        new_0 = min(in_cc1) + 1 if in_cc1 else 1
                        new_1 = sum(in_cc0) + 1 if in_cc0 else 1
                    elif gtype == "not":
                        new_0 = in_cc1[0] + 1 if in_cc1 else 1
                        new_1 = in_cc0[0] + 1 if in_cc0 else 1
                    elif gtype == "buf":
                        new_0 = in_cc0[0] + 1 if in_cc0 else 1
                        new_1 = in_cc1[0] + 1 if in_cc1 else 1
                    elif gtype in ["xor", "xnor"]:
                        if len(in_pins) >= 2:
                            new_0 = min(in_cc0[0] + in_cc0[1], in_cc1[0] + in_cc1[1]) + 1
                            new_1 = min(in_cc0[0] + in_cc1[1], in_cc1[0] + in_cc0[1]) + 1

                    if new_0 != old_0 or new_1 != old_1:
                        self.cc0[node] = new_0
                        self.cc1[node] = new_1
                        changed = True
                        out_wire = data.get("output")
                        if out_wire:
                            self.cc0[out_wire] = new_0
                            self.cc1[out_wire] = new_1
        return self.cc0, self.cc1
