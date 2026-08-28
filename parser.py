import re
import networkx as nx

class VerilogParser:
    def __init__(self):
        self.supported_primitives = {"and", "nand", "or", "nor", "xor", "xnor", "not", "buf"}

    def parse(self, verilog_code: str) -> nx.DiGraph:
        graph = nx.DiGraph()
        clean_code = re.sub(r"//.*", "", verilog_code)
        clean_code = re.sub(r"/\*.*?\*/", "", clean_code, flags=re.DOTALL)
        
        module_match = re.search(r"\bmodule\s+(\w+)\s*\((.*?)\);", clean_code, re.DOTALL)
        graph.graph["module_name"] = module_match.group(1) if module_match else "unknown_module"

        for inp in re.findall(r"\binput\s+([^;]+);", clean_code):
            for sig in [s.strip() for s in inp.split(",")]:
                if sig: graph.add_node(sig, type="PRIMARY_INPUT", category="input")

        for outp in re.findall(r"\boutput\s+([^;]+);", clean_code):
            for sig in [s.strip() for s in outp.split(",")]:
                if sig: graph.add_node(sig, type="PRIMARY_OUTPUT", category="output")

        for wire in re.findall(r"\bwire\s+([^;]+);", clean_code):
            for sig in [s.strip() for s in wire.split(",")]:
                if sig and sig not in graph: graph.add_node(sig, type="WIRE", category="wire")

        gate_regex = re.compile(r"\b(and|nand|or|nor|xor|xnor|not|buf)\s+(?:(\w+)\s*)?\(([^)]+)\);", re.IGNORECASE)
        gate_counter = 0
        for match in gate_regex.finditer(clean_code):
            gate_type = match.group(1).lower()
            gate_inst = match.group(2) or f"{gate_type}_inst_{gate_counter}"
            ports = [p.strip() for p in match.group(3).split(",")]
            gate_counter += 1
            if len(ports) < 2: continue

            out_pin, in_pins = ports[0], ports[1:]
            graph.add_node(gate_inst, type=gate_type.upper(), category="gate", inputs=in_pins, output=out_pin)
            if not graph.has_node(out_pin): graph.add_node(out_pin, type="WIRE", category="wire")
            graph.add_edge(gate_inst, out_pin, role="drives")

            for in_pin in in_pins:
                if not graph.has_node(in_pin): graph.add_node(in_pin, type="WIRE", category="wire")
                graph.add_edge(in_pin, gate_inst, role="feeds")

        return graph
