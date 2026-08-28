import sys
import argparse
from core.parser import VerilogParser
from core.heuristic_engine import ThreatDetector

def main():
    parser = argparse.ArgumentParser(description="TRACER-X Hardware Trojan CLI Scanner")
    parser.add_argument("file", help="Path to the Verilog netlist file (.v)")
    parser.add_argument("--strict", action="store_true", help="Exit with non-zero status if threats found")
    args = parser.parse_args()

    with open(args.file, "r") as f:
        code = f.read()

    v_parser = VerilogParser()
    graph = v_parser.parse(code)
    detector = ThreatDetector(graph)
    threats = detector.analyze()

    print(f"\n[+] Scanned {args.file}: Found {len(threats)} potential hardware vulnerabilities.")
    for t in threats:
        print(f"  [{t['severity']}] {t['type']} -> Node: {t['target_node']}")
        print(f"      Details: {t['details']}")

    if args.strict and threats:
        sys.exit(1)

if __name__ == "__main__":
    main()