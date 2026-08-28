import os
import sys
import webbrowser
from src.parser import parse_verilog_netlist
from src.analyzers.trojan_detector import detect_hardware_trojans
from src.analyzers.timing_analyzer import detect_timing_side_channels
from src.analyzers.scoap_analyzer import compute_scoap_controllability
from src.visualizer import generate_interactive_graph

def run_chip_antivirus(verilog_file="benchmarks/clean_circuit.v"):
    if not os.path.exists(verilog_file):
        print(f"[!] Error: File '{verilog_file}' not found.")
        return

    with open(verilog_file, "r") as f:
        netlist_code = f.read()

    # 1. Parse Graph
    graph = parse_verilog_netlist(netlist_code)

    # 2. Run Security Analyzers
    trojan_threats = detect_hardware_trojans(graph, fanin_threshold=4)
    timing_threats = detect_timing_side_channels(graph, chain_threshold=3)
    scoap_data = compute_scoap_controllability(graph)
    all_threats = trojan_threats + timing_threats

    # 3. Generate Interactive Graph HTML
    generate_interactive_graph(graph, all_threats, output_path="threat_graph.html")

    # 4. Build Dashboard HTML
    if all_threats:
        table_rows = "".join([
            f"<tr style='background:rgba(255, 77, 77, 0.15); border-bottom: 1px solid #444;'>"
            f"<td style='padding:12px; color:#ff4d4d; font-weight:bold;'>{t['risk_level']}</td>"
            f"<td style='padding:12px; font-weight:bold; color:#fff;'>{t['target_node']}</td>"
            f"<td style='padding:12px; color:#ddd;'>{t['threat_class']}</td>"
            f"<td style='padding:12px; color:#aaa;'>{t['description']}</td>"
            f"</tr>"
            for t in all_threats
        ])
    else:
        table_rows = """
        <tr style='background:rgba(0, 210, 106, 0.15); border-bottom: 1px solid #444;'>
            <td style='padding:12px; color:#00d26a; font-weight:bold;'>CLEAN</td>
            <td style='padding:12px; color:#fff;'>All Circuit Nodes</td>
            <td style='padding:12px; color:#ddd;'>Passed Structural Heuristics</td>
            <td style='padding:12px; color:#aaa;'>No rare-activation triggers or timing delay chains found.</td>
        </tr>
        """

    dashboard_html = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>ChipGuard: Hardware Security Scanner</title>
        <style>
            body {{ font-family: 'Segoe UI', sans-serif; background: #0f1117; color: #fff; margin: 0; padding: 20px; }}
            .container {{ display: flex; gap: 20px; }}
            .left-panel {{ flex: 1; }}
            .right-panel {{ flex: 1.2; }}
            .card {{ background: #1a1c23; border-radius: 10px; padding: 20px; margin-bottom: 20px; border: 1px solid #2d3139; }}
            .metrics {{ display: flex; gap: 15px; margin-bottom: 20px; }}
            .metric-box {{ flex: 1; background: #232733; padding: 15px; border-radius: 8px; text-align: center; border-left: 4px solid #00d26a; }}
            .metric-box.danger {{ border-left-color: {'#ff4d4d' if all_threats else '#00d26a'}; }}
            .metric-box h3 {{ margin: 0; font-size: 24px; }}
            .metric-box p {{ margin: 5px 0 0 0; color: #8a8f98; font-size: 13px; }}
            table {{ width: 100%; border-collapse: collapse; text-align: left; font-size: 14px; }}
            th {{ padding: 12px; background: #232733; color: #00d26a; }}
            iframe {{ width: 100%; height: 700px; border: 1px solid #2d3139; border-radius: 10px; }}
        </style>
    </head>
    <body>
        <h1>🛡️ ChipGuard: Hardware Security & Trojan Scanner</h1>
        <p style="color: #8a8f98;">Analyzing Netlist: <strong style="color: #00d26a;">{verilog_file}</strong></p>
        
        <div class="metrics">
            <div class="metric-box"><h3>{len(graph.nodes())}</h3><p>TOTAL NODES</p></div>
            <div class="metric-box"><h3>{len(graph.edges())}</h3><p>TOTAL WIRES</p></div>
            <div class="metric-box danger"><h3>{len(trojan_threats)}</h3><p>TROJANS DETECTED</p></div>
            <div class="metric-box danger"><h3>{len(timing_threats)}</h3><p>TIMING LEAKS</p></div>
        </div>

        <div class="container">
            <div class="left-panel">
                <div class="card">
                    <h2>🚨 Anomaly Report</h2>
                    <table>
                        <thead><tr><th>Risk</th><th>Node</th><th>Threat Category</th><th>Description</th></tr></thead>
                        <tbody>{table_rows}</tbody>
                    </table>
                </div>
            </div>
            <div class="right-panel">
                <div class="card" style="padding: 10px;">
                    <h2 style="margin-left: 10px;">🌐 Interactive Topology Map</h2>
                    <iframe src="threat_graph.html"></iframe>
                </div>
            </div>
        </div>
    </body>
    </html>
    """

    with open("dashboard.html", "w", encoding="utf-8") as f:
        f.write(dashboard_html)

    print(f"[+] Analysis complete for {verilog_file}. Total nodes: {len(graph.nodes())}")
    webbrowser.open("file://" + os.path.realpath("dashboard.html"))

if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "benchmarks/clean_circuit.v"
    run_chip_antivirus(target)