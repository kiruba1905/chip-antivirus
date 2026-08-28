import os
import json
from flask import Flask, render_template_string, request, jsonify
from src.parser import parse_verilog_netlist
from src.analyzers.trojan_detector import detect_hardware_trojans
from src.analyzers.timing_analyzer import detect_timing_side_channels
from src.analyzers.scoap_analyzer import compute_scoap_controllability
from src.visualizer import generate_interactive_graph

app = Flask(__name__)

BENCHMARKS_DIR = "benchmarks"

HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>TRACER-X: Hardware Security & Trojan Scanner</title>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.1/css/all.min.css">
    <style>
        :root {
            --bg: #090c10;
            --surface: #121820;
            --surface-card: #161f2e;
            --border: #233044;
            --accent-green: #00e575;
            --accent-cyan: #00d2ff;
            --accent-red: #ff3860;
            --accent-yellow: #ffb703;
            --text-main: #f0f6fc;
            --text-muted: #8b949e;
        }

        * { box-sizing: border-box; }
        body { font-family: 'Segoe UI', -apple-system, BlinkMacSystemFont, Roboto, sans-serif; background: var(--bg); color: var(--text-main); margin: 0; padding: 20px; }
        
        .header { display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid var(--border); padding-bottom: 15px; margin-bottom: 20px; }
        .brand-title { margin: 0; font-size: 22px; font-weight: 700; color: #fff; }
        .brand-title span { color: var(--accent-cyan); }
        
        /* Guide Banner */
        .guide-box {
            background: linear-gradient(135deg, rgba(0, 210, 255, 0.08) 0%, rgba(0, 229, 117, 0.05) 100%);
            border: 1px solid var(--border);
            border-left: 4px solid var(--accent-cyan);
            border-radius: 8px;
            padding: 16px 20px;
            margin-bottom: 20px;
        }
        .guide-steps {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
            gap: 15px;
            margin-top: 12px;
        }
        .step-item {
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: 6px;
            padding: 12px 14px;
            font-size: 13px;
        }
        .step-num {
            display: inline-block;
            background: rgba(0, 210, 255, 0.2);
            color: var(--accent-cyan);
            font-weight: bold;
            width: 22px;
            height: 22px;
            border-radius: 50%;
            text-align: center;
            line-height: 22px;
            margin-right: 6px;
        }
        
        /* Controls */
        .controls-card {
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 15px 20px;
            margin-bottom: 20px;
            display: flex;
            gap: 20px;
            align-items: center;
            flex-wrap: wrap;
        }
        select, input[type="file"], button {
            background: var(--surface-card);
            color: #fff;
            border: 1px solid var(--border);
            padding: 10px 16px;
            border-radius: 6px;
            font-size: 14px;
            cursor: pointer;
        }
        select:focus, textarea:focus { outline: 1px solid var(--accent-cyan); }
        button {
            background: var(--accent-cyan);
            color: #000;
            font-weight: bold;
            border: none;
            transition: all 0.2s;
            display: flex;
            align-items: center;
            gap: 8px;
        }
        button:hover { background: #00b8e6; transform: translateY(-1px); }

        /* Metric Counters */
        .metrics { display: flex; gap: 15px; margin-bottom: 20px; }
        .metric-box {
            flex: 1;
            background: var(--surface);
            padding: 16px;
            border-radius: 8px;
            text-align: center;
            border: 1px solid var(--border);
            border-left: 4px solid var(--accent-green);
        }
        .metric-box.danger { border-left-color: var(--accent-red); }
        .metric-box h3 { margin: 0; font-size: 26px; font-weight: 700; }
        .metric-box p { margin: 5px 0 0 0; color: var(--text-muted); font-size: 11px; font-weight: 700; letter-spacing: 1px; }

        /* Main Workspace Layout */
        .layout { display: flex; gap: 20px; }
        .left-panel { flex: 1; display: flex; flex-direction: column; gap: 20px; min-width: 0; }
        .right-panel { flex: 1.2; min-width: 0; }
        .card { background: var(--surface); border-radius: 8px; padding: 18px; border: 1px solid var(--border); }
        
        textarea {
            width: 100%;
            height: 180px;
            background: #000;
            color: var(--accent-green);
            font-family: 'Consolas', monospace;
            border: 1px solid var(--border);
            border-radius: 6px;
            padding: 12px;
            resize: vertical;
            font-size: 13px;
        }

        /* Tables */
        table { width: 100%; border-collapse: collapse; text-align: left; font-size: 13px; }
        th { padding: 10px 12px; background: var(--surface-card); color: var(--accent-cyan); border-bottom: 1px solid var(--border); font-size: 12px; }
        td { padding: 10px 12px; border-bottom: 1px solid var(--border); }
        
        /* Graph Visualizer Frame */
        iframe { width: 100%; height: 600px; border: 1px solid var(--border); border-radius: 8px; background: #000; }

        /* Legend */
        .legend-bar {
            display: flex;
            gap: 16px;
            font-size: 12px;
            color: var(--text-muted);
            margin-bottom: 10px;
            padding-left: 5px;
            flex-wrap: wrap;
        }
        .legend-item { display: flex; align-items: center; gap: 6px; }
        .dot { width: 10px; height: 10px; border-radius: 50%; display: inline-block; }
        .dot-green { background: var(--accent-green); }
        .dot-blue { background: var(--accent-cyan); }
        .dot-red { background: var(--accent-red); }

        .badge-clean { background: rgba(0, 229, 117, 0.15); color: var(--accent-green); border: 1px solid var(--accent-green); padding: 3px 8px; border-radius: 4px; font-size: 11px; font-weight: bold; }
        .badge-danger { background: rgba(255, 56, 96, 0.15); color: var(--accent-red); border: 1px solid var(--accent-red); padding: 3px 8px; border-radius: 4px; font-size: 11px; font-weight: bold; }
    </style>
</head>
<body>

    <!-- Header -->
    <div class="header">
        <div>
            <h1 class="brand-title">🛡️ <span>TRACER-X</span> | Hardware Security & Trojan Scanner</h1>
            <p style="margin:4px 0 0 0; color:var(--text-muted); font-size:13px;">Static Analysis of Gate-Level Verilog Netlists for Hardware Trojans & Timing Side-Channels</p>
        </div>
        <div style="font-size: 12px; background: var(--surface-card); padding: 6px 12px; border-radius: 20px; border: 1px solid var(--border);">
            🟢 <strong>Live Engine</strong> • Ready
        </div>
    </div>

    <!-- How to Use / Quick-Start Guide -->
    <div class="guide-box">
        <div style="display: flex; justify-content: space-between; align-items: center;">
            <strong style="color: var(--accent-cyan); font-size: 14px;"><i class="fa-solid fa-circle-question"></i> How to Use this Tool (3 Quick Steps):</strong>
            <span style="font-size: 12px; color: var(--text-muted);">No CLI or installation required</span>
        </div>
        <div class="guide-steps">
            <div class="step-item">
                <span class="step-num">1</span> <strong>Pick or Upload</strong>
                <p style="margin: 4px 0 0 0; color: var(--text-muted);">Select a preset circuit (Trojan / Clean / Timing) or upload your own <code>.v</code> file.</p>
            </div>
            <div class="step-item">
                <span class="step-num">2</span> <strong>Click Run Scan</strong>
                <p style="margin: 4px 0 0 0; color: var(--text-muted);">The engine builds a Directed Graph and executes static heuristics in &lt; 50ms.</p>
            </div>
            <div class="step-item">
                <span class="step-num">3</span> <strong>Inspect Anomaly & DAG</strong>
                <p style="margin: 4px 0 0 0; color: var(--text-muted);">Read the risk log and drag nodes on the interactive map to trace threat paths.</p>
            </div>
        </div>
    </div>

    <!-- User Controls -->
    <div class="controls-card">
        <div>
            <label style="font-size: 12px; color: var(--text-muted); display:block; margin-bottom:4px; font-weight:600;">Option A: Select Demo Benchmark</label>
            <select id="presetSelect" onchange="loadPreset()">
                <option value="trojan_circuit.v">🚨 trojan_circuit.v (Hardware Trojan Trigger)</option>
                <option value="timing_leakage.v">⏱️ timing_leakage.v (Timing Delay Chain)</option>
                <option value="clean_circuit.v">✅ clean_circuit.v (Golden Clean ALU - 0 Alarms)</option>
            </select>
        </div>
        <div>
            <label style="font-size: 12px; color: var(--text-muted); display:block; margin-bottom:4px; font-weight:600;">Option B: Upload Custom Verilog (.v)</label>
            <input type="file" id="fileInput" accept=".v,.txt" onchange="handleFileUpload(event)">
        </div>
        <div style="margin-left:auto; align-self: flex-end;">
            <button onclick="runAnalysis()"><i class="fa-solid fa-bolt"></i> Run Security Scan</button>
        </div>
    </div>

    <!-- Live Metric Counters -->
    <div class="metrics">
        <div class="metric-box"><h3 id="nodeCount">0</h3><p>TOTAL GATES / NODES</p></div>
        <div class="metric-box"><h3 id="wireCount">0</h3><p>TOTAL SIGNALS / WIRES</p></div>
        <div class="metric-box danger"><h3 id="trojanCount">0</h3><p>TROJAN TRIGGERS</p></div>
        <div class="metric-box danger"><h3 id="timingCount">0</h3><p>TIMING LEAKS</p></div>
    </div>

    <!-- Main Workspace -->
    <div class="layout">
        <!-- Left: Code & Table -->
        <div class="left-panel">
            <div class="card">
                <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px;">
                    <h3 style="margin:0; font-size: 15px;"><i class="fa-solid fa-code"></i> Verilog Netlist Code</h3>
                    <span style="font-size:11px; color:var(--text-muted);">Editable Code Window</span>
                </div>
                <textarea id="netlistCode" placeholder="// Paste or inspect Verilog Netlist here..."></textarea>
            </div>
            <div class="card">
                <h3 style="margin:0 0 10px 0; font-size: 15px;"><i class="fa-solid fa-shield-halved"></i> Anomaly Inspection Report</h3>
                <table>
                    <thead><tr><th>Risk</th><th>Node</th><th>Threat Category</th><th>Description</th></tr></thead>
                    <tbody id="threatTable">
                        <tr><td colspan="4" style="text-align:center; color:var(--text-muted);">Loading initial scan...</td></tr>
                    </tbody>
                </table>
            </div>
        </div>

        <!-- Right: Interactive Topology Map -->
        <div class="right-panel">
            <div class="card" style="padding:15px;">
                <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px;">
                    <h3 style="margin:0; font-size: 15px;"><i class="fa-solid fa-diagram-project"></i> Interactive Circuit Topology DAG</h3>
                    <span style="font-size: 11px; color: var(--accent-cyan);"><i class="fa-solid fa-hand-pointer"></i> Drag & Zoom Supported</span>
                </div>
                <div class="legend-bar">
                    <div class="legend-item"><span class="dot dot-green"></span> Green: Input / Output Ports</div>
                    <div class="legend-item"><span class="dot dot-blue"></span> Blue: Normal Logic Gates</div>
                    <div class="legend-item"><span class="dot dot-red"></span> Red: Flagged Malicious Nodes</div>
                </div>
                <iframe id="graphFrame" src="about:blank"></iframe>
            </div>
        </div>
    </div>

    <script>
        async function loadPreset() {
            const filename = document.getElementById('presetSelect').value;
            const res = await fetch(`/api/preset?name=${filename}`);
            const data = await res.json();
            document.getElementById('netlistCode').value = data.code;
            runAnalysis();
        }

        function handleFileUpload(event) {
            const file = event.target.files[0];
            if (!file) return;
            const reader = new FileReader();
            reader.onload = function(e) {
                document.getElementById('netlistCode').value = e.target.result;
                runAnalysis();
            };
            reader.readAsText(file);
        }

        async function runAnalysis() {
            const code = document.getElementById('netlistCode').value;
            if (!code.trim()) {
                alert("Please select a benchmark preset or paste Verilog code.");
                return;
            }

            const res = await fetch('/api/scan', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ code: code })
            });
            const data = await res.json();

            // Update Counter Metrics
            document.getElementById('nodeCount').innerText = data.total_nodes;
            document.getElementById('wireCount').innerText = data.total_wires;
            document.getElementById('trojanCount').innerText = data.trojan_count;
            document.getElementById('timingCount').innerText = data.timing_count;

            // Update Threat Table
            const tbody = document.getElementById('threatTable');
            if (data.threats.length === 0) {
                tbody.innerHTML = `<tr><td colspan="4"><span class="badge-clean">CLEAN</span> <strong>All Circuit Gates Verified</strong> — Passed all structural heuristics with 0 false alarms.</td></tr>`;
            } else {
                tbody.innerHTML = data.threats.map(t => `
                    <tr>
                        <td><span class="badge-danger">${t.risk_level}</span></td>
                        <td style="font-weight:bold; color:#fff;">${t.target_node}</td>
                        <td style="color:#ddd;">${t.threat_class}</td>
                        <td style="color:#aaa;">${t.description}</td>
                    </tr>
                `).join('');
            }

            // Reload iframe
            document.getElementById('graphFrame').src = '/threat_graph.html?' + new Date().getTime();
        }

        window.onload = loadPreset;
    </script>
</body>
</html>
"""

@app.route('/')
def home():
    return render_template_string(HTML_TEMPLATE)

@app.route('/threat_graph.html')
def get_graph():
    if os.path.exists("threat_graph.html"):
        with open("threat_graph.html", "r", encoding="utf-8") as f:
            return f.read()
    return "Graph not generated yet."

@app.route('/api/preset')
def get_preset():
    filename = request.args.get('name', 'clean_circuit.v')
    filepath = os.path.join(BENCHMARKS_DIR, filename)
    if os.path.exists(filepath):
        with open(filepath, 'r') as f:
            return jsonify({"code": f.read()})
    return jsonify({"code": ""})

@app.route('/api/scan', methods=['POST'])
def scan_netlist():
    netlist_code = request.json.get('code', '')
    graph = parse_verilog_netlist(netlist_code)
    trojan_threats = detect_hardware_trojans(graph, fanin_threshold=4)
    timing_threats = detect_timing_side_channels(graph, chain_threshold=3)
    compute_scoap_controllability(graph)
    all_threats = trojan_threats + timing_threats

    generate_interactive_graph(graph, all_threats, output_path="threat_graph.html")

    return jsonify({
        "total_nodes": len(graph.nodes()),
        "total_wires": len(graph.edges()),
        "trojan_count": len(trojan_threats),
        "timing_count": len(timing_threats),
        "threats": all_threats
    })

if __name__ == '__main__':
    print("[+] TRACER-X Web Server Live at http://0.0.0.0:5000")
    app.run(host='0.0.0.0', port=5000, debug=False)