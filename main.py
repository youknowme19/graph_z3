import sys
import os
import argparse
import json

# Add root directory to sys.path so we can run directly as a script
root_dir = os.path.abspath(os.path.dirname(__file__))
if root_dir not in sys.path:
    sys.path.insert(0, root_dir)
src_dir = os.path.join(root_dir, "src")
if src_dir not in sys.path:
    sys.path.insert(0, src_dir)

_DEBUG_MODE = os.environ.get("NSF_DEBUG", "0").strip() == "1"
_PORT       = int(os.environ.get("NSF_PORT", "8050"))

def cli_scan(
    binary_path: str,
    output_json: str = None,
    output_sarif: str = None,
    max_steps: int = 300,
    enable_fuzz: bool = True,
    fuzz_budget: float = 0.45,
    fuzz_dir: str = None,
) -> int:
    """Headless scan mode — runs hybrid fuzzing + symbolic analysis and exports reports."""
    print("========================================")
    print("Neuro-Symbolic Fuzzer — Headless Scan")
    print("========================================")
    print(f"Target Binary: {binary_path}")
    print(f"Max depth steps: {max_steps}")
    print(f"Hybrid pre-fuzz: {'Enabled' if enable_fuzz else 'Disabled'} (budget={fuzz_budget}s)")
    print("Analyzing binary with hybrid fuzzer + angr...")

    try:
        from core.interfaces import AnalysisBackendProvider
        backend = AnalysisBackendProvider(
            binary_path,
            max_steps=max_steps,
            enable_fuzz=enable_fuzz,
            fuzz_budget_seconds=fuzz_budget,
            fuzz_dir=fuzz_dir,
        )
        vulns = backend.scan_vulnerabilities()
        fuzz_tel = backend.scheduler_telemetry.get("hybrid_fuzzer") or {}
        if fuzz_tel:
            print(
                f"[*] Hybrid Fuzzer [{fuzz_tel.get('backend')}]: {fuzz_tel.get('execs', 0)} execs "
                f"({fuzz_tel.get('exec_per_sec', 0):.0f}/s), "
                f"{fuzz_tel.get('crashes_verified', 0)} verified crash(es), "
                f"{fuzz_tel.get('queue_seeds_loaded', 0)} queue seed(s)."
            )
    except Exception as e:
        print(f"[-] Analysis engine error: {e}", file=sys.stderr)
        return 2

    print(f"\n[+] Analysis complete: found {len(vulns)} vulnerability(ies).")

    # Output to stdout summary
    for idx, v in enumerate(vulns):
        print(f"  [{idx+1}] {v['vuln_type']} ({v['vuln_severity']}) at {v['address']} in {v['function_name']}")
        print(f"      Details: {v['vuln_details']}")
        primitive = v.get("exploit_primitive") or {}
        if primitive.get("title"):
            print(f"      Exploit: {primitive['title']} (CVSS {primitive['cvss_base_score']})")

    # Export formats
    if output_json:
        try:
            with open(output_json, "w") as f:
                json.dump(vulns, f, indent=2, default=str)
            print(f"[+] Saved JSON report to: {output_json}")
        except Exception as e:
            print(f"[-] Failed to write JSON: {e}", file=sys.stderr)

    if output_sarif:
        try:
            from core.sarif_exporter import findings_to_sarif
            sarif = findings_to_sarif(vulns, os.path.basename(binary_path))
            with open(output_sarif, "w") as f:
                json.dump(sarif, f, indent=2)
            print(f"[+] Saved SARIF report to: {output_sarif}")
        except Exception as e:
            print(f"[-] Failed to write SARIF: {e}", file=sys.stderr)

    # Return exit code: 1 if high/critical vulns found, else 0
    has_critical = any(v.get("vuln_severity") in ("CRITICAL", "HIGH") for v in vulns)
    return 1 if has_critical else 0

def cli_main():
    """Main CLI entry point."""
    parser = argparse.ArgumentParser(description="Neuro-Symbolic Fuzzer and Vulnerability Verifier")
    parser.add_argument("--scan", type=str, help="Run a headless vulnerability scan on target binary")
    parser.add_argument("--output-json", type=str, help="Path to save JSON report file")
    parser.add_argument("--output-sarif", type=str, help="Path to save SARIF report file")
    parser.add_argument("--max-steps", type=int, default=300, help="Maximum execution trace depth (default: 300)")
    parser.add_argument("--no-fuzz", action="store_true", help="Disable hybrid concrete pre-fuzzing")
    parser.add_argument("--fuzz-budget", type=float, default=0.45, help="Hybrid pre-fuzz time budget in seconds (default: 0.45)")
    parser.add_argument("--fuzz-dir", type=str, default=None, help="Path to AFL++/LibAFL output directory (queue/ + crashes/)")
    parser.add_argument("--port", type=int, default=_PORT, help=f"Server port (default: {_PORT})")
    parser.add_argument("--host", type=str, default="127.0.0.1", help="Server host (default: 127.0.0.1)")
    parser.add_argument("--dash", action="store_true", help="Launch legacy Dash UI instead of React Web UI")
    parser.add_argument("--federated", action="store_true", help="Launch Flower federated learning training/simulation")
    parser.add_argument("--fl-clients", type=int, default=3, help="Number of federated learning clients (default: 3)")
    parser.add_argument("--fl-rounds", type=int, default=5, help="Number of FL communication rounds (default: 5)")
    parser.add_argument("--fl-strategy", type=str, default="fedprox", choices=["fedavg", "fedprox"], help="FL aggregation strategy (default: fedprox)")

    args = parser.parse_args()

    # If --federated is requested, run Flower federated training simulation
    if args.federated:
        from src.ml.federated.simulation import run_federated_simulation
        res = run_federated_simulation(
            num_clients=args.fl_clients,
            num_rounds=args.fl_rounds,
            strategy_name=args.fl_strategy
        )
        sys.exit(0 if res is not None else 1)

    # If --scan is requested, run headless
    if args.scan:
        sys.exit(cli_scan(
            binary_path=args.scan,
            output_json=args.output_json,
            output_sarif=args.output_sarif,
            max_steps=args.max_steps,
            enable_fuzz=not args.no_fuzz,
            fuzz_budget=args.fuzz_budget,
            fuzz_dir=args.fuzz_dir,
        ))

    port = args.port
    host = args.host

    if args.dash:
        from ui.app import create_app
        print("========================================")
        print("Neuro-Symbolic Fuzzer (Legacy Dash UI)")
        print("========================================")
        print(f"Starting Dash server on http://{host}:{port}")
        app = create_app()
        app.run(debug=_DEBUG_MODE, port=port, host=host)
    else:
        print("=========================================================")
        print("  GRAPH_Z3 — Neuro-Symbolic Vulnerability Fuzzer UI")
        print("=========================================================")
        print(f"[*] Engine: angr + Z3 SMT Solver + SageConv GNN")
        print(f"[*] Serving React TypeScript UI on http://{host}:{port}")
        print(f"[*] REST API active on http://{host}:{port}/api\n")

        from api.server import create_api_app
        app = create_api_app()
        app.run(debug=_DEBUG_MODE, port=port, host=host)

if __name__ == "__main__":
    cli_main()

# main.py: server hardened — CORS now scoped to localhost origins only
