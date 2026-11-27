"""
Automating Application Security Verification Against a Graded Standard
Software Modelling & DevOps Specialization
Canonical Multi-Service Execution & Management CLI
"""

import sys
import argparse
import threading
import time
from pathlib import Path
from typing import Optional

# Add project root to sys.path
REPO_ROOT = Path(__file__).resolve().parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from app.main import app as target_app


def start_target_workload(host: str, port: int):
    """Runs the target microservice workload in a daemon thread."""
    import uvicorn
    uvicorn.run(target_app, host=host, port=port, log_level="warning")


def launch_dashboard(
    port: Optional[int] = None,
    host: Optional[str] = None,
    workload_port: Optional[int] = None,
    start_workload: bool = True,
):
    """Launches the embedded target workload and the mission control backend.

    Binding, ports and workload startup are resolved from CYBER64_* settings so
    container deployments can override them via environment variables.
    """
    import uvicorn
    from core.config import get_settings

    settings = get_settings()
    host = host or settings.host
    port = port or settings.port
    workload_port = workload_port or settings.workload_port

    print("\n" + "="*70)
    print("  AUTOMATING APPLICATION SECURITY VERIFICATION AGAINST A GRADED SYSTEM")
    print("  Dominant Specialization: Software Modelling & DevOps (OWASP ASVS v5.0.0)")
    print("="*70)

    # 0. Execute database migrations (AC-B, AC-V)
    from database.migrate import run_migrations
    run_migrations()

    # 1. Start the embedded live target microservice workload (unless a remote
    #    target is configured or the workload is disabled for this deployment).
    if start_workload:
        print(f"\n  [+] Starting Live Target Application Workload at: http://{settings.workload_host}:{workload_port}")
        workload_thread = threading.Thread(
            target=start_target_workload,
            args=(settings.workload_host, workload_port),
            daemon=True,
        )
        workload_thread.start()
        time.sleep(0.5)  # Allow workload to initialize

    # 2. Start Mission Control Dashboard & Backend on port 8000
    print(f"  [+] Starting Web Mission Control Dashboard at: http://{host}:{port}")
    print(f"  [+] Open your browser to http://{host}:{port} to access the GUI.\n")
    print("  [Authentication]: Managed via PBKDF2-HMAC-SHA256 user database.")
    print("  [+] Use 'python database/migrate.py' or register an initial account via GUI/API.\n")

    uvicorn.run("backend.app:app", host=host, port=port, reload=False, log_level="info")



def run_cli_verification():
    from verifier.engine import VerificationOrchestrator
    from verifier.core.evidence import EvidenceVault

    print("\n" + "="*70)
    print("  EXECUTING SECURITY VERIFICATION ENGINE (O4 5-STATE EVALUATION)")
    print("="*70 + "\n")

    # Use in-process client or loopback URL
    from fastapi.testclient import TestClient
    client = TestClient(target_app)
    from core.config import get_settings
    vault = EvidenceVault(str(get_settings().evidence_dir))
    orchestrator = VerificationOrchestrator(str(REPO_ROOT), client, vault)

    result = orchestrator.run_full_verification()

    print(f"Run ID: {result['run_id']}")
    print(f"Gate Decision: {result['gate_decision']}")
    print(f"Rationale: {result['decision_rationale']}\n")

    print(f"{'REQ ID':<16} | {'STATUS':<14} | {'TEST ID':<20} | {'REASON'}")
    print("-" * 75)
    for f in result["findings"]:
        print(f"{f['requirement_id']:<16} | {f['status']:<14} | {f['test_id']:<20} | {f['reason'][:40]}")

    print("\n" + "="*70)
    print(f"  Summary: PASS={result['counts']['PASS']}  FAIL={result['counts']['FAIL']}  UNVERIFIABLE={result['counts']['UNVERIFIABLE']}  HOLD={result['counts']['HOLD']}")
    print("="*70 + "\n")


def run_ci_pipeline():
    from ci.pipeline import CIPipelineRunner
    runner = CIPipelineRunner(str(REPO_ROOT))
    summary = runner.execute_pipeline()
    print(f"\nPipeline Result: {summary['gate_decision']} ({summary['deployment_status']}) with exit code {summary['exit_code']}")
    return int(summary.get("exit_code", 3))


def run_tests():
    import subprocess
    cmd = [sys.executable, "-m", "pytest", "-v"]
    print("Running test suite...")
    subprocess.run(cmd)


def main():
    parser = argparse.ArgumentParser(description="Automating Application Security Verification Management CLI")
    parser.add_argument("--dashboard", action="store_true", help="Launch the Web Mission Control Dashboard (default)")
    parser.add_argument("--cli", action="store_true", help="Run full verification via CLI")
    parser.add_argument("--pipeline", action="store_true", help="Execute the CI/CD continuous delivery pipeline")
    parser.add_argument("--test", action="store_true", help="Run full pytest test suites")
    parser.add_argument("--port", type=int, default=None, help="Port for dashboard (default: CYBER64_PORT or 8000)")
    parser.add_argument("--workload-port", type=int, default=None, help="Port for target workload (default: CYBER64_WORKLOAD_PORT or 8001)")
    parser.add_argument("--host", default=None, help="Bind host for dashboard (default: CYBER64_HOST or 127.0.0.1)")
    parser.add_argument("--no-workload", action="store_true", help="Do not start the embedded target workload")

    args = parser.parse_args()

    if args.cli:
        run_cli_verification()
    elif args.pipeline:
        return run_ci_pipeline()
    elif args.test:
        run_tests()
    else:
        # Default is dashboard
        launch_dashboard(
            port=args.port,
            host=args.host,
            workload_port=args.workload_port,
            start_workload=not args.no_workload,
        )


if __name__ == "__main__":
    raise SystemExit(main() or 0)
