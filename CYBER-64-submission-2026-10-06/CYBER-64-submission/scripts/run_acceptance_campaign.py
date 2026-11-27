"""
CYBER-64: Acceptance Campaign CLI

Runs the graded acceptance campaign (AC-1 .. AC-4) and prints the resulting
six-KPI contract summary. Artifacts land in acceptance/<campaign_id>/.

Usage:
    python scripts/run_acceptance_campaign.py
    python scripts/run_acceptance_campaign.py --output-dir acceptance
"""

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from verifier.acceptance import AcceptanceCampaignRunner  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the CYBER-64 acceptance campaign")
    parser.add_argument("--output-dir", default=str(REPO_ROOT / "acceptance"),
                        help="Directory for campaign artifacts (default: acceptance/)")
    parser.add_argument("--vault-dir", default=None,
                        help="Evidence vault directory (default: repo evidence/)")
    args = parser.parse_args()

    runner = AcceptanceCampaignRunner(output_dir=Path(args.output_dir), vault_dir=args.vault_dir)
    manifest = runner.run_campaign()

    contract = manifest["contract"]
    print(f"Campaign: {manifest['campaign_id']}  ({manifest['duration_s']}s)")
    print(f"Overall contract status:            {contract['overall_status']}")
    print(f"Mechanical contract status (2-6):   {contract.get('overall_status_mechanical')}")
    for verdict in contract["verdicts"]:
        print(f"  {verdict['kpi_id']:<6} {verdict['status']:<13} {verdict['reason']}")
    print("Acceptance criteria:")
    for item in manifest["acceptance_criteria"]:
        print(f"  {item['id']}  {item['status']:<13} {item['title']}")
    print(f"Artifacts: {manifest['artifacts']['campaign_dir']}")

    print(json.dumps({
        "campaign_id": manifest["campaign_id"],
        "overall_status": contract["overall_status"],
        "overall_status_mechanical": contract.get("overall_status_mechanical"),
    }))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
