"""CLI: python -m reporting.generate_report INPUT.json [--out-dir reports]"""
import argparse
from reporting.report import export_report


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate CYBER-64 JSON and HTML verification reports")
    parser.add_argument("input_json", help="Existing run/evidence JSON object")
    parser.add_argument("--out-dir", default="reports", help="Output directory (default: reports)")
    args = parser.parse_args()
    try:
        json_path, html_path = export_report(args.input_json, args.out_dir)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(f"JSON report: {json_path}")
    print(f"HTML report: {html_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
