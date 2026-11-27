"""
CYBER-64: Final Submission Package Builder

Produces the capstone submission archive: the complete deliverable source tree
(code, tests, docs, fixtures, baselines, rubric, deployment config) PLUS the
reproducible evidence set (acceptance campaigns, evidence vault records with
public root anchors, SIEM retention exports, live-demo transcripts/logs).

Excluded per the submission policy: virtual environments, caches, the local
database, the runtime recovery journal, stale generated run reports, temporary
files, nested archives, and any credential/secret material. No private signing
key can be present: the builder refuses to run if a key-like file is found.

Generated inside the archive (not in the repository):
  - MANIFEST.txt                file list with SHA-256, sizes, and versions
  - DEPENDENCIES_AND_LICENSES.md  pinned dependencies + licenses from installed
                                  package metadata

Usage:
    python scripts/build_submission_package.py [output.zip]
"""

import fnmatch
import hashlib
import importlib.metadata as md
import platform
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Top-level runtime/environment state that never ships.
EXCLUDE_TOP_LEVEL = {
    ".venv", "venv", "env", ".git", ".cache", ".pytest_cache", ".ruff_cache",
    ".idea", ".vscode", "htmlcov", ".tox", "node_modules",
    # stale generated runtime output (representative copies ship via docs/demo/):
    "reports", "recovery",
}
EXCLUDE_DIR_NAMES = {"__pycache__"}
EXCLUDE_FILES = {
    "cyber64.db", ".aicoding-chat-workspace", ".coverage", "coverage.xml",
}
EXCLUDE_GLOBS = [
    "*.pyc", "*.pyo", "*.pyd",
    "*.db", "*.db-shm", "*.db-wal", "*.db-journal",
    "*.tmp", "*.zip",
]

# Key/credential material: builder refuses to ship anything matching these.
FORBIDDEN_NAME_GLOBS = ["*.pem", "*.key", "id_rsa*", "*signing_key*", "*.env"]

ARC_PREFIX = "CYBER-64-submission"

REQUIRED_ENTRIES = [
    "run.py",
    "README.md",
    "requirements.txt",
    "LIMITATIONS.md",
    "docs/FINAL_REPORT.md",
    "docs/VIVA_PREP.md",
    "docs/DEMO.md",
    "docs/demo/DEMO_TRANSCRIPT.md",
    "docs/demo/logs/06-pipeline-hold.log",
    "acceptance/ACC-20261005-044103-de777c/evidence_package.json",
    "evidence/root_anchors.jsonl",
    "rubric/score_sheets/RATER-A.json",
    "MANIFEST.txt",
    "DEPENDENCIES_AND_LICENSES.md",
]


def is_excluded(rel: Path) -> bool:
    parts = rel.parts
    if parts and parts[0] in EXCLUDE_TOP_LEVEL:
        return True
    if any(part in EXCLUDE_DIR_NAMES for part in parts):
        return True
    name = rel.name
    if name in EXCLUDE_FILES:
        return True
    return any(fnmatch.fnmatch(name, pattern) for pattern in EXCLUDE_GLOBS)


def is_forbidden_name(name: str) -> bool:
    return any(fnmatch.fnmatch(name.lower(), pattern) for pattern in FORBIDDEN_NAME_GLOBS)


def collect(out_path: Path):
    included = []
    for path in sorted(ROOT.rglob("*")):
        if path.is_dir():
            continue
        rel = path.relative_to(ROOT)
        if is_excluded(rel):
            continue
        # Only files that would actually ship are checked for key-like names
        # (e.g. certifi's cacert.pem lives in .venv, which is excluded above).
        if is_forbidden_name(rel.name):
            raise SystemExit(
                f"SUBMISSION ABORTED: credential/key-like file present: {rel} "
                "(secrets must never ship; supply the signing key at runtime via CYBER64_SIGNING_KEY)"
            )
        if path.resolve() == out_path.resolve():
            continue
        included.append((path, rel))
    return included


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def build_manifest(included) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    total_bytes = sum(p.stat().st_size for p, _ in included)
    lines = [
        "CYBER-64 — Final Submission Package Manifest",
        "=" * 70,
        f"Generated (UTC) : {now}",
        f"Files           : {len(included)}",
        f"Total size      : {total_bytes:,} bytes",
        f"Python          : {platform.python_version()}  ({platform.system()} {platform.release()})",
        "Packaging       : every file listed with SHA-256 (lowercase hex) and size.",
        "Self-reference  : MANIFEST.txt and DEPENDENCIES_AND_LICENSES.md are",
        "                  generated into the archive and therefore not listed.",
        "Scope note      : verification covers a bounded 12-control OWASP ASVS",
        "                  v5.0.0 subset; see LIMITATIONS.md.",
        "Key versions    : rubric AUTOMATION-RUBRIC-v1.0.0 · baseline",
        "                  O2-REFERENCE-v1.0.0 · fixtures SEEDED-VIOLATIONS-v1.0.0 ·",
        "                  load profile DECLARED-LOAD-v1 · ASVS catalog 5.0.0",
        "                  (checksum asvs/versions/5.0.0/checksum.txt)",
        "",
        "<sha256>  <bytes>  <path>",
        "-" * 70,
    ]
    for path, rel in included:
        lines.append(f"{sha256_of(path)}  {path.stat().st_size:>10}  {rel.as_posix()}")
    lines.append("")
    return "\n".join(lines)


def license_of(dist) -> str:
    lex = dist.metadata.get("License-Expression")
    if lex:
        return lex
    lic = dist.metadata.get("License")
    if lic:
        return lic.split("\n")[0][:80]
    classifiers = [c for c in dist.metadata.get_all("Classifier", []) if c.startswith("License")]
    if classifiers:
        return classifiers[0].split("::")[-1].strip()
    return "see package metadata"


def build_dependencies() -> str:
    reqs = []
    for line in (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            reqs.append(line)
    rows = []
    for req in reqs:
        name = req.split("==")[0]
        try:
            dist = md.distribution(name)
            version = dist.version
            home = dist.metadata.get("Home-page") or ""
            lic = license_of(dist)
        except md.PackageNotFoundError:
            version, home, lic = "not installed", "", "unknown"
        rows.append((req, version, lic, home))
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    lines = [
        "# Dependencies and Licenses — CYBER-64 Submission",
        "",
        f"Generated {now} from `requirements.txt` (pinned) and the license metadata",
        "of the installed distributions in the build environment. Runtime pins are",
        "authoritative; licenses are reported as declared by each package.",
        "",
        "| Requirement (pinned) | Installed version | License (as declared) | Homepage |",
        "| :--- | :--- | :--- | :--- |",
    ]
    for req, version, lic, home in rows:
        lines.append(f"| `{req}` | {version} | {lic} | {home or '—'} |")
    lines += [
        "",
        f"Platform: Python {platform.python_version()} on {platform.system()} "
        f"{platform.release()}; rebuild the environment with "
        "`pip install -r requirements.txt`.",
        "",
        "No private keys, credentials, local databases, or runtime state ship in",
        "this archive; the Ed25519 signing key is supplied at runtime via the",
        "`CYBER64_SIGNING_KEY` environment variable.",
        "",
    ]
    return "\n".join(lines)


def build(out_path: Path) -> dict:
    included = collect(out_path)
    manifest = build_manifest(included)
    dependencies = build_dependencies()
    tmp_path = out_path.with_suffix(out_path.suffix + ".new")
    with zipfile.ZipFile(tmp_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for path, rel in included:
            zf.write(path, f"{ARC_PREFIX}/{rel.as_posix()}")
        zf.writestr(f"{ARC_PREFIX}/MANIFEST.txt", manifest)
        zf.writestr(f"{ARC_PREFIX}/DEPENDENCIES_AND_LICENSES.md", dependencies)
    tmp_path.replace(out_path)

    top_levels = sorted({rel.parts[0] for _, rel in included})
    return {
        "path": out_path,
        "entries": len(included) + 2,
        "bytes": out_path.stat().st_size,
        "top_levels": top_levels,
    }


def verify(out_path: Path) -> None:
    forbidden_prefixes = (
        f"{ARC_PREFIX}/.venv/", f"{ARC_PREFIX}/reports/",
        f"{ARC_PREFIX}/recovery/",
    )
    forbidden_names = {"cyber64.db", ".aicoding-chat-workspace"}
    with zipfile.ZipFile(out_path) as zf:
        assert zf.testzip() is None, "archive failed CRC integrity check"
        names = zf.namelist()
        leaked = [
            n for n in names
            if n.startswith(forbidden_prefixes)
            or Path(n).name in forbidden_names
            or n.endswith((".db", ".pyc", ".zip", ".pem", ".key", ".tmp"))
        ]
        if leaked:
            raise SystemExit(f"SUBMISSION CONTAMINATION: excluded material in archive: {leaked[:10]}")
        missing = [
            f"{ARC_PREFIX}/{req}"
            for req in REQUIRED_ENTRIES
            if f"{ARC_PREFIX}/{req}" not in names
        ]
        if missing:
            raise SystemExit(f"SUBMISSION INCOMPLETE: missing required files: {missing}")
    print(f"  integrity  : CRC OK, {len(names)} entries, no excluded material, all required files present")


def main() -> int:
    if len(sys.argv) > 1:
        out_path = Path(sys.argv[1]).resolve()
    else:
        stamp = datetime.now().strftime("%Y-%m-%d")
        out_path = ROOT / f"CYBER-64-submission-{stamp}.zip"

    print("=" * 70)
    print("  BUILDING FINAL SUBMISSION PACKAGE (source + tests + docs + evidence)")
    print("=" * 70)
    info = build(out_path)
    print(f"  output     : {info['path']}")
    print(f"  entries    : {info['entries']} (incl. MANIFEST.txt + DEPENDENCIES_AND_LICENSES.md)")
    print(f"  size       : {info['bytes']:,} bytes")
    print(f"  top-levels : {', '.join(info['top_levels'])}")
    verify(out_path)
    print("=" * 70)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
