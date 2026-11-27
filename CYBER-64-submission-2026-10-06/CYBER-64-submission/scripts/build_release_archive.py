"""
CYBER-64: Clean Release Archive Builder

Produces a distributable ZIP containing ONLY the deliverable source tree:
application code, tests, reproducible fixtures, baselines, rubric, docs and
deployment config. Generated runtime state is deliberately excluded so the
archive never ships a local database, evidence ledger, reports, recovery
snapshots, or acceptance/SIEM campaign artifacts.

The exclusion policy mirrors .gitignore ("Local runtime data: never commit").
Top-level runtime directories are matched by their FIRST path component only,
so same-named source packages (e.g. verifier/recovery, verifier/evidence)
are never excluded.

Usage:
    python scripts/build_release_archive.py [output.zip]
"""

import fnmatch
import sys
import zipfile
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Top-level paths holding generated runtime data or local environment state.
EXCLUDE_TOP_LEVEL = {
    ".venv", "venv", "env", ".git", ".cache", ".pytest_cache", ".ruff_cache",
    ".idea", ".vscode", "htmlcov", ".tox", "node_modules",
    # generated runtime data (never distributed):
    "evidence", "reports", "recovery", "acceptance", "siem",
}
# Directory names excluded anywhere in the tree.
EXCLUDE_DIR_NAMES = {"__pycache__"}
# Exact file names excluded anywhere.
EXCLUDE_FILES = {
    "cyber64.db", ".aicoding-chat-workspace", ".coverage", "coverage.xml",
}
# Glob patterns excluded anywhere (includes nested zips so we never self-embed).
EXCLUDE_GLOBS = [
    "*.pyc", "*.pyo", "*.pyd",
    "*.db", "*.db-shm", "*.db-wal", "*.db-journal",
    "*.tmp", "*.zip",
]

ARC_PREFIX = "CYBER-64-platform"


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


def collect(out_path: Path):
    included = []
    for path in sorted(ROOT.rglob("*")):
        if path.is_dir():
            continue
        rel = path.relative_to(ROOT)
        if is_excluded(rel):
            continue
        if path.resolve() == out_path.resolve():
            continue
        included.append((path, rel))
    return included


def build(out_path: Path) -> dict:
    included = collect(out_path)
    tmp_path = out_path.with_suffix(out_path.suffix + ".new")
    with zipfile.ZipFile(tmp_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for path, rel in included:
            zf.write(path, f"{ARC_PREFIX}/{rel.as_posix()}")
    tmp_path.replace(out_path)

    top_levels = sorted({rel.parts[0] for _, rel in included})
    return {
        "path": out_path,
        "entries": len(included),
        "bytes": out_path.stat().st_size,
        "top_levels": top_levels,
    }


def verify(out_path: Path) -> None:
    """Fail loudly if any runtime artifact leaked into the archive."""
    forbidden_prefixes = (
        f"{ARC_PREFIX}/evidence/", f"{ARC_PREFIX}/reports/",
        f"{ARC_PREFIX}/recovery/", f"{ARC_PREFIX}/acceptance/",
        f"{ARC_PREFIX}/siem/", f"{ARC_PREFIX}/.venv/",
    )
    forbidden_names = {"cyber64.db", ".aicoding-chat-workspace"}
    with zipfile.ZipFile(out_path) as zf:
        assert zf.testzip() is None, "archive failed CRC integrity check"
        names = zf.namelist()
        leaked = [
            n for n in names
            if n.startswith(forbidden_prefixes)
            or Path(n).name in forbidden_names
            or n.endswith((".db", ".pyc", ".zip"))
        ]
        if leaked:
            raise SystemExit(f"RELEASE CONTAMINATION: runtime data in archive: {leaked[:10]}")
        # Sanity: the deliverable source must be present.
        required = [
            f"{ARC_PREFIX}/run.py",
            f"{ARC_PREFIX}/README.md",
            f"{ARC_PREFIX}/requirements.txt",
            f"{ARC_PREFIX}/asvs/versions/5.0.0/requirements.json",
            f"{ARC_PREFIX}/asvs/versions/5.0.0/checksum.txt",
            f"{ARC_PREFIX}/verifier/recovery/journal.py",
            f"{ARC_PREFIX}/tests/test_catalog_registry.py",
        ]
        missing = [r for r in required if r not in names]
        if missing:
            raise SystemExit(f"RELEASE INCOMPLETE: missing source files: {missing}")
    print(f"  integrity  : CRC OK, {len(names)} entries, no runtime-data contamination")


def main() -> int:
    if len(sys.argv) > 1:
        out_path = Path(sys.argv[1]).resolve()
    else:
        out_path = ROOT / f"CYBER-64-platform-{date.today().isoformat()}-clean.zip"

    print("=" * 70)
    print("  BUILDING CLEAN RELEASE ARCHIVE (source only, no runtime data)")
    print("=" * 70)
    info = build(out_path)
    print(f"  output     : {info['path']}")
    print(f"  entries    : {info['entries']}")
    print(f"  size       : {info['bytes']:,} bytes")
    print(f"  top-levels : {', '.join(info['top_levels'])}")
    verify(out_path)
    print("=" * 70)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
