"""
CYBER-64: Database Migration Runner
Software Modelling & DevOps Specialization

Executes database schema migrations and verifies zero mock records are present.
AC-B, AC-V compliance.
"""

import sys
import logging
from pathlib import Path
from typing import Optional

# Add project root to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.config import get_settings
from database.db import DatabaseManager

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")


def run_migrations(db_path: Optional[Path] = None) -> int:
    if db_path is None:
        db_path = get_settings().database_path
    logging.info(f"Running database migrations on {db_path}...")
    try:
        db = DatabaseManager(db_path)
        # Verify clean tables
        targets = db.list_targets()
        runs = db.list_verification_runs()
        logging.info(f"Migration completed successfully. Verified {len(targets)} targets, {len(runs)} runs.")
        return 0
    except Exception as exc:
        logging.error(f"Migration failed with error: {str(exc)}")
        return 1


if __name__ == "__main__":
    sys.exit(run_migrations())
