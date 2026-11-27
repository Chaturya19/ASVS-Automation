"""
Automating Application Security Verification Against a Graded Standard
DevOps Hook Installer: Configures Git to use version-controlled .githooks directory.
"""

import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

def setup_hooks():
    try:
        # Check if git is initialized
        res = subprocess.run(["git", "rev-parse", "--is-inside-work-tree"], cwd=REPO_ROOT, capture_output=True, text=True)
        if res.returncode != 0:
            print("[*] Initializing local Git repository...")
            subprocess.run(["git", "init"], cwd=REPO_ROOT, check=True)

        # Configure core.hooksPath to .githooks
        subprocess.run(["git", "config", "core.hooksPath", ".githooks"], cwd=REPO_ROOT, check=True)
        print("✅ Git pre-commit hooks configured successfully!")
        print("   Every 'git commit' will now automatically trigger the ASVS verification pipeline.")
    except Exception as e:
        print(f"❌ Failed to configure Git hooks: {e}")

if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    setup_hooks()
