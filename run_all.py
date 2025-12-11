#!/usr/bin/env python3
"""
Simple wrapper to run all AWS security audits in this toolkit.

It will:
- IAM audit
- S3 audit
- CloudTrail audit
- EC2 security audit

Each script handles its own errors (invalid/empty credentials etc.).
"""

import subprocess
import sys
from pathlib import Path

SCRIPTS = [
    "scripts/iam_audit.py",
    "scripts/s3_audit.py",
    "scripts/cloudtrail_audit.py",
    "scripts/ec2_audit.py",
]


def run_script(script_path: str) -> None:
    print("\n" + "=" * 80)
    print(f"▶ Running: {script_path}")
    print("=" * 80)
    try:
        subprocess.run([sys.executable, script_path], check=False)
    except Exception as e:
        print(f"[!] Failed to run {script_path}: {e}")


def main():
    base_dir = Path(__file__).resolve().parent
    for script in SCRIPTS:
        full_path = base_dir / script
        if not full_path.exists():
            print(f"[!] Skipping {script}: file not found")
            continue
        run_script(str(full_path))


if __name__ == "__main__":
    main()
