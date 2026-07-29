"""
Retraining pipeline for the phishing URL classifier.

Run this periodically (weekly/monthly is reasonable) to keep the model
current as PhishTank's phishing feed and Tranco's popularity rankings
update over time. This is the standard "continuous learning" approach
for tree-based models like Random Forest, which don't support true
online/incremental updates -- refresh the data, retrain from scratch.

Usage:
    python retrain.py

Before running, manually re-download the two source files if you want
genuinely fresh data (otherwise this just rebuilds/retrains on
whatever's already in data/):
    https://data.phishtank.com/data/online-valid.csv -> data/verified_online.csv
    https://tranco-list.eu/top-1m.csv.zip            -> data/top-1m.csv
"""

import subprocess
import sys
from datetime import datetime


def run_step(description, script):
    print(f"\n{'='*60}")
    print(f"{description}")
    print(f"{'='*60}")
    result = subprocess.run([sys.executable, script], capture_output=False)
    if result.returncode != 0:
        print(f"Step failed: {script}")
        sys.exit(1)


if __name__ == "__main__":
    print(f"Retraining pipeline started: {datetime.now().isoformat()}")
    run_step("Step 1/2: Rebuilding training dataset", "build_dataset.py")
    run_step("Step 2/2: Retraining model", "train.py")
    print(f"\nRetraining pipeline complete: {datetime.now().isoformat()}")
    print("New model saved to model.joblib -- review the printed metrics above")
    print("before committing, same as any other training run.")