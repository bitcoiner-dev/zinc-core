#!/usr/bin/env python3
"""Run only the disposable-key Zinc signing oracle; never opens a browser.

Usage: python3 -I tests/proofs/run_signing_regtest.py <new-evidence-directory>
Requires bitcoind and bitcoin-cli in PATH (or explicit ZINC_REGTEST_* paths).
The Rust test owns and cleans its fresh P2P-disabled regtest process and data.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
TEST = "sale::authorization::tests::regtest_signing::regtest_zinc_listing_signatures_are_consensus_valid"


def executable(environment_key, name):
    value = os.environ.get(environment_key) or shutil.which(name)
    if not value or not Path(value).is_file():
        raise SystemExit(f"{name} executable required")
    return str(Path(value).resolve())


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    evidence = Path(sys.argv[1]).absolute()
    daemon = executable("ZINC_REGTEST_BITCOIND", "bitcoind")
    cli = executable("ZINC_REGTEST_BITCOIN_CLI", "bitcoin-cli")
    evidence.mkdir(parents=False, exist_ok=False)
    report = evidence / "consensus.json"
    environment = os.environ.copy()
    environment.update(ZINC_REGTEST_BITCOIND=daemon, ZINC_REGTEST_BITCOIN_CLI=cli,
                       ZINC_REGTEST_SIGNING_REPORT=str(report))
    source = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    diff = subprocess.check_output(["git", "diff", "HEAD"], cwd=ROOT)
    # Include untracked test files in the source identity too. No diff or payload
    # is copied into the receipt, and all paths are relative to this checkout.
    files = subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard"], cwd=ROOT, text=True).splitlines()
    untracked = {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
                 for name in files if (ROOT / name).is_file()}
    command = ["cargo", "test", "-p", "zinc-core", "--locked", "--offline", "--lib", TEST,
               "--", "--exact", "--ignored", "--nocapture"]
    receipt = {"coreCommit": source, "trackedDiffSha256": hashlib.sha256(diff).hexdigest(),
               "untrackedSourceSha256": untracked, "network": "regtest", "mainnetSigning": False,
               "binaries": {name: {"path": value, "sha256": hashlib.sha256(Path(value).read_bytes()).hexdigest()}
                            for name, value in [("bitcoind", daemon), ("bitcoin-cli", cli)]},
               "command": command, "startedUnix": int(time.time())}
    (evidence / "RUN.json").write_text(json.dumps(receipt, indent=2) + "\n")
    with (evidence / "test.log").open("x") as log:
        result = subprocess.run(command, cwd=ROOT, env=environment, stdout=log, stderr=subprocess.STDOUT)
    receipt.update(exitCode=result.returncode, finishedUnix=int(time.time()))
    complete = json.loads(report.read_text()) if report.exists() and report.stat().st_size else None
    if complete:
        receipt["summary"] = complete["summary"]
        receipt["ownedNodeStoppedAndDataRemoved"] = complete["ownedNodeStoppedAndDataRemoved"]
    (evidence / "RUN.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps({"evidence": str(evidence), "exitCode": result.returncode,
                      "summary": receipt.get("summary"), "cleanup": receipt.get("ownedNodeStoppedAndDataRemoved")}))
    if result.returncode:
        print((evidence / "test.log").read_text()[-6000:])
    if not complete or complete["summary"]["failed"] or not complete["ownedNodeStoppedAndDataRemoved"]:
        raise SystemExit(result.returncode or 1)
    raise SystemExit(result.returncode)


if __name__ == "__main__":
    main()
