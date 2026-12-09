#!/usr/bin/env python3
"""Targeted negative controls in disposable copies, never the delivered tree."""
from __future__ import annotations
import hashlib
import json
import shutil
import sys
import tempfile
from pathlib import Path
from evidence import capture


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    source = root / "reference/broker.py"
    original = source.read_bytes(); original_hash = hashlib.sha256(original).hexdigest()
    mutations = [
        ("NC-REVOKE", 'if row is None or not row["active"]:', 'if row is None:', "parent_revocation", "Denied not raised"),
        ("NC-ANCESTOR", 'for g in chain:', 'for g in chain[:1]:', "shared_parent_budget", "Element counts were not equal"),
        ("NC-GENERATION", 'if r["generation"] != generation:', 'if False:  # targeted negative control', "recovery_replays", "Denied not raised"),
    ]
    temp_root = root / ".local"; temp_root.mkdir(exist_ok=True)
    records = []
    for mid, old, new, selection, reason in mutations:
        with tempfile.TemporaryDirectory(prefix="negative-control-", dir=temp_root) as temp:
            copy = Path(temp)
            for directory in ("reference", "migrations", "tests/reference"):
                shutil.copytree(root / directory, copy / directory, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
            target = copy / "reference/broker.py"
            command = [sys.executable, "-m", "unittest", "discover", "-s", "tests/reference", "-v", "-k", selection]
            base = capture(copy, command, "negative-control-baseline", [], 30, out=root / "verification")
            text = target.read_text()
            if old not in text: raise ValueError("mutation target missing")
            changed = text.replace(old, new)
            target.write_text(changed)
            bad = capture(copy, command, "negative-control-mutated", [], 30, out=root / "verification")
            stderr = (root / "verification" / bad["stderr"]).read_text()
            target.write_bytes(original)
            restored = capture(copy, command, "negative-control-restored", [], 30, out=root / "verification")
            detected = base["status"] == "PASS" and bad["status"] == "FAIL" and reason in stderr and restored["status"] == "PASS"
            record = {"id":mid,"scope":"reference model, not runtime mutation score","detected":detected,
                      "baseline":base["run_id"],"mutated":bad["run_id"],"restored":restored["run_id"],
                      "replace_from":old,"replace_to":new,"expected_failure_fragment":reason,
                      "original_sha256":original_hash,"mutant_sha256":hashlib.sha256(changed.encode()).hexdigest()}
            records.append(record)
    unchanged = hashlib.sha256(source.read_bytes()).hexdigest() == original_hash
    result = {"status":"PASS" if unchanged and all(r["detected"] for r in records) else "FAIL",
              "source_unchanged":unchanged,"controls":records}
    output = root / "verification/reference_negative_controls.json"
    output.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__": raise SystemExit(main())
