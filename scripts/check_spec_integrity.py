#!/usr/bin/env python3
"""Detect acceptance changes relative to retained spec locks; never rewrite locks."""
import hashlib
import json
from pathlib import Path


def check(root: Path) -> None:
    lock = json.loads((root / "spec/locks.json").read_text())
    for name, expected in lock["sha256"].items():
        path = root / name
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise ValueError("locked specification changed: " + name)
    reqs = json.loads((root / "spec/requirements.json").read_text())
    acceptance = json.loads((root / "spec/acceptance.json").read_text())
    if acceptance.get("acceptance_spec_locked") is not True:
        raise ValueError("acceptance must remain locked")
    ids = [r["id"] for r in reqs]
    acids = [r["id"] for r in acceptance["criteria"]]
    if len(ids) != len(set(ids)) or len(acids) != len(set(acids)):
        raise ValueError("duplicate identifiers")
    if set(ids) != {a["parent_requirement"] for a in acceptance["criteria"]}:
        raise ValueError("requirement/criterion coverage mismatch")
    print("PASS: retained acceptance hashes and requirement coverage")


if __name__ == "__main__": check(Path(__file__).resolve().parents[1])
