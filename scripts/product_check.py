#!/usr/bin/env python3
"""Exact product check contract; absent product implementation is BLOCKED."""
import os
from pathlib import Path
import subprocess
import sys
from evidence import capture

ROOT = Path(__file__).resolve().parents[1]
OFFLINE = os.environ.get("CARGO_NET_OFFLINE", "").lower() in ("1", "true", "yes")
AUDIT_CMD = ["cargo", "audit", "--no-fetch", "--json"] if OFFLINE else ["cargo", "audit", "--json"]
DENY_CMD = ["cargo", "deny", "--offline", "check"] if OFFLINE else ["cargo", "deny", "check"]

COMMANDS = {
 "build": [["cargo", "build", "--locked", "--workspace"]],
 "fmt": [["cargo", "fmt", "--all", "--", "--check"]],
 "lint": [["cargo", "clippy", "--locked", "--workspace", "--all-targets", "--", "-D", "warnings"]],
 "typecheck": [["cargo", "check", "--locked", "--workspace", "--all-targets"]],
 "unit": [["cargo", "test", "--locked", "--workspace", "--lib"]],
 "integration": [["cargo", "test", "--locked", "-p", "cairnrun", "--test", "integration"]],
 "acceptance": [["cargo", "test", "--locked", "-p", "cairnrun", "--test", "acceptance_locked"]],
 "property": [["cargo", "test", "--locked", "-p", "cairnrun", "--test", "property"]],
 "fuzz": [["cargo", "run", "--locked", "-p", "cairnrun-lab", "--", "fuzz", "--seed", "20261208", "--cases", "2000"]],
 "mutation": [["cargo", "run", "--locked", "-p", "cairnrun-lab", "--", "negative-controls"]],
 "security": [AUDIT_CMD, DENY_CMD, ["cargo", "test", "--locked", "-p", "cairnrun", "--test", "security"]],
 "benchmark-smoke": [["cargo", "build", "--locked", "--workspace"], ["cargo", "run", "--locked", "-p", "cairnrun-lab", "--", "benchmark", "--config", "benchmarks/smoke.json", "--out", ".local/benchmark-smoke"]],
 "benchmark": [["cargo", "build", "--release", "--locked", "--workspace"], ["cargo", "run", "--release", "--locked", "-p", "cairnrun-lab", "--", "benchmark", "--config", "benchmarks/protocol.json", "--out", ".local/benchmarks"]],
 "demo": [["cargo", "run", "--locked", "-p", "cairnrun", "--", "demo", "--output", ".local/demo"]],
}


def main():
 target = sys.argv[1]
 if not (ROOT / "Cargo.toml").is_file() or not (ROOT / "Cargo.lock").is_file():
  print("BLOCKED: Rust/Wasmtime product and resolved lockfile have not been implemented. Reference checks are separate.", file=sys.stderr)
  return 77
 if target == "clean-verify":
  return subprocess.run([sys.executable, "scripts/clean_verify.py"], cwd=ROOT).returncode
 names = [name for name in COMMANDS if name != "benchmark"] if target == "verify" else [target]
 for name in names:
  for command in COMMANDS[name]:
   result = capture(ROOT, command, "product-" + name, [], 1800)
   print(name, result["status"], result["run_id"], flush=True)
   if result["status"] != "PASS":
    for stream in ("stderr", "stdout"):
     p = ROOT / "verification" / result[stream]
     if p.is_file():
      text = p.read_text(errors="replace").strip()
      if text:
       print(f"--- {name} {stream} ({result['run_id']}) ---\n{text[-4000:]}", file=sys.stderr, flush=True)
    return 77 if result["status"] == "BLOCKED" else 1
 return 0


if __name__ == "__main__": raise SystemExit(main())
