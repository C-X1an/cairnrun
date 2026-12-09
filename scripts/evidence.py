#!/usr/bin/env python3
"""Capture real command evidence. Exit success is not acceptance certification."""
from __future__ import annotations
import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import signal
import sqlite3
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

EXCLUDE = {".git", ".local", "verification", "__pycache__", "target", ".venv"}


def sha(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(65536), b""):
            h.update(block)
    return h.hexdigest()


def source_fingerprint(root: Path) -> str:
    entries = []
    for directory, dirs, files in os.walk(root, followlinks=False):
        base = Path(directory)
        dirs[:] = sorted(d for d in dirs if d not in EXCLUDE)
        for name in list(dirs):
            p = base / name
            if p.is_symlink():
                entries.append([p.relative_to(root).as_posix(), "symlink", os.readlink(p)])
                dirs.remove(name)
        for name in sorted(files):
            p = base / name
            if p.suffix == ".pyc":
                continue
            rel = p.relative_to(root).as_posix()
            if p.is_symlink():
                entries.append([rel, "symlink", os.readlink(p)])
            elif p.is_file():
                entries.append([rel, sha(p)])
    entries.sort()
    return hashlib.sha256(json.dumps(entries, separators=(",", ":")).encode()).hexdigest()


def git(root: Path, *args: str) -> str | None:
    try:
        p = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, timeout=5)
        return p.stdout.strip() if p.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def capture(root: Path, command: list[str], category: str, requirements: list[str], timeout: float,
            max_log: int = 4_194_304, out: Path | None = None) -> dict:
    if not command or timeout <= 0 or max_log < 1:
        raise ValueError("invalid execution bounds")
    root = root.resolve()
    if os.name != "posix":
        raise RuntimeError("reference evidence runner requires POSIX process-group semantics")
    out = (out or root / "verification").resolve()
    out.mkdir(parents=True, exist_ok=True)
    run_id = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S") + "-" + uuid.uuid4().hex[:12]
    raw = out / "raw" / run_id
    raw.mkdir(parents=True, exist_ok=False)
    before = source_fingerprint(root)
    commit = git(root, "rev-parse", "HEAD")
    dirty_output = git(root, "status", "--porcelain")
    start = dt.datetime.now(dt.timezone.utc).isoformat()
    begin = time.monotonic()
    allowed = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "TEMP", "CARGO_HOME", "RUSTUP_HOME", "CARGO_TARGET_DIR", "CARGO_BUILD_JOBS", "CARGO_INCREMENTAL",
               "CARGO_NET_OFFLINE", "CARGO_PROFILE_DEV_DEBUG", "CARGO_PROFILE_TEST_DEBUG", "CARGO_PROFILE_RELEASE_DEBUG",
               "CC", "AR", "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER")
    env = {k: os.environ[k] for k in allowed if k in os.environ}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    limited = threading.Event()
    paths = [raw / "stdout.txt", raw / "stderr.txt"]
    stop_reason = None
    try:
        proc = subprocess.Popen(command, cwd=root, env=env, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, start_new_session=True)
        def drain(stream, path):
            total = 0
            with path.open("wb") as output:
                while True:
                    block = stream.read(65536)
                    if not block:
                        break
                    keep = max(0, min(len(block), max_log - total))
                    output.write(block[:keep]); total += len(block)
                    if total > max_log:
                        limited.set()
            stream.close()
        threads = [threading.Thread(target=drain, args=x, daemon=True) for x in zip((proc.stdout, proc.stderr), paths)]
        for t in threads: t.start()
        while proc.poll() is None:
            if limited.is_set() or time.monotonic() - begin > timeout:
                stop_reason = "log_limit" if limited.is_set() else "timeout"
                try: os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError: pass
                break
            time.sleep(0.01)
        code = proc.wait(timeout=5)
        # Terminate orphan descendants still retaining output pipes, even if root exited.
        for t in threads: t.join(timeout=1)
        if any(t.is_alive() for t in threads):
            stop_reason = stop_reason or "orphan_output_pipe"
            try: os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError: pass
            for t in threads: t.join(timeout=2)
        if limited.is_set(): stop_reason = stop_reason or "log_limit"
    except OSError as exc:
        code = 127; stop_reason = "launch_error"
        paths[0].write_bytes(b""); paths[1].write_text(type(exc).__name__ + ": command could not be launched\n")
    result = {"schema_version": 1, "run_id": run_id, "source_commit": commit,
              "dirty": None if dirty_output is None else bool(dirty_output),
              "source_tree_sha256_before": before, "source_tree_sha256_after": source_fingerprint(root),
              "command": command, "working_directory": str(root),
              "environment": {"platform": platform.platform(), "python": platform.python_version(),
                              "sqlite": sqlite3.sqlite_version, "environment_values": "not captured"},
              "started_at": start, "ended_at": dt.datetime.now(dt.timezone.utc).isoformat(),
              "duration_seconds": time.monotonic() - begin, "exit_code": code,
              "stop_reason": stop_reason, "category": category, "requirements": requirements,
              "status": "BLOCKED" if code == 77 and not stop_reason else ("PASS" if code == 0 and not stop_reason else "FAIL"),
              "interpretation": "Command status only; acceptance requires assertion review and appropriate real boundary.",
              "stdout": str(paths[0].relative_to(out)), "stderr": str(paths[1].relative_to(out)),
              "stdout_sha256": sha(paths[0]), "stderr_sha256": sha(paths[1]),
              "retained_bytes": sum(p.stat().st_size for p in paths)}
    (raw / "record.json").write_text(json.dumps(result, indent=2) + "\n")
    import fcntl
    with (out / "run_manifest.jsonl").open("a") as f:
        fcntl.flock(f, fcntl.LOCK_EX); f.write(json.dumps(result) + "\n"); f.flush(); os.fsync(f.fileno())
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--category", required=True)
    parser.add_argument("--requirements", default="")
    parser.add_argument("--timeout", type=float, default=120)
    parser.add_argument("--max-log", type=int, default=4_194_304)
    parser.add_argument("--out", type=Path)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    a = parser.parse_args()
    cmd = a.command[1:] if a.command[:1] == ["--"] else a.command
    os.umask(0o077)
    result = capture(Path.cwd(), cmd, a.category, [r for r in a.requirements.split(",") if r], a.timeout, a.max_log, a.out)
    print(json.dumps(result, indent=2))
    return 0 if result["status"] == "PASS" else (77 if result["status"] == "BLOCKED" else 1)


if __name__ == "__main__": raise SystemExit(main())
