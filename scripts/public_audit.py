#!/usr/bin/env python3
"""Conservative release preflight; not a complete secret/license/security audit."""
from __future__ import annotations
import argparse
import json
import re
import shutil
from pathlib import Path, PurePosixPath

PATTERNS = [rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", rb"gh[pousr]_[A-Za-z0-9]{30,}",
            rb"AKIA[0-9A-Z]{16}", rb"sk-[A-Za-z0-9_-]{32,}"]
PROHIBITED = {"private", ".git", ".local", "__pycache__", "resume", "source_task.txt", ".env", "model_router.yaml", "15_CODEX_MASTER_PROMPT.md"}


def audit(root: Path) -> list[Path]:
    manifest = json.loads((root / "public-files.json").read_text())
    paths = []
    for name in manifest["files"]:
        rel = PurePosixPath(name)
        if rel.is_absolute() or ".." in rel.parts or any(p.lower() in PROHIBITED for p in rel.parts):
            raise ValueError("prohibited export path")
        path = root / name
        if not path.is_file() or any(p.is_symlink() for p in [path, *path.parents] if p != root.parent):
            raise ValueError("missing or symlinked export file: " + name)
        if path.stat().st_size > 10_000_000:
            raise ValueError("oversized export requires review")
        data = path.read_bytes()
        if any(re.search(pattern, data) for pattern in PATTERNS):
            raise ValueError("potential credential in: " + name)
        paths.append(path)
    if len(paths) != len(set(paths)):
        raise ValueError("duplicate export path")
    return paths


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--export", type=Path)
    a = parser.parse_args(); root = Path(__file__).resolve().parents[1]
    paths = audit(root)
    if a.export:
        target = a.export.absolute()
        if target.exists(): raise ValueError("export destination must not exist")
        target.mkdir(parents=True)
        for path in paths:
            dest = target / path.relative_to(root)
            dest.parent.mkdir(parents=True, exist_ok=True); shutil.copy2(path, dest)
    print(json.dumps({"status": "PASS", "allowlisted_files": len(paths),
        "scope": "Path/known-pattern preflight only; human/agent content, license and git-history review still required."}))
    return 0


if __name__ == "__main__": raise SystemExit(main())
