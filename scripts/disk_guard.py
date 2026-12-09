#!/usr/bin/env python3
"""Conservative accounting/preflight, NOT an OS disk-quota enforcement mechanism."""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path

LIMIT = 15_000_000_000
SOFT = 12_000_000_000


def measure(roots: list[Path], *, allow_contained_symlinks: bool = False) -> int:
    seen: set[tuple[int, int]] = set()
    total = 0
    canonical_roots = [base.resolve(strict=True) for base in roots]
    for base in roots:
        base = base.absolute()
        if base.is_symlink():
            raise ValueError("budget root must not be a symlink")
        if not base.is_dir():
            raise ValueError("budget root does not exist")
        for parent, dirs, files in os.walk(base, followlinks=False, onerror=lambda e: (_ for _ in ()).throw(e)):
            for name in [".", *files, *dirs]:
                p = Path(parent) / name
                st = p.lstat()
                key = (st.st_dev, st.st_ino)
                if key in seen:
                    continue
                seen.add(key)
                if p.is_symlink():
                    if not allow_contained_symlinks:
                        raise ValueError("symlink requires explicitly enabled containment checks")
                    target = p.resolve(strict=True)
                    if not any(target.is_relative_to(root) for root in canonical_roots):
                        raise ValueError("symlink target is outside explicitly counted roots")
                total += max(st.st_size, getattr(st, "st_blocks", 0) * 512)
    return total


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, action="append", required=True)
    parser.add_argument("--reserve", type=int, default=3_000_000_000)
    parser.add_argument("--limit", type=int, default=LIMIT)
    parser.add_argument("--soft", type=int, default=SOFT)
    parser.add_argument("--require-enforced", action="store_true")
    parser.add_argument("--allow-contained-symlinks", action="store_true")
    a = parser.parse_args()
    if min(a.reserve, a.limit, a.soft) < 0 or a.limit > LIMIT or a.soft > a.limit:
        parser.error("invalid or weakened budget")
    used = measure(a.root, allow_contained_symlinks=a.allow_contained_symlinks)
    ok = used < a.soft and used + a.reserve <= a.limit
    result = {"counted_bytes": used, "reserved_bytes": a.reserve, "limit_bytes": a.limit,
              "admission_ok": ok, "hard_quota_enforced": False,
              "scope": "Only listed roots; attributable external/VM/session storage must be registered.",
              "status": "BLOCKED" if a.require_enforced else ("PASS" if ok else "FAIL")}
    print(json.dumps(result, indent=2))
    return 77 if a.require_enforced else (0 if ok else 1)


if __name__ == "__main__": raise SystemExit(main())
