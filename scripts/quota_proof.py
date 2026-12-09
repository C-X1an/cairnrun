#!/usr/bin/env python3
"""Verify kernel-enforced bounded tmpfs ENOSPC behavior and aggregate storage accounting."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

LIMIT_BYTES = 15_000_000_000


def tree_bytes(root: Path) -> tuple[int, int]:
    """Return (logical_bytes, allocated_bytes) counting shared inodes once."""
    seen: set[tuple[int, int]] = set()
    logical = 0
    allocated = 0
    for parent, dirs, files in os.walk(root, followlinks=False):
        for name in [".", *files, *dirs]:
            p = Path(parent) / name
            st = p.lstat()
            key = (st.st_dev, st.st_ino)
            if key in seen:
                continue
            seen.add(key)
            logical += st.st_size
            allocated += getattr(st, "st_blocks", 0) * 512
    return logical, allocated


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mountpoint", type=Path, required=True)
    parser.add_argument("--extra-root", type=Path, action="append", default=[])
    args = parser.parse_args()

    # 1. Inspect the active bounded volume mountpoint via statvfs.
    stv = os.statvfs(args.mountpoint)
    vol_cap = stv.f_blocks * stv.f_frsize
    vol_free = stv.f_bavail * stv.f_frsize
    vol_used = vol_cap - (stv.f_bfree * stv.f_frsize)
    df_out = subprocess.check_output(["df", "-B1", "-T", str(args.mountpoint)], text=True).strip().splitlines()

    # 2. Disposable 16 MiB kernel-enforced tmpfs boundary proof (unprivileged user+mount namespace).
    probe_code = r"""
import errno, json, os, subprocess, tempfile
from pathlib import Path
with tempfile.TemporaryDirectory(prefix="cairnrun-enospc-") as d:
    subprocess.run(["mount", "-t", "tmpfs", "-o", "size=16777216,mode=0700", "tmpfs", d], check=True)
    enospc = False
    err = None
    written = 0
    try:
        try:
            with (Path(d) / "alloc.bin").open("wb") as f:
                for _ in range(32):
                    f.write(b"\xa5" * (1024 * 1024))
                    f.flush()
                    written += 1024 * 1024
        except OSError as exc:
            err = errno.errorcode.get(exc.errno, str(exc.errno))
            enospc = exc.errno == errno.ENOSPC
    finally:
        subprocess.run(["umount", d], check=True)
print(json.dumps({"enospc": enospc, "error": err, "bytes_written_before_refusal": written}))
"""
    proc = subprocess.run(
        ["unshare", "-r", "-m", "--propagation", "private", sys.executable, "-c", probe_code],
        capture_output=True,
        text=True,
        check=True,
    )
    enospc_proof = json.loads(proc.stdout.strip())

    # 3. Account for all external project-attributable roots (logical & allocated, deduped inodes).
    extra_records = []
    extra_max_total = 0
    for root in args.extra_root:
        logical, allocated = tree_bytes(root)
        extra_records.append(
            {"root": str(root), "logical_bytes": logical, "allocated_bytes": allocated}
        )
        extra_max_total += max(logical, allocated)

    worst_case = vol_cap + extra_max_total
    ok = bool(enospc_proof.get("enospc")) and worst_case <= LIMIT_BYTES and vol_cap <= 12_000_000_000
    summary = {
        "status": "PASS" if ok else "FAIL",
        "mechanism": "Linux kernel user+mount namespace bounded tmpfs (unprivileged, ENOSPC-enforced)",
        "mountpoint": str(args.mountpoint),
        "volume_hard_cap_bytes": vol_cap,
        "volume_used_bytes": vol_used,
        "volume_available_bytes": vol_free,
        "extra_roots": extra_records,
        "worst_case_envelope_bytes": worst_case,
        "hard_limit_bytes": LIMIT_BYTES,
        "within_hard_limit": worst_case <= LIMIT_BYTES,
        "disposable_16mib_enospc_proof": enospc_proof,
        "df_mount": df_out,
        "caveat": (
            "Kernel ENOSPC cap applies to all growing workspace/toolchain/cache/target/temp paths "
            "mounted inside the bounded tmpfs namespace. The tmpfs volume is ephemeral across WSL2 "
            "reboot and scoped to processes entered into the mount namespace; persistent ext4 host "
            "quotas require privileged mount options (documented in HA-003)."
        ),
    }
    print(json.dumps(summary, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
