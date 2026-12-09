#!/usr/bin/env python3
"""Clean committed checkout reproduction. Toolchain cache isolation is recorded separately."""
from pathlib import Path, PurePosixPath
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile

root = Path(__file__).resolve().parents[1]
status = subprocess.run(["git", "status", "--porcelain"], cwd=root, capture_output=True, text=True)
if status.returncode or status.stdout.strip():
    print("BLOCKED: clean committed source is required, including tracked public source.", file=sys.stderr)
    raise SystemExit(77)
base = root / ".local"
base.mkdir(exist_ok=True)
with tempfile.TemporaryDirectory(prefix="cv", dir=base) as tmp:
    archive = Path(tmp) / "s.tar"
    checkout = Path(tmp) / "c"
    checkout.mkdir()
    with archive.open("wb") as out:
        subprocess.run(["git", "archive", "HEAD"], cwd=root, stdout=out, check=True)
    with tarfile.open(archive) as tar:
        if any(member.issym() or member.islnk() for member in tar.getmembers()):
            raise ValueError("clean source must not contain symlinks")
        for member in tar.getmembers():
            rel = PurePosixPath(member.name)
            if rel.is_absolute() or ".." in rel.parts:
                raise ValueError("unsafe archive member")
            destination = checkout.joinpath(*rel.parts)
            if member.isdir():
                destination.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                destination.parent.mkdir(parents=True, exist_ok=True)
                source = tar.extractfile(member)
                if source is None:
                    raise ValueError("missing archive data")
                with source, destination.open("wb") as output:
                    shutil.copyfileobj(source, output)
                destination.chmod(member.mode & 0o777)
            else:
                raise ValueError("nonregular archive member")
    env = os.environ.copy()
    # Keep fresh target in clean checkout while using short shared tmpdir so AF_UNIX sun_path stays <104 bytes.
    env["CARGO_TARGET_DIR"] = str(checkout / ".local" / "target")
    env["TMPDIR"] = str(root / ".local" / "tmp")
    env.setdefault("CARGO_HOME", str(root / ".local" / "cargo"))
    env.setdefault("RUSTUP_HOME", str(root / ".local" / "rustup"))
    local_bin = root / ".local" / "bin"
    if local_bin.is_dir():
        env["PATH"] = f"{local_bin}:{env['CARGO_HOME']}/bin:{env.get('PATH', '')}"
        cc_path = local_bin / "cc"
        if cc_path.is_file() and not env.get("CC"):
            env["CC"] = str(cc_path)
            env["AR"] = str(local_bin / "ar")
            env["CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER"] = str(cc_path)
    result = subprocess.run(["make", "verify"], cwd=checkout, env=env)
    raise SystemExit(result.returncode)
