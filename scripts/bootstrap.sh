#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
. ./scripts/env.sh
python3 -c 'import sys; assert sys.version_info >= (3,11), "Python 3.11+ required"'
python3 scripts/disk_guard.py --allow-contained-symlinks --root . --reserve 3000000000
python3 scripts/check_spec_integrity.py
printf '%s
' 'Reference/tooling bootstrap complete. No network install or paid action performed.'
printf '%s
' 'Rust product bootstrap remains P00: probe quota, verify pinned releases, install minimal toolchain, resolve Cargo.lock.'
