#!/bin/sh
# Intended only for an ephemeral GitHub-hosted runner, not an unbounded local install.
set -eu
[ "${GITHUB_ACTIONS:-}" = true ] || { echo 'BLOCKED: local tool installation requires verified quota setup from operations' >&2; exit 77; }
[ "${RUNNER_ENVIRONMENT:-}" = github-hosted ] || { echo 'BLOCKED: this setup does not authorize personal self-hosted runners' >&2; exit 77; }
command -v rustup >/dev/null || { echo 'BLOCKED: expected hosted-runner rustup is unavailable; inspect runner image' >&2; exit 77; }
. ./scripts/env.sh
python3 scripts/disk_guard.py --allow-contained-symlinks --root . --reserve 3000000000
rustup toolchain install 1.100.1 --profile minimal --component rustfmt --component clippy
cargo install cargo-audit --version 0.23.0 --locked --jobs 2 --root "$CARGO_HOME"
python3 scripts/disk_guard.py --allow-contained-symlinks --root . --reserve 3000000000
cargo install cargo-deny --version 0.22.3 --locked --jobs 2 --root "$CARGO_HOME"
python3 scripts/disk_guard.py --allow-contained-symlinks --root . --reserve 3000000000
rustc --version
cargo --version
cargo audit --version
cargo deny --version
