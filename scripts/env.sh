#!/bin/sh
# Source from the product repository root; never changes global tool directories.
export CARGO_HOME="${CARGO_HOME:-$PWD/.local/cargo}"
export RUSTUP_HOME="${RUSTUP_HOME:-$PWD/.local/rustup}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/.local/target}"
export TMPDIR="${TMPDIR:-$PWD/.local/tmp}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
export CARGO_INCREMENTAL=0
export CARGO_PROFILE_DEV_DEBUG=0
export CARGO_PROFILE_TEST_DEBUG=0
export PYTHONDONTWRITEBYTECODE=1
mkdir -p "$CARGO_HOME" "$RUSTUP_HOME" "$CARGO_TARGET_DIR" "$TMPDIR"
if [ -d "$PWD/.local/bin" ]; then
  export PATH="$PWD/.local/bin:$CARGO_HOME/bin:$PATH"
else
  export PATH="$CARGO_HOME/bin:$PATH"
fi
if [ -z "${CC:-}" ] && [ -x "$PWD/.local/bin/cc" ]; then
  export CC="$PWD/.local/bin/cc"
  export AR="$PWD/.local/bin/ar"
  export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER="$PWD/.local/bin/cc"
fi
