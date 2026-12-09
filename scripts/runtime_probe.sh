#!/bin/sh
set -u
cd "$(dirname "$0")/.."
printf '%s\n' 'Runtime probe: absent commands are facts, not assumed user blockers.'
for tool in python3 git make rustc cargo codex cc; do
  if command -v "$tool" >/dev/null 2>&1; then
    "$tool" --version 2>&1 | head -n 1
  else
    printf '%s: unavailable\n' "$tool"
  fi
done
if command -v codex >/dev/null 2>&1; then
  codex exec --help
  codex exec resume --help
fi
python3 -c 'import platform,sqlite3; print(platform.platform()); print("SQLite",sqlite3.sqlite_version)'
df -Th . 2>/dev/null || true
python3 scripts/disk_guard.py --allow-contained-symlinks --root . --reserve 3000000000
printf '%s\n' 'Model access, effective managed permissions, computer use and OS quota require actual surface-specific inspection.'
