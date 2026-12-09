#!/bin/sh
set -eu
# Stop only explicitly recorded project daemon PIDs inside .local; never touch unrelated processes or user files.
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
STOPPED=0
for pidfile in "$ROOT/.local/cairnrun-data/cairnrun.pid" "$ROOT/.local/demo/state/cairnrun.pid"; do
  if [ -f "$pidfile" ]; then
    pid="$(cat "$pidfile" 2>/dev/null || true)"
    case "$pid" in
      ''|*[!0-9]*) ;;
      *)
        if kill -0 "$pid" 2>/dev/null; then
          kill -TERM "$pid" 2>/dev/null || true
          STOPPED=$((STOPPED + 1))
        fi
        ;;
    esac
    rm -f "$pidfile"
  fi
done
printf 'Teardown complete (stopped=%s). No unrelated processes or files were modified.\n' "$STOPPED"
