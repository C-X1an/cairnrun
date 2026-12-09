"""Test-only child process terminated at a transaction boundary."""
import sys
from pathlib import Path
from .broker import Broker

if __name__ == "__main__":
    b = Broker(Path(sys.argv[1]))
    b.call("run", 0, 0, "write", 1, payload=b"committed", fault=sys.argv[2])
    raise SystemExit("fault injection did not terminate")
