"""Starter of the measurement kit in the pod (python3 /lsrec/lsrec.py ...)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from libscanner.pod.main import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
