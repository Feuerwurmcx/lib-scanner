"""Waits for SIGTERM; on SIGTERM writes /lsrec/run/sauber.txt and exits 0."""
import signal
import sys
import time


def on_term(signum, frame):
    with open("/lsrec/run/sauber.txt", "w") as f:
        f.write("sauber beendet\n")
    sys.exit(0)


signal.signal(signal.SIGTERM, on_term)
with open("/lsrec/run/bereit.txt", "w") as f:
    f.write("bereit\n")
while True:
    time.sleep(1)
