"""Opens /app/frisch-ziel.txt only once /lsrec/run/los.txt exists, then writes
/lsrec/run/geoeffnet.txt and waits for SIGTERM (exit 0)."""
import os
import signal
import sys
import time

signal.signal(signal.SIGTERM, lambda signum, frame: sys.exit(0))
with open("/lsrec/run/bereit.txt", "w") as f:
    f.write("bereit\n")
while not os.path.exists("/lsrec/run/los.txt"):
    time.sleep(0.05)
with open("/app/frisch-ziel.txt") as f:
    f.read()
with open("/lsrec/run/geoeffnet.txt", "w") as f:
    f.write("geoeffnet\n")
while True:
    time.sleep(1)
