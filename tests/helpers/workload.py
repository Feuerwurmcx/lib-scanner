"""The traced "app" in unit tests of the starter.

  --ready FILE    write FILE once running (after the signal handler is set)
  --on-term FILE  on SIGTERM: write FILE and exit 0
  --until FILE    wait until FILE exists (gives up after 30 s with exit 99)
  --sleep SEC     sleep SEC seconds
  --dump FILE     write environment, cwd and open fds as JSON to FILE
  --kill-self N   kill itself with signal N
  --exit N        exit code (default 0)
"""
import argparse
import json
import os
import signal
import sys
import time


def open_fds():
    d = "/proc/self/fd" if os.path.isdir("/proc/self/fd") else "/dev/fd"
    return sorted(int(x) for x in os.listdir(d))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--ready")
    p.add_argument("--on-term")
    p.add_argument("--until")
    p.add_argument("--sleep", type=float, default=0.0)
    p.add_argument("--dump")
    p.add_argument("--kill-self", type=int)
    p.add_argument("--exit", type=int, default=0)
    a = p.parse_args()

    if a.on_term:
        def on_term(signum, frame):
            with open(a.on_term, "w") as f:
                f.write("app got SIGTERM\n")
            os._exit(0)

        signal.signal(signal.SIGTERM, on_term)
    if a.dump:
        fds = open_fds()
        with open(a.dump, "w") as f:
            json.dump({"env": dict(os.environ), "cwd": os.getcwd(), "fds": fds}, f)
    if a.ready:
        with open(a.ready, "w") as f:
            f.write("ready\n")
    if a.until:
        deadline = time.monotonic() + 30
        while not os.path.exists(a.until):
            if time.monotonic() > deadline:
                sys.exit(99)
            time.sleep(0.02)
    if a.sleep:
        time.sleep(a.sleep)
    if a.kill_self:
        os.kill(os.getpid(), a.kill_self)
        time.sleep(5)
    sys.exit(a.exit)


if __name__ == "__main__":
    main()
