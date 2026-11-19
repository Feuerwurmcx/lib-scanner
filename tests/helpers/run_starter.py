"""Run ``run_traced`` as a separate process (signal tests never hit pytest).

Usage: python run_starter.py CONFIG_JSON

CONFIG keys: cmd, out, strace, source ("app"), interval (15.0),
eof_grace (optional), fail_snapshots (number of snapshot() calls that raise
OSError), zombie_pidfile (spawn a short-lived child first and write its PID
there; the starter must reap it). Exits with the return value of run_traced.
"""
import errno
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "src"))

from libscanner.pod import recorder, run  # noqa: E402


def main():
    cfg = json.loads(sys.argv[1])
    if cfg.get("eof_grace") is not None:
        run.EOF_GRACE = cfg["eof_grace"]
    failures = {"left": cfg.get("fail_snapshots", 0)}
    if failures["left"]:
        real = recorder.Recorder.snapshot

        def failing(self, *args, **kwargs):
            if failures["left"] > 0:
                failures["left"] -= 1
                raise OSError(errno.ENOSPC, "No space left on device")
            return real(self, *args, **kwargs)

        recorder.Recorder.snapshot = failing
    if cfg.get("zombie_pidfile"):
        pid = os.posix_spawn(sys.executable, [sys.executable, "-c", "pass"], os.environ)
        with open(cfg["zombie_pidfile"], "w") as f:
            f.write(str(pid))
    rc = run.run_traced(cfg["cmd"], cfg["out"], cfg["strace"], source=cfg.get("source", "app"),
                        snapshot_interval=cfg.get("interval", 15.0))
    sys.exit(rc)


if __name__ == "__main__":
    main()
