"""Stand-in for ``strace`` in unit tests.

Accepts the real argument shape ``[OWN SWITCHES…] -f … -o FIFO -- CMD…``:
starts CMD as a child, writes realistic trace lines for it into FIFO, waits
for the child and ends like strace does (exit code of CMD; killed by the same
signal when CMD was killed by a signal).

Own switches (before the strace options):
  --argv-out FILE     write the strace part of argv (from -f on) as JSON
  --garbage           write one line that is not strace output
  --unfinished        end the stream with a call that is still unfinished
  --delay-exec SEC    wait SEC seconds before writing the exec line
  --close-early       close the FIFO after the first lines, keep running
  --kill-self         SIGKILL itself after the first lines (CMD keeps running:
                      strace dies first)
  --kill-self-early   SIGKILL itself before writing any line (no exec seen)

Without these switches a CMD killed by signal N is mirrored like real strace
does it: wait for CMD, then kill itself with N.
  --fail              like a refused ptrace: exit 1 without starting CMD
  --term-marker FILE  write FILE when this process receives SIGTERM (and go on)
  --relative-exec     write CMD[0] into the exec line as given (relative), like
                      strace does for a relative command
"""
import json
import os
import shutil
import signal
import sys
import time


def parse(argv):
    own = {"argv_out": None, "garbage": False, "unfinished": False, "delay_exec": 0.0,
           "close_early": False, "kill_self": False, "kill_self_early": False, "fail": False,
           "term_marker": None, "relative_exec": False}
    i = 0
    while argv[i] != "-f":
        a = argv[i]
        if a == "--argv-out":
            own["argv_out"] = argv[i + 1]
            i += 2
        elif a == "--delay-exec":
            own["delay_exec"] = float(argv[i + 1])
            i += 2
        elif a == "--term-marker":
            own["term_marker"] = argv[i + 1]
            i += 2
        else:
            own[a[2:].replace("-", "_")] = True
            i += 1
    rest = argv[i:]
    fifo = rest[rest.index("-o") + 1]
    cmd = rest[rest.index("--") + 1:]
    return own, rest, fifo, cmd


def main():
    own, rest, fifo, cmd = parse(sys.argv[1:])
    if own["argv_out"]:
        with open(own["argv_out"], "w") as f:
            json.dump(rest, f)
    if own["term_marker"]:
        marker = own["term_marker"]

        def on_term(signum, frame):
            with open(marker, "w") as f:
                f.write("strace got SIGTERM\n")

        signal.signal(signal.SIGTERM, on_term)

    out = open(fifo, "w", buffering=1)
    if own["fail"]:
        sys.stderr.write("strace: test_ptrace_get_syscall_info: PTRACE_TRACEME: Operation not permitted\n")
        out.close()
        sys.exit(1)

    import subprocess
    # like real strace: CMD gets the environment strace was started with, not
    # this interpreter's (possibly locale-coerced) os.environ
    try:
        with open("/proc/self/environ", "rb") as f:
            env = dict(e.split(b"=", 1) for e in f.read().split(b"\0") if b"=" in e)
    except OSError:
        env = None
    child = subprocess.Popen(cmd, close_fds=False, env=env)
    pid = child.pid
    exe = cmd[0] if own["relative_exec"] else os.path.realpath(shutil.which(cmd[0]) or cmd[0])
    cwd = os.getcwd()
    me = os.path.realpath(__file__)
    if own["kill_self_early"]:
        os.kill(os.getpid(), signal.SIGKILL)
    if own["delay_exec"]:
        time.sleep(own["delay_exec"])
    argv_text = ", ".join(json.dumps(a) for a in cmd)
    out.write('%d execve("%s", [%s], 0x7ffd3c2a1b40 /* %d vars */) = 0\n'
              % (pid, exe, argv_text, len(os.environ)))
    out.write('%d openat(AT_FDCWD<%s>, "%s", O_RDONLY|O_CLOEXEC) = 3<%s>\n' % (pid, cwd, me, me))
    out.write('%d openat(AT_FDCWD<%s>, "/nonexistent/lsrec-test", O_RDONLY) = -1 ENOENT '
              '(No such file or directory)\n' % (pid, cwd))
    if own["garbage"]:
        out.write("this is not a strace line\n")
    if own["close_early"]:
        out.close()
    if own["kill_self"]:
        os.kill(os.getpid(), signal.SIGKILL)

    while True:
        try:
            rc = child.wait()
            break
        except InterruptedError:  # pragma: no cover - PEP 475 retries anyway
            continue
    if not out.closed:
        if own["unfinished"]:
            out.write('%d openat(AT_FDCWD<%s>, "%s", O_RDONLY <unfinished ...>\n' % (pid, cwd, me))
        out.close()
    if rc < 0:
        if -rc not in (signal.SIGKILL, signal.SIGSTOP):
            signal.signal(-rc, signal.SIG_DFL)
        os.kill(os.getpid(), -rc)
        time.sleep(5)
    sys.exit(rc)


if __name__ == "__main__":
    main()
