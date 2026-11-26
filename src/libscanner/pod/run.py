"""Run a command under strace and condense the trace into an observation file.

The starter is process 1 of the app container: it forwards SIGTERM/SIGINT to
the app (never to strace), reaps every child, snapshots periodically and on
SIGUSR1, and returns the app's exit code. Stdlib only, Python 3.8 compatible.
"""
import os
import select
import signal
import sys
import time
from typing import Dict, List, Optional, Set

from .recorder import Recorder
from .straceparse import Event, LineParser

STRACE_OPTS = [
    "-f", "--seccomp-bpf", "-y", "-qq", "-s", "4096", "-e", "signal=none",
    "-e", "trace=execve,?execveat,openat,?open,?openat2",
]
# How long strace may keep running after the trace stream ended before the
# measurement counts as broken.
EOF_GRACE = 5.0
SPAWN_FAILED = 127
_TICK = 0.1
_CHUNK = 65536
_MAX_READ_PER_TICK = 1 << 20
# Signals CPython sets to "ignore" at startup; the command gets the default back.
_RESTORE_DEFAULT = tuple(
    getattr(signal, name) for name in ("SIGPIPE", "SIGXFSZ") if hasattr(signal, name)
)


def log(message):
    # type: (str) -> None
    try:
        sys.stderr.write("lsrec: %s\n" % message)
        sys.stderr.flush()
    except (OSError, ValueError):
        pass


def initial_environ(path="/proc/self/environ"):
    # type: (str) -> Dict[bytes, bytes]
    """The environment this process was started with.

    CPython changes its own ``os.environ`` at startup (PEP 538 adds
    ``LC_CTYPE=C.UTF-8`` under the C locale); the app must not inherit that.
    ``/proc/self/environ`` holds the block from exec time. Where it cannot be
    read (not Linux), fall back to ``os.environb``.
    """
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return dict(os.environb)
    env = {}  # type: Dict[bytes, bytes]
    for entry in data.split(b"\0"):
        key, sep, value = entry.partition(b"=")
        if sep and key:
            env[key] = value
    return env


def exit_code(status):
    # type: (int) -> int
    if os.WIFSIGNALED(status):
        return 128 + os.WTERMSIG(status)
    return os.WEXITSTATUS(status)


class _Tracer:
    def __init__(self, recorder, parser, start_cwd=None):
        # type: (Recorder, LineParser, Optional[str]) -> None
        self.rec = recorder
        self.parser = parser
        # The command starts in the starter's directory. A relative first
        # command is resolved against it: by the time the recorder could read
        # /proc/<pid>/cwd, the app may have changed directory.
        self.start_cwd = start_cwd
        self.buf = b""
        self.noted_lines = 0
        self.noted_unparsed = 0
        self.pending_signals = []  # type: List[int]
        self.snapshot_requested = False
        self.strace_pid = None  # type: Optional[int]
        self.strace_status = None  # type: Optional[int]
        # Did the starter itself reap the app (first exec PID)? Then it was an
        # orphan: strace was gone before the app ended.
        self.app_reaped = False
        self._reaped_before_exec = set()  # type: Set[int]

    # -- signals -------------------------------------------------------------

    def on_forward(self, signum, frame):
        self.pending_signals.append(signum)

    def on_usr1(self, signum, frame):
        self.snapshot_requested = True

    def forward(self):
        # type: () -> None
        pid = self.rec.first_exec_pid
        if pid is None:
            return
        while self.pending_signals:
            sig = self.pending_signals.pop(0)
            try:
                os.kill(pid, sig)
            except ProcessLookupError:
                pass
            except OSError as e:
                log("cannot forward signal %d to %d: %s" % (sig, pid, e))

    # -- children ------------------------------------------------------------

    def reap(self):
        # type: () -> None
        while True:
            try:
                pid, status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                return
            except InterruptedError:  # pragma: no cover - PEP 475 retries
                continue
            if pid == 0:
                return
            if pid == self.strace_pid:
                self.strace_status = status
            elif self.rec.first_exec_pid is None:
                self._reaped_before_exec.add(pid)
            elif pid == self.rec.first_exec_pid:
                self.app_reaped = True

    def app_outlived_strace(self):
        # type: () -> bool
        """True unless the app is gone and strace (not the starter) reaped it.

        Real strace reaps its tracee and then kills itself with the tracee's
        fatal signal; anything else means the app ran on unobserved.
        """
        pid = self.rec.first_exec_pid
        if pid is None:
            return True
        if self.app_reaped or pid in self._reaped_before_exec:
            return True
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except OSError:
            return True
        return True

    # -- trace stream --------------------------------------------------------

    def read(self, fd):
        # type: (int) -> Optional[bool]
        """Read what is available. True: got data, False: end of stream, None: nothing yet."""
        got = 0
        while got < _MAX_READ_PER_TICK:
            try:
                chunk = os.read(fd, _CHUNK)
            except BlockingIOError:
                break
            if not chunk:
                if got:
                    break
                return False
            got += len(chunk)
            self.feed(chunk)
        return True if got else None

    def feed(self, data):
        # type: (bytes) -> None
        self.buf += data
        *lines, self.buf = self.buf.split(b"\n")
        for line in lines:
            self.line(line)
        self.forward()

    def flush_partial(self):
        # type: () -> None
        if self.buf:
            line, self.buf = self.buf, b""
            self.line(line)

    def line(self, raw):
        # type: (bytes) -> None
        try:
            ev = self.parser.feed(raw.decode("utf-8", "surrogateescape"))
            if ev is not None:
                self.rec.handle(self._first_exec(ev))
        except Exception as e:  # a parser bug must not take the app down
            self.parser.unparsed += 1
            log("cannot process trace line: %r" % (e,))
        self.rec.note_lines(self.parser.lines - self.noted_lines,
                            self.parser.unparsed - self.noted_unparsed)
        self.noted_lines = self.parser.lines
        self.noted_unparsed = self.parser.unparsed

    def end_of_stream(self):
        # type: () -> None
        """Process the last partial line; count exec calls never confirmed."""
        self.flush_partial()
        lost = self.parser.pending_execs()
        if lost:
            log("%d exec call(s) of a thread never confirmed by strace" % lost)
            self.parser.unparsed += lost
            self.rec.note_lines(0, lost)
            self.noted_unparsed = self.parser.unparsed

    def _first_exec(self, ev):
        # type: (Event) -> Event
        if (ev.kind != "exec" or ev.resolved or self.start_cwd is None
                or self.rec.first_exec_pid is not None):
            return ev
        joined = os.path.join(self.start_cwd, ev.path)
        if not os.path.exists(joined):
            return ev  # the recorder tries /proc/<pid>/cwd and counts a failure
        return Event(ev.pid, ev.kind, joined, True)

    def snapshot(self, **kwargs):
        # type: (...) -> bool
        try:
            self.rec.snapshot(**kwargs)
            return True
        except OSError as e:
            log("cannot write %s: %s" % (self.rec.out_path, e))
            return False


def _make_fifo(path):
    # type: (str) -> int
    try:
        os.unlink(path)  # stale FIFO (or anything else) from an earlier start
    except FileNotFoundError:
        pass
    os.mkfifo(path, 0o600)
    return os.open(path, os.O_RDONLY | os.O_NONBLOCK)


def run_traced(cmd, out_path, strace, source="app", snapshot_interval=15.0):
    # type: (List[str], str, List[str], str, float) -> int
    """Run ``cmd`` under ``strace``; return its exit code (signal n: 128 + n)."""
    try:
        start_cwd = os.getcwd()  # type: Optional[str]
    except OSError:
        start_cwd = None
    tracer = _Tracer(Recorder(out_path, source=source), LineParser(), start_cwd)
    fifo = out_path + ".fifo"
    handlers = {
        signal.SIGTERM: tracer.on_forward,
        signal.SIGINT: tracer.on_forward,
        signal.SIGUSR1: tracer.on_usr1,
    }
    previous = {sig: signal.signal(sig, h) for sig, h in handlers.items()}
    fd = -1
    try:
        try:
            fd = _make_fifo(fifo)
        except OSError as e:
            log("cannot create trace FIFO %s: %s" % (fifo, e))
            tracer.snapshot(complete=True, strace_exit=SPAWN_FAILED, pipe_broken=True)
            return SPAWN_FAILED
        argv = list(strace) + STRACE_OPTS + ["-o", fifo, "--"] + list(cmd)
        # "complete": false from the start: if this container is killed hard
        # before any later snapshot, the next start still sees a lost tail
        tracer.snapshot()
        try:
            tracer.strace_pid = os.posix_spawn(argv[0], argv, initial_environ(), setsigdef=_RESTORE_DEFAULT)
        except OSError as e:
            log("cannot start %s: %s" % (argv[0], e))
            tracer.snapshot(complete=True, strace_exit=SPAWN_FAILED)
            return SPAWN_FAILED
        return _trace_loop(tracer, fd, snapshot_interval)
    finally:
        for sig, h in previous.items():
            signal.signal(sig, h)
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(fifo)
        except OSError:
            pass


def _trace_loop(tracer, fd, snapshot_interval):
    # type: (_Tracer, int, float) -> int
    next_snapshot = time.monotonic() + snapshot_interval
    eof_at = None  # type: Optional[float]
    seen_data = False
    broken = False
    while True:
        tracer.reap()
        tracer.forward()
        if tracer.strace_status is not None:
            break
        # Taken before the read: the read below then has every line strace
        # wrote before the request (the FIFO holds less than one read takes).
        requested, tracer.snapshot_requested = tracer.snapshot_requested, False
        if eof_at is None:
            # Some systems (macOS) do not report a hang-up as readable: read anyway.
            select.select([fd], [], [], _TICK)
            got = tracer.read(fd)
            if got:
                seen_data = True
            elif got is False:
                if seen_data:
                    eof_at = time.monotonic()
                else:
                    # no writer has connected yet (some systems report that as EOF)
                    time.sleep(_TICK)
        else:
            if not broken and time.monotonic() - eof_at > EOF_GRACE:
                broken = True
                log("trace stream ended but strace is still running: measurement broken")
            time.sleep(_TICK)
        now = time.monotonic()
        if requested:
            tracer.snapshot(pipe_broken=broken)
        if now >= next_snapshot:
            tracer.snapshot(pipe_broken=broken)
            next_snapshot = now + snapshot_interval

    # strace is gone: everything it wrote is in the pipe
    if eof_at is None:
        while tracer.read(fd):
            pass
    tracer.end_of_stream()
    tracer.forward()
    status = tracer.strace_status
    if os.WIFSIGNALED(status):
        tracer.reap()
        if tracer.app_outlived_strace():
            broken = True
            log("strace was killed by signal %d before the app ended: measurement broken"
                % os.WTERMSIG(status))
    code = exit_code(status)
    tracer.snapshot(complete=True, strace_exit=code, pipe_broken=broken)
    return code
