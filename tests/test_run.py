"""run_traced, driven with a fake strace (tests/helpers/fake_strace.py).

Every starter runs in its own process: signal tests never signal pytest, and
every wait has a timeout so a bug cannot hang the suite.
"""
import json
import os
import pathlib
import signal
import subprocess
import sys
import time

import pytest

HELPERS = pathlib.Path(__file__).resolve().parent / "helpers"
FAKE = str(HELPERS / "fake_strace.py")
WORKLOAD = str(HELPERS / "workload.py")
STARTER = str(HELPERS / "run_starter.py")
TIMEOUT = 20

STRACE_OPTS = ["-f", "--seccomp-bpf", "-y", "-qq", "-s", "4096", "-e", "signal=none",
               "-e", "trace=execve,?execveat,openat,?open,?openat2"]


def app(*args):
    return [sys.executable, WORKLOAD] + [str(a) for a in args]


def fake(*switches):
    return [sys.executable, FAKE] + [str(s) for s in switches]


def wait_for(path, timeout=TIMEOUT):
    deadline = time.monotonic() + timeout
    while not os.path.exists(str(path)):
        if time.monotonic() > deadline:
            raise AssertionError("timed out waiting for %s" % path)
        time.sleep(0.02)


@pytest.fixture
def starter(tmp_path):
    procs = []

    def start(cmd, strace=None, **cfg):
        cfg.update(cmd=cmd, out=str(tmp_path / "beobachtet.json"),
                   strace=strace if strace is not None else fake())
        p = subprocess.Popen([sys.executable, STARTER, json.dumps(cfg)], cwd=str(tmp_path),
                             stdin=subprocess.DEVNULL, stderr=subprocess.PIPE)
        procs.append(p)
        return p

    yield start
    for p in procs:
        if p.poll() is None:
            p.kill()
        p.wait(timeout=TIMEOUT)
        p.stderr.close()


def finish(p):
    try:
        _, err = p.communicate(timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        p.kill()
        raise AssertionError("starter did not finish")
    return p.returncode, err.decode()


def observed(tmp_path):
    return json.loads((tmp_path / "beobachtet.json").read_text())


# -- exit codes and the final snapshot ---------------------------------------

def test_returns_exit_code_and_writes_complete_snapshot(tmp_path, starter):
    rc, _ = finish(starter(app("--exit", 7), strace=fake("--garbage")))
    assert rc == 7
    data = observed(tmp_path)
    assert data["complete"] is True
    assert data["source"] == "app"
    assert data["health"]["strace_exit"] == 7
    assert data["health"]["pipe_broken"] is False
    assert data["health"]["lines"] == 4
    assert data["health"]["unparsed"] == 1
    kinds = {(e["kind"], e["path"]) for e in data["events"]}
    assert ("exec", os.path.realpath(sys.executable)) in kinds
    assert ("open", os.path.realpath(FAKE)) in kinds


def test_command_killed_by_signal_gives_128_plus_n(tmp_path, starter):
    # strace mirrors the app's fatal signal: the trace is complete, not broken
    rc, _ = finish(starter(app("--kill-self", int(signal.SIGKILL))))
    assert rc == 128 + signal.SIGKILL
    data = observed(tmp_path)
    assert data["complete"] is True
    assert data["health"]["strace_exit"] == 128 + signal.SIGKILL
    assert data["health"]["pipe_broken"] is False


def test_strace_command_line_is_exact(tmp_path, starter):
    argv_out = tmp_path / "argv.json"
    cmd = app("--exit", 0)
    rc, _ = finish(starter(cmd, strace=fake("--argv-out", argv_out)))
    assert rc == 0
    out = str(tmp_path / "beobachtet.json")
    assert json.loads(argv_out.read_text()) == STRACE_OPTS + ["-o", out + ".fifo", "--"] + cmd


def test_call_unfinished_at_end_of_stream_is_not_unparsed(tmp_path, starter):
    rc, _ = finish(starter(app(), strace=fake("--unfinished")))
    assert rc == 0
    health = observed(tmp_path)["health"]
    assert health["lines"] == 4 and health["unparsed"] == 0 and health["pipe_broken"] is False


def test_fifo_is_named_after_output_replaces_stale_one_and_is_removed(tmp_path, starter):
    fifo = tmp_path / "beobachtet.json.fifo"
    fifo.write_text("stale regular file from an earlier container start")
    rc, _ = finish(starter(app()))
    assert rc == 0
    assert observed(tmp_path)["health"]["lines"] == 3
    assert not fifo.exists()


# -- signals -----------------------------------------------------------------

def test_sigterm_reaches_app_not_strace(tmp_path, starter):
    ready, app_term, strace_term = tmp_path / "ready", tmp_path / "app-term", tmp_path / "strace-term"
    p = starter(app("--ready", ready, "--on-term", app_term, "--until", tmp_path / "never"),
                strace=fake("--term-marker", strace_term))
    wait_for(ready)
    time.sleep(0.3)  # the exec line has been read by now
    p.send_signal(signal.SIGTERM)
    rc, _ = finish(p)
    assert rc == 0
    assert app_term.exists()
    assert not strace_term.exists()
    data = observed(tmp_path)
    assert data["complete"] is True and data["health"]["pipe_broken"] is False


def test_sigint_is_forwarded_too(tmp_path, starter):
    ready = tmp_path / "ready"
    p = starter(app("--ready", ready, "--until", tmp_path / "never"))
    wait_for(ready)
    time.sleep(0.3)
    p.send_signal(signal.SIGINT)
    rc, _ = finish(p)
    # the app has no SIGINT handler: it dies of the forwarded signal
    assert rc == 128 + signal.SIGINT
    data = observed(tmp_path)
    assert data["complete"] is True and data["health"]["pipe_broken"] is False


def test_unhandled_sigterm_kills_app_without_breaking_measurement(tmp_path, starter):
    ready = tmp_path / "ready"
    p = starter(app("--ready", ready, "--until", tmp_path / "never"))
    wait_for(ready)
    time.sleep(0.3)
    p.send_signal(signal.SIGTERM)
    rc, _ = finish(p)
    assert rc == 128 + signal.SIGTERM
    data = observed(tmp_path)
    assert data["complete"] is True
    assert data["health"]["strace_exit"] == 128 + signal.SIGTERM
    assert data["health"]["pipe_broken"] is False


def test_signal_before_first_exec_is_forwarded_once_pid_is_known(tmp_path, starter):
    ready, app_term = tmp_path / "ready", tmp_path / "app-term"
    p = starter(app("--ready", ready, "--on-term", app_term, "--until", tmp_path / "never"),
                strace=fake("--delay-exec", 1.5))
    wait_for(ready)
    p.send_signal(signal.SIGTERM)  # exec line is written 1.5 s after the app started
    time.sleep(0.5)
    assert not app_term.exists()
    rc, _ = finish(p)
    assert rc == 0
    assert app_term.exists()
    assert observed(tmp_path)["complete"] is True


def test_sigusr1_snapshots_immediately(tmp_path, starter):
    ready, stop = tmp_path / "ready", tmp_path / "stop"
    p = starter(app("--ready", ready, "--until", stop, "--exit", 2), interval=1000)
    out = tmp_path / "beobachtet.json"
    wait_for(ready)
    time.sleep(0.3)
    before = os.stat(str(out)).st_ino  # the snapshot written at the start
    p.send_signal(signal.SIGUSR1)
    deadline = time.monotonic() + 5
    while os.stat(str(out)).st_ino == before:
        assert time.monotonic() < deadline, "no snapshot after SIGUSR1"
        time.sleep(0.02)
    data = observed(tmp_path)
    assert data["complete"] is False
    assert any(e["kind"] == "exec" for e in data["events"])
    assert p.poll() is None
    stop.touch()
    rc, _ = finish(p)
    assert rc == 2 and observed(tmp_path)["complete"] is True


def test_run_is_marked_started_before_the_first_periodic_snapshot(tmp_path, starter):
    # a container killed hard before the first periodic snapshot must leave a
    # trace: the next start sees "complete": false and sets lost_tail
    ready, stop = tmp_path / "ready", tmp_path / "stop"
    p = starter(app("--ready", ready, "--until", stop), interval=1000)
    wait_for(ready)
    data = observed(tmp_path)
    assert data["complete"] is False and data["restarts"] == 0
    p.kill()
    p.wait(timeout=TIMEOUT)
    stop.touch()
    rc, _ = finish(starter(app()))
    assert rc == 0
    data = observed(tmp_path)
    assert data["restarts"] == 1 and data["health"]["lost_tail"] is True


def test_snapshot_request_takes_pending_trace_lines_first(tmp_path):
    # collect relies on it: what strace wrote before the request is in the snapshot
    from libscanner.pod import run
    from libscanner.pod.recorder import Recorder
    from libscanner.pod.straceparse import LineParser

    target = tmp_path / "ziel.txt"
    target.write_text("x")
    out = tmp_path / "beobachtet.json"
    tracer = run._Tracer(Recorder(str(out)), LineParser())
    r, w = os.pipe()
    os.set_blocking(r, False)
    os.write(w, ('7 openat(AT_FDCWD, "%s", O_RDONLY) = 3<%s>\n' % (target, target)).encode())
    tracer.snapshot_requested = True
    snapshots = []
    real_snapshot = tracer.snapshot

    def snapshot(**kwargs):
        real_snapshot(**kwargs)
        snapshots.append(json.loads(out.read_text()))

    def reap():  # strace "ends" on the second loop iteration
        if snapshots:
            tracer.strace_status = 0

    tracer.snapshot, tracer.reap = snapshot, reap
    try:
        run._trace_loop(tracer, r, snapshot_interval=1000)
    finally:
        os.close(r)
        os.close(w)
    assert snapshots[0]["complete"] is False
    assert os.path.realpath(str(target)) in {e["path"] for e in snapshots[0]["events"]}


def _loop_over(tmp_path, data):
    """Run _trace_loop over ``data`` (strace ends on the second iteration)."""
    from libscanner.pod import run
    from libscanner.pod.recorder import Recorder
    from libscanner.pod.straceparse import LineParser

    out = tmp_path / "beobachtet.json"
    tracer = run._Tracer(Recorder(str(out)), LineParser())
    r, w = os.pipe()
    os.set_blocking(r, False)
    os.write(w, data)
    rounds = []

    def reap():
        rounds.append(1)
        if len(rounds) > 1:
            tracer.strace_status = 0

    tracer.reap = reap
    try:
        run._trace_loop(tracer, r, snapshot_interval=1000)
    finally:
        os.close(r)
        os.close(w)
    return json.loads(out.read_text())


def test_exec_never_confirmed_counts_as_unparsed_at_end_of_stream(tmp_path):
    # "<pid changed ...>" without the following "superseded": a program ran,
    # but which one is not certain
    data = _loop_over(tmp_path, b'15 execve("/usr/bin/true", ["true"], 0x7 /* 1 var */ '
                                b'<pid changed to 14 ...>\n')
    assert data["complete"] is True and data["health"]["unparsed"] == 1


def test_call_that_never_returned_is_not_unparsed_at_end_of_stream(tmp_path):
    data = _loop_over(tmp_path, b'16 openat(AT_FDCWD, "/etc/hosts", O_RDONLY <unfinished ...>\n')
    assert data["complete"] is True and data["health"]["unparsed"] == 0


def test_periodic_snapshots(tmp_path, starter):
    ready, stop = tmp_path / "ready", tmp_path / "stop"
    out = tmp_path / "beobachtet.json"
    p = starter(app("--ready", ready, "--until", stop), interval=0.1)
    wait_for(out)
    first = os.stat(str(out)).st_ino
    deadline = time.monotonic() + 5
    while os.stat(str(out)).st_ino == first:
        assert time.monotonic() < deadline, "no second periodic snapshot"
        time.sleep(0.02)
    assert observed(tmp_path)["complete"] is False
    stop.touch()
    rc, _ = finish(p)
    assert rc == 0 and observed(tmp_path)["complete"] is True


# -- broken stream -----------------------------------------------------------

def test_fifo_closed_while_strace_runs_is_pipe_broken(tmp_path, starter):
    rc, err = finish(starter(app("--sleep", 1.5), strace=fake("--close-early"), eof_grace=0.3))
    assert rc == 0
    data = observed(tmp_path)
    assert data["complete"] is True
    assert data["health"]["pipe_broken"] is True
    assert data["health"]["strace_exit"] == 0
    assert "lsrec:" in err


def test_strace_killed_while_app_runs_is_pipe_broken(tmp_path, starter):
    # strace dies first, the app runs on unobserved (it is an orphan for 3 s)
    rc, err = finish(starter(app("--sleep", 3), strace=fake("--kill-self")))
    assert rc == 128 + signal.SIGKILL
    data = observed(tmp_path)
    assert data["health"]["pipe_broken"] is True
    assert data["health"]["strace_exit"] == 128 + signal.SIGKILL
    assert "lsrec:" in err


def test_strace_killed_before_any_exec_is_pipe_broken(tmp_path, starter):
    rc, _ = finish(starter(app("--sleep", 3), strace=fake("--kill-self-early")))
    assert rc == 128 + signal.SIGKILL
    data = observed(tmp_path)
    assert data["health"]["pipe_broken"] is True
    assert data["events"] == []


# -- strace cannot start -----------------------------------------------------

def test_strace_binary_missing(tmp_path, starter):
    ready = tmp_path / "ready"
    rc, err = finish(starter(app("--ready", ready), strace=[str(tmp_path / "no-such-strace")]))
    assert rc == 127
    assert not ready.exists()
    data = observed(tmp_path)
    assert data["health"]["strace_exit"] == 127 and data["events"] == []
    assert "lsrec:" in err


def test_strace_refused_exits_nonzero_without_running_command(tmp_path, starter):
    ready = tmp_path / "ready"
    rc, _ = finish(starter(app("--ready", ready), strace=fake("--fail")))
    assert rc == 1
    assert not ready.exists()
    data = observed(tmp_path)
    assert data["complete"] is True
    assert data["health"]["strace_exit"] == 1 and data["events"] == []


# -- snapshots must not hurt the app ----------------------------------------

def test_failing_periodic_snapshot_does_not_stop_the_run(tmp_path, starter):
    done = tmp_path / "done"
    rc, err = finish(starter(app("--sleep", 1.0, "--ready", done, "--exit", 5),
                             interval=0.05, fail_snapshots=3))
    assert rc == 5
    assert done.exists()
    assert err.count("lsrec:") >= 3
    assert all(line.startswith("lsrec:") for line in err.splitlines())
    assert observed(tmp_path)["complete"] is True


def test_failing_final_snapshot_still_returns_exit_code(tmp_path, starter):
    rc, err = finish(starter(app("--exit", 5), fail_snapshots=1000))
    assert rc == 5
    assert "lsrec:" in err
    assert not (tmp_path / "beobachtet.json").exists()


# -- process 1 duties --------------------------------------------------------

def _zombie_or_alive(pid):
    out = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], stdout=subprocess.PIPE,
                         universal_newlines=True, timeout=TIMEOUT).stdout.strip()
    return out


def test_orphans_are_reaped_without_losing_strace_status(tmp_path, starter):
    ready, stop, pidfile = tmp_path / "ready", tmp_path / "stop", tmp_path / "zombie.pid"
    p = starter(app("--ready", ready, "--until", stop, "--exit", 3), zombie_pidfile=str(pidfile))
    wait_for(ready)
    wait_for(pidfile)
    pid = int(pidfile.read_text())
    deadline = time.monotonic() + 5
    while _zombie_or_alive(pid):
        assert time.monotonic() < deadline, "child %d not reaped: %s" % (pid, _zombie_or_alive(pid))
        time.sleep(0.05)
    assert p.poll() is None
    stop.touch()
    rc, _ = finish(p)
    assert rc == 3
    assert observed(tmp_path)["health"]["strace_exit"] == 3


def test_command_sees_same_environment_cwd_and_fds(tmp_path):
    r, w = os.pipe()  # an inherited extra descriptor
    try:
        direct, traced = tmp_path / "direct.json", tmp_path / "traced.json"
        env = dict(os.environ, LSREC_TEST_MARKER="x y")
        subprocess.run(app("--dump", direct), cwd=str(tmp_path), env=env, pass_fds=(w,),
                       stdin=subprocess.DEVNULL, timeout=TIMEOUT, check=True)
        cfg = {"cmd": app("--dump", traced), "out": str(tmp_path / "beobachtet.json"), "strace": fake()}
        p = subprocess.run([sys.executable, STARTER, json.dumps(cfg)], cwd=str(tmp_path), env=env,
                           pass_fds=(w,), stdin=subprocess.DEVNULL, timeout=TIMEOUT)
        assert p.returncode == 0
    finally:
        os.close(r)
        os.close(w)
    a = json.loads(direct.read_text())
    b = json.loads(traced.read_text())
    assert b["env"] == a["env"]
    assert b["cwd"] == a["cwd"]
    assert b["fds"] == a["fds"]
    assert w in b["fds"]


# -- the app gets the environment the starter was started with ---------------

def test_initial_environ_reads_nul_separated_entries(tmp_path):
    from libscanner.pod.run import initial_environ
    f = tmp_path / "environ"
    f.write_bytes(b"A=1\0B=x=y\0EMPTY=\0no-equals-sign\0=nokey\0P=\xff\xfe\0")
    assert initial_environ(str(f)) == {b"A": b"1", b"B": b"x=y", b"EMPTY": b"",
                                       b"P": b"\xff\xfe"}


def test_initial_environ_falls_back_to_os_environ(tmp_path):
    from libscanner.pod.run import initial_environ
    assert initial_environ(str(tmp_path / "missing")) == dict(os.environb)


ENV_CASES = [
    pytest.param({"LSREC_TEST_MARKER": "x y"}, id="inherited"),
    # no locale at all: CPython coerces its own environ (LC_CTYPE=C.UTF-8),
    # the app must not see that; needs /proc/self/environ to be readable
    pytest.param({}, id="empty", marks=pytest.mark.skipif(
        not os.path.exists("/proc/self/environ"), reason="needs /proc/self/environ (Linux)")),
]


@pytest.mark.parametrize("extra", ENV_CASES)
def test_non_python_command_sees_unchanged_environment(tmp_path, extra):
    env_bin = subprocess.run(["sh", "-c", "command -v env"], stdout=subprocess.PIPE,
                             universal_newlines=True, check=True, timeout=TIMEOUT).stdout.strip()
    base = dict(os.environ, **extra) if extra else {}
    cmd = [env_bin, "-0"]
    direct = subprocess.run(cmd, env=base, cwd=str(tmp_path), stdout=subprocess.PIPE,
                            stdin=subprocess.DEVNULL, timeout=TIMEOUT, check=True).stdout
    cfg = {"cmd": cmd, "out": str(tmp_path / "beobachtet.json"), "strace": fake()}
    traced = subprocess.run([sys.executable, STARTER, json.dumps(cfg)], env=base, cwd=str(tmp_path),
                            stdout=subprocess.PIPE, stdin=subprocess.DEVNULL, timeout=TIMEOUT)
    assert traced.returncode == 0
    assert sorted(traced.stdout.split(b"\0")) == sorted(direct.split(b"\0"))
    if not extra:
        assert b"LC_CTYPE" not in traced.stdout


# -- a relative first command is resolved against the starter's directory ----

def test_relative_first_command_resolved_after_chdir(tmp_path, starter):
    script = tmp_path / "start.sh"
    script.write_text("#!/bin/sh\ncd /\nsleep 1\n")
    script.chmod(0o755)
    # the exec line is written after the app has left its start directory
    rc, _ = finish(starter(["./start.sh"], strace=fake("--relative-exec", "--delay-exec", 0.5)))
    assert rc == 0
    data = observed(tmp_path)
    assert data["health"]["unresolved"] == 0
    kinds = {(e["kind"], e["path"]) for e in data["events"]}
    assert ("exec", os.path.realpath(str(script))) in kinds
