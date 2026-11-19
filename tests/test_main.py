"""lsrec sub-commands, kit layout and the PT_INTERP reader."""
import json
import os
import pathlib
import shutil
import subprocess
import sys
import time

import pytest

from helpers.make_elf import make_elf, make_elf_interp
from libscanner.pod import main

ROOT = pathlib.Path(__file__).resolve().parent.parent
HELPERS = ROOT / "tests" / "helpers"
WORKLOAD = str(HELPERS / "workload.py")
TIMEOUT = 20


def app(*args):
    return [sys.executable, WORKLOAD] + [str(a) for a in args]


def wait_for(path, timeout=TIMEOUT):
    deadline = time.monotonic() + timeout
    while not os.path.exists(str(path)):
        if time.monotonic() > deadline:
            raise AssertionError("timed out waiting for %s" % path)
        time.sleep(0.02)


def make_kit(base, *switches):
    """A kit as the init container leaves it, with the fake strace as bin/strace."""
    kit = base / "kit"
    (kit / "libscanner" / "pod").mkdir(parents=True)
    (kit / "bin").mkdir()
    shutil.copy(str(ROOT / "kit" / "lsrec.py"), str(kit / "lsrec.py"))
    shutil.copy(str(ROOT / "src" / "libscanner" / "__init__.py"), str(kit / "libscanner" / "__init__.py"))
    for f in (ROOT / "src" / "libscanner" / "pod").glob("*.py"):
        shutil.copy(str(f), str(kit / "libscanner" / "pod" / f.name))
    script = kit / "bin" / "strace"
    words = " ".join('"%s"' % w for w in [sys.executable, str(HELPERS / "fake_strace.py")] + list(switches))
    script.write_text('#!/bin/sh\nexec %s "$@"\n' % words)
    script.chmod(0o755)
    return kit


def lsrec(kit, *args, **kw):
    return subprocess.Popen([sys.executable, str(kit / "lsrec.py")] + [str(a) for a in args],
                            stdin=subprocess.DEVNULL, stderr=subprocess.PIPE, **kw)


def finish(p):
    try:
        _, err = p.communicate(timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        p.kill()
        p.communicate()
        raise AssertionError("lsrec did not finish")
    return p.returncode, err.decode()


# -- PT_INTERP and the strace command ----------------------------------------

@pytest.mark.parametrize("elfclass,little", [(64, True), (32, True), (64, False), (32, False)])
def test_read_interp(tmp_path, elfclass, little):
    make_elf_interp(tmp_path / "s", interp=b"/lib/ld-linux-aarch64.so.1", elfclass=elfclass, little=little)
    assert main.read_interp(str(tmp_path / "s")) == "/lib/ld-linux-aarch64.so.1"


def test_read_interp_static_binary(tmp_path):
    make_elf_interp(tmp_path / "s", interp=None)
    assert main.read_interp(str(tmp_path / "s")) is None
    make_elf(tmp_path / "noph")  # no program header table at all
    assert main.read_interp(str(tmp_path / "noph")) is None


@pytest.mark.parametrize("content", [b"", b"#!/bin/sh\n", b"\x7fELF\x02\x01\x01" + b"\x00" * 3])
def test_read_interp_rejects_non_elf_and_truncated(tmp_path, content):
    (tmp_path / "s").write_bytes(content)
    with pytest.raises(ValueError):
        main.read_interp(str(tmp_path / "s"))


def test_read_interp_rejects_interp_outside_file(tmp_path):
    make_elf_interp(tmp_path / "s", interp=b"/lib64/ld-linux-x86-64.so.2")
    data = (tmp_path / "s").read_bytes()
    (tmp_path / "s").write_bytes(data[:-10])
    with pytest.raises(ValueError):
        main.read_interp(str(tmp_path / "s"))


def test_strace_command_direct_without_libs(tmp_path):
    (tmp_path / "bin").mkdir()
    assert main.strace_command(str(tmp_path)) == [str(tmp_path / "bin" / "strace")]
    (tmp_path / "lib").mkdir()  # empty lib/ counts as absent
    assert main.strace_command(str(tmp_path)) == [str(tmp_path / "bin" / "strace")]


def test_strace_command_through_loader_with_libs(tmp_path):
    (tmp_path / "bin").mkdir()
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "libdw.so.1").write_bytes(b"x")
    make_elf_interp(tmp_path / "bin" / "strace", interp=b"/lib64/ld-linux-x86-64.so.2")
    assert main.strace_command(str(tmp_path)) == [
        "/lib64/ld-linux-x86-64.so.2", "--library-path", str(tmp_path / "lib"), str(tmp_path / "bin" / "strace")]


def test_strace_command_static_binary_with_libs_runs_directly(tmp_path):
    (tmp_path / "bin").mkdir()
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "libdw.so.1").write_bytes(b"x")
    make_elf_interp(tmp_path / "bin" / "strace", interp=None)
    assert main.strace_command(str(tmp_path)) == [str(tmp_path / "bin" / "strace")]


# -- run / snapshot ----------------------------------------------------------

def test_run_writes_pid_and_observation_and_passes_exit_code(tmp_path):
    kit = make_kit(tmp_path)
    ready, stop = tmp_path / "ready", tmp_path / "stop"
    p = lsrec(kit, "run", "--", *app("--ready", ready, "--until", stop, "--exit", 4))
    wait_for(ready)
    run_dir = kit / "run"
    assert int((run_dir / "recorder.pid").read_text()) == p.pid
    assert main.main(["snapshot"], kit_dir=str(kit)) == 0
    assert json.loads((run_dir / "beobachtet.json").read_text())["complete"] is False
    assert main.main(["snapshot"], kit_dir=str(kit)) == 0  # same second: still detected
    stop.touch()
    rc, err = finish(p)
    assert rc == 4, err
    data = json.loads((run_dir / "beobachtet.json").read_text())
    assert data["complete"] is True and data["source"] == "app"
    assert data["health"]["strace_exit"] == 4
    assert not (run_dir / "beobachtet.json.fifo").exists()


def test_snapshot_without_pid_file(tmp_path, capsys):
    assert main.main(["snapshot"], kit_dir=str(tmp_path)) == 3
    assert capsys.readouterr().err.startswith("lsrec:")


@pytest.mark.parametrize("content", ["", "kein-pid\n", "-5"])
def test_snapshot_with_unreadable_pid_file(tmp_path, capsys, content):
    (tmp_path / "run").mkdir()
    (tmp_path / "run" / "recorder.pid").write_text(content)
    assert main.main(["snapshot"], kit_dir=str(tmp_path)) == 3
    assert capsys.readouterr().err.startswith("lsrec:")


def test_snapshot_with_pid_that_does_not_exist(tmp_path, capsys):
    p = subprocess.Popen([sys.executable, "-c", "pass"])
    p.wait(timeout=TIMEOUT)
    (tmp_path / "run").mkdir()
    (tmp_path / "run" / "recorder.pid").write_text(str(p.pid))
    assert main.main(["snapshot"], kit_dir=str(tmp_path)) == 3
    assert capsys.readouterr().err.startswith("lsrec:")


def test_snapshot_times_out_when_no_new_snapshot_appears(tmp_path, capsys, monkeypatch):
    ready = tmp_path / "ready"
    code = ("import signal, time, sys; signal.signal(signal.SIGUSR1, signal.SIG_IGN); "
            "open(sys.argv[1], 'w').close(); time.sleep(30)")
    p = subprocess.Popen([sys.executable, "-c", code, str(ready)])
    try:
        wait_for(ready)
        (tmp_path / "run").mkdir()
        (tmp_path / "run" / "recorder.pid").write_text(str(p.pid))
        (tmp_path / "run" / "beobachtet.json").write_text("{}")
        monkeypatch.setattr(main, "SNAPSHOT_TIMEOUT", 0.5)
        assert main.main(["snapshot"], kit_dir=str(tmp_path)) == 3
        assert capsys.readouterr().err.startswith("lsrec:")
    finally:
        p.kill()
        p.wait(timeout=TIMEOUT)


# -- probe -------------------------------------------------------------------

def test_probe_healthy_ignores_command_exit_code(tmp_path):
    kit = make_kit(tmp_path)
    out = tmp_path / "probe-0.json"
    rc, err = finish(lsrec(kit, "probe", "--out", out, "--", *app("--exit", 1)))
    assert rc == 0, err
    data = json.loads(out.read_text())
    assert data["source"] == "probe" and data["events"]
    assert all(e["source"] == "probe" for e in data["events"])
    assert not (kit / "run" / "recorder.pid").exists()


@pytest.mark.parametrize("switches", [("--garbage",), ("--fail",), ("--kill-self",)])
def test_probe_unhealthy_exits_3(tmp_path, switches):
    kit = make_kit(tmp_path, *switches)
    out = tmp_path / "probe-0.json"
    # --sleep: with --kill-self the app must outlive the killed strace
    rc, _ = finish(lsrec(kit, "probe", "--out", out, "--", *app("--sleep", 3)))
    assert rc == 3


# -- inventory ---------------------------------------------------------------

def test_inventory_writes_file(tmp_path, monkeypatch):
    calls = []

    def fake_write(out_path):
        calls.append(out_path)
        pathlib.Path(out_path).write_text("{}")
        return {}

    monkeypatch.setattr(main, "write_inventory", fake_write)
    out = str(tmp_path / "inventar.json")
    assert main.main(["inventory", "--out", out], kit_dir=str(tmp_path)) == 0
    assert calls == [out]


def test_inventory_failure_exits_1(tmp_path, monkeypatch, capsys):
    def boom(out_path):
        raise OSError(30, "Read-only file system")

    monkeypatch.setattr(main, "write_inventory", boom)
    assert main.main(["inventory", "--out", str(tmp_path / "x.json")], kit_dir=str(tmp_path)) == 1
    assert capsys.readouterr().err.startswith("lsrec:")


# -- usage -------------------------------------------------------------------

@pytest.mark.parametrize("argv", [[], ["nope"], ["run"], ["run", "python3"], ["run", "--"],
                                  ["probe", "--", "true"], ["probe", "--out", "x", "--"],
                                  ["inventory"], ["inventory", "--out"], ["snapshot", "extra"]])
def test_usage_errors_exit_2(tmp_path, capsys, argv):
    assert main.main(argv, kit_dir=str(tmp_path)) == 2
    assert capsys.readouterr().err.startswith("lsrec:")


def test_lsrec_script_runs_main_from_its_own_directory(tmp_path):
    kit = make_kit(tmp_path)
    rc, err = finish(lsrec(kit, "nope"))
    assert rc == 2 and err.startswith("lsrec:")
