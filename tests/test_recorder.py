import json
import os

import pytest

from libscanner.pod.recorder import Recorder
from libscanner.pod.straceparse import Event


@pytest.fixture
def proc(tmp_path):
    p = tmp_path / "proc"
    p.mkdir()
    return p


@pytest.fixture
def rec(tmp_path, proc):
    return Recorder(str(tmp_path / "beobachtet.json"), proc_root=str(proc), now=lambda: 1763546400.0)


def load(rec):
    with open(rec.out_path) as f:
        return json.load(f)


def entries(data):
    return {(e["path"], e["kind"]): e for e in data["events"]}


def test_dedup_counts_and_keeps_first(tmp_path, rec):
    t = [1763546400.0]
    rec._now = lambda: t[0]
    rec.handle(Event(1, "open", "/a/libz.so.1", True))
    t[0] += 60
    rec.handle(Event(1, "open", "/a/libz.so.1", True))
    rec.snapshot()
    data = load(rec)
    assert len(data["events"]) == 1
    e = data["events"][0]
    assert e["count"] == 2
    assert e["first"] == "2025-11-19T10:00:00Z"
    assert e["source"] == "app"
    assert data["schema"] == 1


def test_snapshot_is_atomic_and_valid_json(tmp_path, rec):
    rec.handle(Event(1, "open", "/a/x", True))
    rec.snapshot()
    assert os.path.exists(rec.out_path)
    json.load(open(rec.out_path))
    assert [n for n in os.listdir(str(tmp_path)) if n.endswith(".tmp")] == []


def test_relative_exec_resolved_via_proc_cwd(tmp_path, rec, proc):
    app = tmp_path / "app"
    app.mkdir()
    (app / "start.sh").write_text("echo hi\n")
    (proc / "7").mkdir()
    os.symlink(str(app), str(proc / "7" / "cwd"))
    rec.handle(Event(7, "exec", "./start.sh", False))
    rec.snapshot()
    data = load(rec)
    assert (os.path.realpath(str(app / "start.sh")), "exec") in entries(data)
    assert data["health"]["unresolved"] == 0


def test_relative_path_without_proc_is_unresolved(tmp_path, rec):
    rec.handle(Event(99, "open", "rel.txt", False))
    rec.snapshot()
    data = load(rec)
    assert data["events"] == []
    assert data["health"]["unresolved"] == 1


def test_relative_path_to_missing_file_is_unresolved(tmp_path, rec, proc):
    (proc / "5").mkdir()
    os.symlink(str(tmp_path), str(proc / "5" / "cwd"))
    rec.handle(Event(5, "open", "nope.txt", False))
    rec.snapshot()
    data = load(rec)
    assert data["events"] == []
    assert data["health"]["unresolved"] == 1


def test_absolute_missing_path_still_recorded(tmp_path, rec):
    rec.handle(Event(1, "open", "/gone/away.txt", True))
    rec.snapshot()
    assert ("/gone/away.txt", "open") in entries(load(rec))


def test_shebang_interpreter_counts_as_exec(tmp_path, rec):
    (tmp_path / "bin").mkdir()
    mysh = tmp_path / "bin" / "mysh"
    mysh.write_bytes(b"\x7fELF")
    script = tmp_path / "start.sh"
    script.write_text("#!%s -e\necho hi\n" % mysh)
    rec.handle(Event(1, "exec", str(script), True))
    rec.snapshot()
    got = entries(load(rec))
    assert (os.path.realpath(str(script)), "exec") in got
    assert (os.path.realpath(str(mysh)), "exec") in got
    assert len(got) == 2


def test_shebang_not_applied_to_open(tmp_path, rec):
    script = tmp_path / "s.sh"
    script.write_text("#!/bin/sh\n")
    rec.handle(Event(1, "open", str(script), True))
    rec.snapshot()
    assert list(entries(load(rec))) == [(os.path.realpath(str(script)), "open")]


def test_shebang_chain_and_loop_guard(tmp_path, rec):
    binary = tmp_path / "binary"
    binary.write_bytes(b"\x7fELF")
    s2 = tmp_path / "s2"
    s2.write_text("#!%s\n" % binary)
    s1 = tmp_path / "s1"
    s1.write_text("#!%s\n" % s2)
    rec.handle(Event(1, "exec", str(s1), True))
    loop = tmp_path / "loop"
    loop.write_text("#!%s\n" % loop)
    rec.handle(Event(1, "exec", str(loop), True))
    rec.snapshot()
    got = entries(load(rec))
    for p in (s1, s2, binary, loop):
        assert (os.path.realpath(str(p)), "exec") in got
    assert len(got) == 4


def test_directory_is_skipped(tmp_path, rec):
    d = tmp_path / "somedir"
    d.mkdir()
    rec.handle(Event(1, "open", str(d), True))
    rec.snapshot()
    assert load(rec)["events"] == []


def test_by_is_exe_of_pid(tmp_path, rec, proc):
    (proc / "7").mkdir()
    os.symlink("/usr/bin/python3.13", str(proc / "7" / "exe"))
    rec.handle(Event(7, "open", "/a/one", True))
    rec.handle(Event(8, "open", "/a/two", True))
    rec.snapshot()
    got = entries(load(rec))
    assert got[("/a/one", "open")]["by"] == "/usr/bin/python3.13"
    assert got[("/a/two", "open")]["by"] == "?"


def test_fast_path_skips_filesystem_calls(tmp_path, rec, monkeypatch):
    rec.handle(Event(1, "open", "/a/hot", True))
    calls = []
    monkeypatch.setattr(os.path, "realpath", lambda p: calls.append(p) or p)
    monkeypatch.setattr(os.path, "isdir", lambda p: calls.append(p) or False)
    monkeypatch.setattr(os, "readlink", lambda p: calls.append(p) or "x")
    for _ in range(5):
        rec.handle(Event(1, "open", "/a/hot", True))
    assert calls == []
    monkeypatch.undo()
    rec.snapshot()
    assert entries(load(rec))[("/a/hot", "open")]["count"] == 6


def test_first_exec_pid(tmp_path, rec):
    assert rec.first_exec_pid is None
    rec.handle(Event(3, "open", "/a/x", True))
    assert rec.first_exec_pid is None
    rec.handle(Event(4, "exec", "rel", False))  # unresolvable, still the first exec
    rec.handle(Event(5, "exec", "/bin/true", True))
    assert rec.first_exec_pid == 4


def test_health_counters_and_pipe_broken_sticky(tmp_path, rec):
    rec.note_lines(10, 1)
    rec.note_lines(5, 0)
    rec.snapshot(strace_exit=0, pipe_broken=True)
    rec.snapshot(complete=True)
    data = load(rec)
    assert data["health"]["lines"] == 15
    assert data["health"]["unparsed"] == 1
    assert data["health"]["pipe_broken"] is True
    assert data["health"]["strace_exit"] is None
    assert data["complete"] is True


def test_restart_merges_existing_file(tmp_path, proc):
    out = str(tmp_path / "beobachtet.json")
    a = Recorder(out, proc_root=str(proc), now=lambda: 1763546400.0)
    a.handle(Event(1, "open", "/a/one", True))
    a.note_lines(10, 2)
    a.snapshot(complete=True, pipe_broken=True)
    b = Recorder(out, proc_root=str(proc), now=lambda: 1763550000.0)
    b.handle(Event(1, "open", "/a/two", True))
    b.handle(Event(1, "open", "/a/one", True))
    b.note_lines(3, 1)
    b.snapshot()
    data = json.load(open(out))
    got = entries(data)
    assert set(got) == {("/a/one", "open"), ("/a/two", "open")}
    assert got[("/a/one", "open")]["count"] == 2
    assert got[("/a/one", "open")]["first"] == "2025-11-19T10:00:00Z"
    assert data["restarts"] == 1
    assert data["started"] == "2025-11-19T10:00:00Z"
    assert data["complete"] is False
    assert data["health"]["lines"] == 13
    assert data["health"]["unparsed"] == 3
    assert data["health"]["pipe_broken"] is True


def test_corrupt_existing_file_marks_broken(tmp_path, proc):
    out = tmp_path / "beobachtet.json"
    out.write_text("{kaputt")
    r = Recorder(str(out), proc_root=str(proc))
    r.handle(Event(1, "open", "/a/x", True))
    r.snapshot()
    data = json.load(open(str(out)))
    assert data["health"]["pipe_broken"] is True
    assert data["restarts"] == 0
    assert len(data["events"]) == 1
    r.snapshot()
    assert json.load(open(str(out)))["health"]["pipe_broken"] is True


def test_relative_path_follows_cwd_changes(tmp_path, rec, proc):
    for name in ("a", "b"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "libx.so").write_text("x")
    (proc / "7").mkdir()
    cwd = proc / "7" / "cwd"
    os.symlink(str(tmp_path / "a"), str(cwd))
    rec.handle(Event(7, "open", "libx.so", False))
    os.remove(str(cwd))
    os.symlink(str(tmp_path / "b"), str(cwd))
    rec.handle(Event(7, "open", "libx.so", False))
    rec.handle(Event(7, "open", "libx.so", False))
    rec.snapshot()
    got = entries(load(rec))
    assert got[(os.path.realpath(str(tmp_path / "a" / "libx.so")), "open")]["count"] == 1
    assert got[(os.path.realpath(str(tmp_path / "b" / "libx.so")), "open")]["count"] == 2


# -- lost tail: the previous container start ended without a final snapshot --

def _predecessor(out, proc, complete):
    a = Recorder(out, proc_root=str(proc), now=lambda: 1763546400.0)
    a.handle(Event(1, "open", "/a/one", True))
    a.snapshot(complete=complete)


def test_incomplete_predecessor_sets_lost_tail(tmp_path, proc):
    out = str(tmp_path / "beobachtet.json")
    _predecessor(out, proc, complete=False)
    b = Recorder(out, proc_root=str(proc))
    b.snapshot(complete=True)
    data = json.load(open(out))
    assert data["health"]["lost_tail"] is True
    assert data["restarts"] == 1


def test_complete_predecessor_does_not_set_lost_tail(tmp_path, proc):
    out = str(tmp_path / "beobachtet.json")
    _predecessor(out, proc, complete=True)
    b = Recorder(out, proc_root=str(proc))
    b.snapshot()
    assert json.load(open(out))["health"]["lost_tail"] is False


def test_fresh_recorder_has_no_lost_tail(tmp_path, rec):
    rec.snapshot()
    assert load(rec)["health"]["lost_tail"] is False


def test_lost_tail_survives_further_restarts(tmp_path, proc):
    out = str(tmp_path / "beobachtet.json")
    _predecessor(out, proc, complete=False)
    b = Recorder(out, proc_root=str(proc))
    b.snapshot(complete=True)  # this start ended cleanly ...
    c = Recorder(out, proc_root=str(proc))
    c.snapshot(complete=True)  # ... but the tail of the first one is still missing
    data = json.load(open(out))
    assert data["health"]["lost_tail"] is True
    assert data["restarts"] == 2


# -- /proc/self is the traced process, not the recorder ----------------------

@pytest.mark.parametrize("prefix", ["/proc/self/", "/proc/thread-self/"])
def test_proc_self_is_resolved_for_the_traced_pid(tmp_path, rec, proc, prefix):
    binary = tmp_path / "bin" / "app"
    binary.parent.mkdir()
    binary.write_bytes(b"\x7fELF")
    (proc / "7").mkdir()
    os.symlink(str(binary), str(proc / "7" / "exe"))
    rec.handle(Event(7, "exec", prefix + "exe", True))
    rec.snapshot()
    got = entries(load(rec))
    assert list(got) == [(os.path.realpath(str(binary)), "exec")]


def test_proc_self_is_not_cached_across_pids(tmp_path, rec, proc):
    for pid, name in ((7, "a"), (8, "b")):
        target = tmp_path / name
        target.write_bytes(b"\x7fELF")
        (proc / str(pid)).mkdir()
        os.symlink(str(target), str(proc / str(pid) / "exe"))
        rec.handle(Event(pid, "exec", "/proc/self/exe", True))
    rec.snapshot()
    got = entries(load(rec))
    assert set(got) == {(os.path.realpath(str(tmp_path / n)), "exec") for n in "ab"}


# -- pseudo file systems are not recorded --------------------------------------

@pytest.mark.parametrize("path", ["/proc/1/stat", "/sys/kernel/mm/transparent_hugepage/enabled",
                                  "/dev/null", "/proc", "/dev"])
def test_open_under_proc_sys_dev_is_skipped(tmp_path, rec, path):
    for _ in range(3):
        rec.handle(Event(1, "open", path, True))
    rec.snapshot()
    data = load(rec)
    assert data["events"] == [] and data["health"]["unresolved"] == 0
    assert rec._cache == {}


def test_open_resolving_into_proc_is_skipped_but_exec_is_kept(tmp_path, rec, monkeypatch):
    real = os.path.realpath
    monkeypatch.setattr(os.path, "realpath",
                        lambda p: "/proc/42/fd/pipe:[1]" if p == "/x/link" else real(p))
    rec.handle(Event(1, "open", "/x/link", True))
    rec.handle(Event(1, "exec", "/dev/fake-exec", True))
    monkeypatch.undo()
    rec.snapshot()
    assert list(entries(load(rec))) == [("/dev/fake-exec", "exec")]


def test_similar_prefixes_are_not_skipped(tmp_path, rec):
    rec.handle(Event(1, "open", "/procfoo/x", True))
    rec.handle(Event(1, "open", "/device/y", True))
    rec.snapshot()
    assert set(entries(load(rec))) == {("/procfoo/x", "open"), ("/device/y", "open")}


# -- relative shebang interpreter ----------------------------------------------

def test_relative_shebang_interpreter_resolved_against_cwd(tmp_path, rec, proc):
    work = tmp_path / "work"
    (work / "bin").mkdir(parents=True)
    (work / "bin" / "sh").write_bytes(b"\x7fELF")
    script = tmp_path / "run.sh"
    script.write_text("#!bin/sh\necho hi\n")
    (proc / "7").mkdir()
    os.symlink(str(work), str(proc / "7" / "cwd"))
    rec.handle(Event(7, "exec", str(script), True))
    rec.snapshot()
    data = load(rec)
    assert set(entries(data)) == {(os.path.realpath(str(script)), "exec"),
                                  (os.path.realpath(str(work / "bin" / "sh")), "exec")}
    assert data["health"]["unresolved"] == 0


def test_unresolvable_relative_shebang_counts_unresolved(tmp_path, rec):
    script = tmp_path / "run.sh"
    script.write_text("#!bin/sh\n")
    rec.handle(Event(99, "exec", str(script), True))  # no /proc entry for 99
    rec.snapshot()
    data = load(rec)
    assert list(entries(data)) == [(os.path.realpath(str(script)), "exec")]
    assert data["health"]["unresolved"] == 1


def test_snapshot_carries_ident(tmp_path, proc):
    ident = {"uid": 1000, "gid": 1001, "groups": [5, 1001]}
    r = Recorder(str(tmp_path / "beobachtet.json"), proc_root=str(proc), ident=ident)
    r.snapshot()
    assert load(r)["ident"] == ident


def test_default_ident_is_the_real_one(tmp_path, proc):
    r = Recorder(str(tmp_path / "beobachtet.json"), proc_root=str(proc))
    r.snapshot()
    assert load(r)["ident"] == {"uid": os.getuid(), "gid": os.getgid(),
                                "groups": sorted(os.getgroups())}


def test_restarted_recorder_writes_its_own_ident(tmp_path, proc):
    path = str(tmp_path / "beobachtet.json")
    Recorder(path, proc_root=str(proc), ident={"uid": 1, "gid": 1, "groups": [1]}).snapshot()
    second = {"uid": 2, "gid": 2, "groups": [2, 3]}
    r = Recorder(path, proc_root=str(proc), ident=second)
    r.snapshot()
    assert load(r)["ident"] == second
