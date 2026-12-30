"""The measurement kit in a restricted container (non-root, no capabilities,
read-only root filesystem, no-new-privileges)."""
import json
import os
import subprocess
import uuid

import pytest

from helpers.docker import TIMEOUT, docker, docker_exit_code, docker_run, restricted_run_argv, wait_for

pytestmark = pytest.mark.e2e

# Non-Python dump: a Python dumper would coerce its own environment (PEP 538)
# and hide exactly the change these tests look for.
DUMP_ENV = ("env -0 > /lsrec/run/env.bin; pwd > /lsrec/run/cwd.txt; "
            "ls /proc/$$/fd > /lsrec/run/fds.txt")
NO_LOCALE = ["env", "-i", "PATH=/usr/local/bin:/usr/bin:/bin"]


def test_records_exec_and_libs(app_image, run_in_kit, tmp_path):
    rc = run_in_kit(app_image, ["run", "--", "python3", "-c", "import sqlite3"], tmp_path)
    data = json.loads((tmp_path / "beobachtet.json").read_text())
    assert rc == 0 and data["complete"] is True
    assert data["health"] == {**data["health"], "unparsed": 0, "unresolved": 0, "pipe_broken": False, "strace_exit": 0}
    paths = {e["path"] for e in data["events"]}
    # paths are realpath'd: the real file behind the soname link libsqlite3.so.0
    # (libsqlite3.so.3.53.2 in the BCI image), so only the prefix is stable
    assert any(os.path.basename(p).startswith("libsqlite3.so") for p in paths)
    assert any(e["kind"] == "exec" and "python3" in e["path"] for e in data["events"])


def test_exit_code_is_passed_through(app_image, run_in_kit, tmp_path):
    assert run_in_kit(app_image, ["run", "--", "python3", "-c", "raise SystemExit(7)"], tmp_path) == 7


def test_sigterm_reaches_app_and_run_completes(app_image, run_in_kit, tmp_path):
    # workloads/term.py: fängt SIGTERM, schreibt /lsrec/run/sauber.txt, endet mit 0
    cid = run_in_kit(app_image, ["run", "--", "python3", "/app/term.py"], tmp_path, detach=True)
    wait_for(tmp_path / "bereit.txt")
    docker("stop", "-t", "20", cid)
    assert (tmp_path / "sauber.txt").exists()
    assert json.loads((tmp_path / "beobachtet.json").read_text())["complete"] is True
    assert docker_exit_code(cid) == 0


def _dump(run_dir):
    env = dict(e.split(b"=", 1) for e in (run_dir / "env.bin").read_bytes().split(b"\0") if b"=" in e)
    env.pop(b"HOSTNAME", None)  # docker sets it to the (different) container id
    return {"env": env, "cwd": (run_dir / "cwd.txt").read_text(), "fds": (run_dir / "fds.txt").read_text()}


def test_app_environment_is_untouched(app_image, run_in_kit, tmp_path):
    # Befehl schreibt Umgebung, Arbeitsverzeichnis und fd-Liste nach /lsrec/run/,
    # einmal mit "run --", einmal direkt ohne lsrec gestartet → identisch.
    # Two run directories: a file the host deletes from a bind mount from the
    # host may not be creatable again under the same name for a moment (ENOENT).
    traced_dir, direct_dir = tmp_path / "traced", tmp_path / "direct"
    traced_dir.mkdir()
    direct_dir.mkdir()
    assert run_in_kit(app_image, ["run", "--", "sh", "-c", DUMP_ENV], traced_dir) == 0
    traced = _dump(traced_dir)
    argv = restricted_run_argv(app_image, direct_dir)
    argv[2:2] = ["--rm"]
    subprocess.run(argv + ["sh", "-c", DUMP_ENV], timeout=TIMEOUT, check=True)
    direct = _dump(direct_dir)
    assert traced == direct


def test_no_locale_variable_is_added(app_image, tmp_path):
    # Without any locale variable CPython would add LC_CTYPE=C.UTF-8 to its own
    # environment; the app must get the starter's start environment instead.
    def argv():
        a = restricted_run_argv(app_image, tmp_path)
        a[2:2] = ["--rm"]
        return a
    traced = subprocess.run(argv() + NO_LOCALE + ["python3", "/lsrec/lsrec.py", "run", "--", "env", "-0"],
                            stdout=subprocess.PIPE, timeout=TIMEOUT, check=True).stdout
    direct = subprocess.run(argv() + NO_LOCALE + ["env", "-0"],
                            stdout=subprocess.PIPE, timeout=TIMEOUT, check=True).stdout
    assert sorted(traced.split(b"\0")) == sorted(direct.split(b"\0"))
    assert b"LC_CTYPE" not in traced


def test_kit_copies_into_root_owned_volume_as_nobody(kit_image, tmp_path):
    # the init container: default CMD as uid 65534 into a root-owned 0777 emptyDir
    volume = "lib-scanner-e2e-%s" % uuid.uuid4().hex
    restricted = ["--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only"]
    docker("volume", "create", volume)
    try:
        docker_run("--user", "0", "-v", "%s:/lsrec" % volume, kit_image,
               "sh", "-c", "chown 0:0 /lsrec && chmod 0777 /lsrec")
        docker_run("--user", "65534", *restricted, "-v", "%s:/lsrec" % volume, kit_image)
        docker_run("--user", "1000:1000", *restricted, "-v", "%s:/lsrec" % volume, kit_image,
               "sh", "-c", "test -r /lsrec/lsrec.py && test -x /lsrec/bin/strace "
                           "&& test -r /lsrec/libscanner/pod/run.py")
    finally:
        subprocess.run(["docker", "volume", "rm", "-f", volume], stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=TIMEOUT)


def test_probe_marks_source_and_ignores_command_failure(app_image, run_in_kit, tmp_path):
    rc = run_in_kit(app_image, ["probe", "--out", "/lsrec/run/probe-0.json", "--", "sh", "-c", "exit 1"], tmp_path)
    data = json.loads((tmp_path / "probe-0.json").read_text())
    assert rc == 0 and data["source"] == "probe" and all(e["source"] == "probe" for e in data["events"])


def test_snapshot_reaches_the_running_recorder(app_image, run_in_kit, tmp_path):
    cid = run_in_kit(app_image, ["run", "--", "python3", "/app/term.py"], tmp_path, detach=True)
    wait_for(tmp_path / "bereit.txt")
    docker("exec", cid, "python3", "/lsrec/lsrec.py", "snapshot")
    data = json.loads((tmp_path / "beobachtet.json").read_text())
    assert data["complete"] is False and data["events"]
    docker("stop", "-t", "20", cid)
    assert docker_exit_code(cid) == 0


def test_inventory_lists_rpm_packages(app_image, run_in_kit, tmp_path):
    rc = run_in_kit(app_image, ["inventory", "--out", "/lsrec/run/inventar.json"], tmp_path)
    inv = json.loads((tmp_path / "inventar.json").read_text())
    assert rc == 0 and inv["complete"]["rpm"] is True
    sqlite = [p for p in inv["packages"] if p["type"] == "rpm" and p["name"] == "libsqlite3-0"]
    assert sqlite and sqlite[0]["files"]


# the reader of the package database against what the real rpm says
COMPARE = """
import json, shutil, sys
sys.path.insert(0, "/lsrec")
from libscanner.pod.inventory import rpm_packages
def missing(*args, **kwargs):
    raise FileNotFoundError("rpm")
with_rpm, ok1 = rpm_packages()
without, ok2 = rpm_packages(run=missing)
print(json.dumps({"rpm": shutil.which("rpm") is not None, "ok": [ok1, ok2], "count": len(with_rpm), "same": with_rpm == without}))
"""


def test_database_reader_matches_rpm(app_image):
    result = json.loads(docker_run(app_image, "python3", "-c", COMPARE))
    assert result["rpm"] is True  # with_rpm really came from the program
    assert result["ok"] == [True, True] and result["count"] > 50 and result["same"] is True


GLIBC = ("libc.so", "libm.so", "libpthread.so", "libdl.so", "librt.so", "libresolv.so",
         "libutil.so", "libanl.so", "libmvec.so", "libnsl.so.1", "libthread_db.so", "ld-linux")
# how lsrec starts strace (through the loader with --library-path), asked to
# list the libraries it would load instead of running strace
LIST_KIT_LIBS = ("import subprocess, sys; sys.path.insert(0, '/lsrec'); "
                 "from libscanner.pod.main import strace_command; "
                 "cmd = strace_command('/lsrec'); assert len(cmd) == 4, cmd; "
                 "sys.exit(subprocess.run(cmd[:3] + ['--list', cmd[3]]).returncode)")


def test_kit_is_self_contained(app_image):
    # the app image has no strace; the kit brings every library strace needs
    # except glibc's own, which come from the app image
    assert docker_run("--user", "1000:1000", app_image, "sh", "-c",
                  "command -v strace || echo none") == "none"
    kit_libs = docker_run("--user", "1000:1000", app_image, "ls", "/lsrec/lib").split()
    assert kit_libs and not [n for n in kit_libs if n.startswith(GLIBC)]
    listing = docker_run("--user", "1000:1000", app_image, "python3", "-c", LIST_KIT_LIBS)
    from_kit = 0
    for line in listing.splitlines():
        parts = line.split()
        if len(parts) < 3 or parts[1] != "=>":
            continue
        name, path = parts[0], parts[2]
        assert path != "not", line
        if not name.startswith(GLIBC):
            assert path.startswith("/lsrec/lib/"), line
            from_kit += 1
    assert from_kit > 0, listing


# -- what only a real run can show --------------------------------------------

def _observed(run_dir):
    return json.loads((run_dir / "beobachtet.json").read_text())


def test_snapshot_contains_what_the_app_did_before(app_image, run_in_kit, tmp_path):
    # collect relies on it: once "snapshot" returns, everything the app did
    # before is in beobachtet.json
    cid = run_in_kit(app_image, ["run", "--", "python3", "/app/fresh.py"], tmp_path, detach=True)
    wait_for(tmp_path / "bereit.txt")
    (tmp_path / "los.txt").write_text("los\n")
    wait_for(tmp_path / "geoeffnet.txt")
    docker("exec", cid, "python3", "/lsrec/lsrec.py", "snapshot")
    paths = {e["path"] for e in _observed(tmp_path)["events"]}
    assert "/app/frisch-ziel.txt" in paths
    docker("stop", "-t", "20", cid)
    assert docker_exit_code(cid) == 0


def test_orphan_is_reaped_and_exit_code_passed_through(app_image, run_in_kit, tmp_path):
    rc = run_in_kit(app_image, ["run", "--", "python3", "/app/orphan.py"], tmp_path)
    assert rc == 5
    assert (tmp_path / "zombies.txt").read_text() == ""
    data = _observed(tmp_path)
    assert data["complete"] is True and data["health"]["pipe_broken"] is False


def test_app_killed_by_signal_then_restart(app_image, run_in_kit, tmp_path):
    rc = run_in_kit(app_image, ["run", "--", "python3", "/app/killself.py"], tmp_path)
    data = _observed(tmp_path)
    assert rc == 137
    assert data["complete"] is True and data["restarts"] == 0
    assert data["health"]["pipe_broken"] is False and data["health"]["strace_exit"] == 137
    assert run_in_kit(app_image, ["run", "--", "true"], tmp_path) == 0
    data = _observed(tmp_path)
    assert data["restarts"] == 1 and data["health"]["lost_tail"] is False
    assert data["complete"] is True


def test_hard_killed_container_marks_lost_tail(app_image, run_in_kit, tmp_path):
    cid = run_in_kit(app_image, ["run", "--", "python3", "/app/term.py"], tmp_path, detach=True)
    wait_for(tmp_path / "bereit.txt")
    docker("kill", cid)
    docker_exit_code(cid)
    assert run_in_kit(app_image, ["run", "--", "true"], tmp_path) == 0
    data = _observed(tmp_path)
    assert data["restarts"] == 1 and data["health"]["lost_tail"] is True


def test_relative_entrypoint_that_changes_directory(app_image, run_in_kit, tmp_path):
    # ./entry.sh in /app: cd /app/sub, then exec ./tool.sh, which reads ./daten.txt
    rc = run_in_kit(app_image, ["run", "--", "./entry.sh"], tmp_path, workdir="/app")
    data = _observed(tmp_path)
    assert rc == 0 and data["health"]["unresolved"] == 0 and data["health"]["unparsed"] == 0
    execs = {e["path"] for e in data["events"] if e["kind"] == "exec"}
    assert {"/app/entry.sh", "/app/sub/tool.sh"} <= execs
    assert "/app/sub/daten.txt" in {e["path"] for e in data["events"] if e["kind"] == "open"}


def test_shebang_interpreter_is_recorded_as_exec(app_image, run_in_kit, tmp_path):
    rc = run_in_kit(app_image, ["run", "--", "/app/hello.sh"], tmp_path)
    shell = docker_run(app_image, "readlink", "-f", "/bin/sh")
    execs = {e["path"] for e in _observed(tmp_path)["events"] if e["kind"] == "exec"}
    assert rc == 0 and {"/app/hello.sh", shell} <= execs
