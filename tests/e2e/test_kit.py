"""The measurement kit in a restricted container (non-root, no capabilities,
read-only root filesystem, no-new-privileges)."""
import json
import os
import subprocess

import pytest

from helpers.docker import TIMEOUT, docker, docker_exit_code, restricted_run_argv, wait_for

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
    # Two run directories: a file the host deletes from a colima bind mount
    # cannot be created again under the same name for a moment (ENOENT).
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
    argv = restricted_run_argv(app_image, tmp_path)
    argv[2:2] = ["--rm"]
    traced = subprocess.run(argv + NO_LOCALE + ["python3", "/lsrec/lsrec.py", "run", "--", "env", "-0"],
                            stdout=subprocess.PIPE, timeout=TIMEOUT, check=True).stdout
    direct = subprocess.run(argv + NO_LOCALE + ["env", "-0"],
                            stdout=subprocess.PIPE, timeout=TIMEOUT, check=True).stdout
    assert sorted(traced.split(b"\0")) == sorted(direct.split(b"\0"))
    assert b"LC_CTYPE" not in traced


def test_kit_copies_into_root_owned_volume_as_nobody(kit_image, tmp_path):
    # the init container: default CMD as uid 65534 into a root-owned 0777 emptyDir
    volume = "lsrec-e2e-%d" % os.getpid()
    restricted = ["--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only"]
    docker("volume", "create", volume)
    try:
        docker("run", "--rm", "--user", "0", "-v", "%s:/lsrec" % volume, kit_image,
               "sh", "-c", "chown 0:0 /lsrec && chmod 0777 /lsrec")
        docker("run", "--rm", "--user", "65534", *restricted, "-v", "%s:/lsrec" % volume, kit_image)
        docker("run", "--rm", "--user", "1000:1000", *restricted, "-v", "%s:/lsrec" % volume, kit_image,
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
    assert docker("run", "--rm", "--user", "1000:1000", app_image, "sh", "-c",
                  "command -v strace || echo none") == "none"
    kit_libs = docker("run", "--rm", "--user", "1000:1000", app_image, "ls", "/lsrec/lib").split()
    assert kit_libs and not [n for n in kit_libs if n.startswith(GLIBC)]
    listing = docker("run", "--rm", "--user", "1000:1000", app_image, "python3", "-c", LIST_KIT_LIBS)
    for line in listing.splitlines():
        parts = line.split()
        if len(parts) < 3 or parts[1] != "=>":
            continue
        name, path = parts[0], parts[2]
        assert path != "not", line
        if not name.startswith(GLIBC):
            assert path.startswith("/lsrec/lib/"), line
