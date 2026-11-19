"""The measurement kit in a restricted container (non-root, no capabilities,
read-only root filesystem, no-new-privileges)."""
import json
import subprocess

import pytest

from helpers.docker import TIMEOUT, docker, docker_exit_code, restricted_run_argv, wait_for

pytestmark = pytest.mark.e2e

DUMP_ENV = ("import json, os; json.dump({'env': dict(os.environ), 'cwd': os.getcwd(), "
            "'fds': sorted(os.listdir('/proc/self/fd'))}, open('/lsrec/run/env.json', 'w'))")


def test_records_exec_and_libs(app_image, run_in_kit, tmp_path):
    rc = run_in_kit(app_image, ["run", "--", "python3", "-c", "import sqlite3"], tmp_path)
    data = json.loads((tmp_path / "beobachtet.json").read_text())
    assert rc == 0 and data["complete"] is True
    assert data["health"] == {**data["health"], "unparsed": 0, "unresolved": 0, "pipe_broken": False, "strace_exit": 0}
    paths = {e["path"] for e in data["events"]}
    assert any(p.endswith("libsqlite3.so.0") for p in paths)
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


def test_app_environment_is_untouched(app_image, run_in_kit, tmp_path):
    # Befehl schreibt os.environ und sorted(os.listdir('/proc/self/fd')) nach /lsrec/run/env.json,
    # einmal mit "run --", einmal direkt ohne lsrec gestartet → Umgebung, Arbeitsverzeichnis und fd-Liste identisch
    assert run_in_kit(app_image, ["run", "--", "python3", "-c", DUMP_ENV], tmp_path) == 0
    traced = json.loads((tmp_path / "env.json").read_text())
    (tmp_path / "env.json").unlink()
    argv = restricted_run_argv(app_image, tmp_path)
    argv[2:2] = ["--rm"]
    subprocess.run(argv + ["python3", "-c", DUMP_ENV], timeout=TIMEOUT, check=True)
    direct = json.loads((tmp_path / "env.json").read_text())
    for run in (traced, direct):
        run["env"].pop("HOSTNAME", None)  # docker sets it to the (different) container id
    assert traced == direct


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
