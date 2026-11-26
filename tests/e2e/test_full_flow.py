"""The whole chain on a real image: the app under the starter in a restricted
container, ``inventory`` of the same image, the run directory, ``load_run``,
``judge`` and the report, and ``lib-scanner report`` on the command line."""
import csv
import json
import os
import pathlib
import subprocess
import sys

import pytest

from libscanner.verdict import VERDICTS

pytestmark = pytest.mark.e2e

SRC = pathlib.Path(__file__).resolve().parents[2] / "src"
UV = "/usr/local/bin/uv"
EXPECT_USE = {"libsqlite3-0": "geladen", "sqlparse": "geladen", "coreutils": "nie_angefasst",
              "<cargo>": "nie_angefasst", "rpm:gibtsnicht": "nicht_im_image",
              "cargo:gibtsnicht": "nicht_zuordenbar"}
CLEAN = {"unparsed": 0, "unresolved": 0, "pipe_broken": False, "lost_tail": False}


def verdicts_by_name(report):
    return verdicts_of(report["findings"])


def verdicts_of(rows):
    """{name: verdict} of report findings or bericht.csv rows."""
    out = {}
    for f in rows:
        if f["name"] == "gibtsnicht":
            key = "%s:%s" % (f["type"], f["name"])
        elif f["type"] == "cargo":
            key = "<cargo>"
        else:
            key = f["name"]
        assert key not in out, key
        out[key] = f["urteil"]
    return out


def entry(report, kind, name):
    found = [f for f in report["findings"] if f["type"] == kind and f["name"] == name]
    assert len(found) == 1, (kind, name)
    return found[0]


def first_cargo(inventory):
    return [p for p in inventory["packages"] if p["type"] == "cargo"][0]


def check_run(flow, report):
    """What only a real run shows: a clean measurement, a complete inventory."""
    run = flow.last["run"]
    assert flow.last["beobachtet"]["complete"] is True
    assert run.health == {**run.health, **CLEAN}
    inv = run.inventory
    assert inv["complete"] == {"rpm": True, "pypi": True, "cargo": False}
    assert inv["unscanned"] == [], "paths the restricted user could not scan: %s" % inv["unscanned"]
    assert "<Inventar lief nicht mit den Rechten der App>" not in inv["unreadable"]
    # the inventory ran as the same user as the app (the kit's restricted user)
    app_ident = flow.last["beobachtet"]["ident"]
    assert app_ident["uid"] == 1000 and isinstance(app_ident["groups"], list)
    assert flow.inventory()["ident"] == app_ident
    sqlite = entry(report, "rpm", "libsqlite3-0")
    assert sqlite["beleg"] and all(os.path.basename(p).startswith("libsqlite3.so")
                                   for p in sqlite["beleg"]), sqlite["beleg"]
    sqlparse = entry(report, "pypi", "sqlparse")
    assert sqlparse["beleg"] and all("/site-packages/sqlparse/" in p and p.endswith((".py", ".pyc"))
                                     for p in sqlparse["beleg"]), sqlparse["beleg"]
    cargo = first_cargo(inv)
    crate = entry(report, "cargo", cargo["name"])
    assert crate["beleg_guete"] == {"pathtrace": "hinweis", "auditable": "sicher"}[cargo["source"]]
    out = flow.last["out"]
    assert all((out / n).is_file() for n in ("bericht.json", "bericht.csv", "bericht.md"))
    md = (out / "bericht.md").read_text(encoding="utf-8")
    assert all(v in md for v in set(verdicts_by_name(report).values()))


def test_verdicts_without_uv(flow):
    report = flow("use.py", coverage=94)
    assert verdicts_by_name(report) == EXPECT_USE
    assert report["kopf"]["coverage_warnung"] is False
    assert {"art": "programm", "name": UV, "findings": 1} in report["kandidaten"]
    check_run(flow, report)


def test_running_uv_flips_cargo_to_geladen(flow):
    report = flow("use_uv.py", coverage=94)
    assert verdicts_by_name(report) == {**EXPECT_USE, "<cargo>": "geladen"}
    assert entry(report, "cargo", first_cargo(flow.inventory())["name"])["beleg"] == [UV]
    check_run(flow, report)


def test_inventory_finds_crates_in_uv(flow):
    inv = flow.inventory()
    cargo = [p for p in inv["packages"] if p["type"] == "cargo"]
    assert cargo and all(p["files"] == [UV] for p in cargo)


def test_cli_end_to_end(flow, tmp_path):
    # lib-scanner report als Unterprozess auf dem Lauf-Verzeichnis → Exit 0,
    # drei Dateien, bericht.csv hat 6 Datenzeilen
    _, run_dir = flow.measure("use.py")
    export = tmp_path / "findings.json"
    export.write_text(json.dumps(flow.export()))
    out = tmp_path / "bericht"
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(
        [str(SRC)] + ([os.environ["PYTHONPATH"]] if os.environ.get("PYTHONPATH") else [])))
    proc = subprocess.run([sys.executable, "-m", "libscanner.cli", "report", "--run", str(run_dir),
                           "--coverage", "94", "--out", str(out), "--findings", str(export)],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
                          env=env, timeout=120)
    assert proc.returncode == 0, proc.stderr
    assert sorted(os.listdir(str(out))) == ["bericht.csv", "bericht.json", "bericht.md"]
    with open(str(out / "bericht.csv"), newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 6
    assert verdicts_of(rows) == EXPECT_USE
    report = json.loads((out / "bericht.json").read_text(encoding="utf-8"))
    assert [f["urteil"] for f in report["findings"]] == sorted(
        (f["urteil"] for f in report["findings"]), key=VERDICTS.index)
    assert report["kopf"]["pods"] == ["e2e"] and report["kopf"]["image_digest"] == "sha256:e2e"
