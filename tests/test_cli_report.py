import json
import os

import pytest

from libscanner.cli import main
from rundir_helpers import make_run, path_of

FIXTURE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "findings-export.json")


def _args(run, out, *extra):
    return ["report", "--run", str(run), "--coverage", "90", "--out", str(out),
            "--findings", FIXTURE] + list(extra)


def test_cli_report_writes_three_files(tmp_path):
    make_run(tmp_path / "run")
    assert main(_args(tmp_path / "run", tmp_path / "out")) == 0
    assert sorted(os.listdir(tmp_path / "out")) == ["bericht.csv", "bericht.json", "bericht.md"]
    rep = json.loads((tmp_path / "out" / "bericht.json").read_text(encoding="utf-8"))
    assert len(rep["findings"]) == 3


def test_cli_invalid_run_exits_2_and_writes_nothing(tmp_path, capsys):
    make_run(tmp_path / "run")
    os.remove(path_of(tmp_path / "run", "pods", "web-1", "beobachtet.json"))
    assert main(_args(tmp_path / "run", tmp_path / "out")) == 2
    assert not (tmp_path / "out").exists()
    assert "beobachtet.json" in capsys.readouterr().err


def test_cli_zero_findings_after_filter(tmp_path):
    make_run(tmp_path / "run")
    assert main(_args(tmp_path / "run", tmp_path / "out", "--tag", "gibtsnicht")) == 0
    rep = json.loads((tmp_path / "out" / "bericht.json").read_text(encoding="utf-8"))
    assert rep["findings"] == [] and rep["kopf"]["filter"]["ausgefiltert"] == 3


def test_cli_requires_exactly_one_findings_source(tmp_path, capsys, monkeypatch):
    make_run(tmp_path / "run")
    monkeypatch.setenv("DEFECTDOJO_TOKEN", "secret-token")
    base = ["report", "--run", str(tmp_path / "run"), "--coverage", "90", "--out", str(tmp_path / "out")]
    assert main(base) == 1
    assert main(base + ["--findings", FIXTURE, "--defectdojo-url", "http://x", "--product-id", "1"]) == 1
    assert not (tmp_path / "out").exists()
    assert "secret-token" not in capsys.readouterr().err


@pytest.mark.parametrize("extra", [["--coverage", "101"], ["--coverage", "-1"], ["--coverage", "abc"],
                                   ["--coverage", "nan"], ["--bogus"]])
def test_cli_usage_errors_exit_1(tmp_path, extra):
    make_run(tmp_path / "run")
    argv = ["report", "--run", str(tmp_path / "run"), "--out", str(tmp_path / "out"),
            "--findings", FIXTURE]
    if "--coverage" not in extra:
        argv += ["--coverage", "90"]
    assert main(argv + extra) == 1


def test_cli_missing_required_and_unknown_command_exit_1(tmp_path):
    assert main(["report", "--run", str(tmp_path)]) == 1
    assert main([]) == 1
    assert main(["bogus"]) == 1


def test_cli_defectdojo_needs_token_and_product_id(tmp_path, monkeypatch, capsys):
    make_run(tmp_path / "run")
    base = ["report", "--run", str(tmp_path / "run"), "--coverage", "90", "--out", str(tmp_path / "out"),
            "--defectdojo-url", "http://127.0.0.1:9"]
    monkeypatch.setenv("DEFECTDOJO_TOKEN", "secret-token")
    assert main(base) == 1  # no --product-id
    monkeypatch.delenv("DEFECTDOJO_TOKEN")
    assert main(base + ["--product-id", "1"]) == 1  # no token
    assert not (tmp_path / "out").exists()
    assert "secret-token" not in capsys.readouterr().err


def test_cli_unreachable_defectdojo_exits_1_without_token_in_output(tmp_path, monkeypatch, capsys):
    make_run(tmp_path / "run")
    monkeypatch.setenv("DEFECTDOJO_TOKEN", "secret-token")
    code = main(["report", "--run", str(tmp_path / "run"), "--coverage", "90", "--out",
                 str(tmp_path / "out"), "--defectdojo-url", "http://127.0.0.1:9", "--product-id", "1"])
    assert code == 1
    assert not (tmp_path / "out").exists()
    assert "secret-token" not in capsys.readouterr().err


def test_cli_bad_findings_file_exits_1(tmp_path, capsys):
    make_run(tmp_path / "run")
    bad = tmp_path / "bad.json"
    bad.write_text("{", encoding="utf-8")
    argv = ["report", "--run", str(tmp_path / "run"), "--coverage", "90", "--out",
            str(tmp_path / "out"), "--findings", str(bad)]
    assert main(argv) == 1
    assert not (tmp_path / "out").exists()


def test_cli_image_digest_selection(tmp_path):
    make_run(tmp_path / "run", pods=("web-1",), digest="sha256:aaaa")
    assert main(_args(tmp_path / "run", tmp_path / "out", "--image-digest", "sha256:zzzz")) == 2
    assert main(_args(tmp_path / "run", tmp_path / "out", "--image-digest", "sha256:aaaa")) == 0


def test_cli_invalid_run_deletes_stale_reports_only(tmp_path, capsys):
    make_run(tmp_path / "run")
    os.remove(path_of(tmp_path / "run", "pods", "web-1", "beobachtet.json"))
    out = tmp_path / "out"
    out.mkdir()
    for name in ("bericht.json", "bericht.csv", "bericht.md", "notizen.txt"):
        (out / name).write_text("alt", encoding="utf-8")
    assert main(_args(tmp_path / "run", out)) == 2
    assert sorted(os.listdir(out)) == ["notizen.txt"]
    err = capsys.readouterr().err
    assert "bericht.json" in err and "gelöscht" in err


def test_cli_invalid_run_without_old_reports_says_nothing_about_deleting(tmp_path, capsys):
    make_run(tmp_path / "run")
    os.remove(path_of(tmp_path / "run", "pods", "web-1", "beobachtet.json"))
    (tmp_path / "out").mkdir()
    assert main(_args(tmp_path / "run", tmp_path / "out")) == 2
    assert "gelöscht" not in capsys.readouterr().err
