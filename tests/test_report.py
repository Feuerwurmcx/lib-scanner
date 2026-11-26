import csv
import json
import os

import pytest

from libscanner.findings import Finding
from libscanner.report import build_report, write_reports
from libscanner.rundir import load_run
from libscanner.verdict import VERDICTS, Judged
from rundir_helpers import inventory, make_run


def _finding(id, type="rpm", name="curl", sev="High", **kw):
    base = dict(id=id, title="t %s" % id, severity=sev, vuln_id="CVE-1", epss=None, tags=("prod",),
                type=type, name=name, version="1")
    base.update(kw)
    return Finding(**base)


def _run(tmp_path, **kw):
    make_run(tmp_path, **kw)
    return load_run(str(tmp_path))


def _judged():
    return [
        Judged(_finding("1", name="glibc"), "geladen", ["/lib64/libc.so.6"]),
        Judged(_finding("2", type="cargo", name="a"), "nie_angefasst", ["/usr/local/bin/uv"]),
        Judged(_finding("3", type="cargo", name="b"), "nie_angefasst", ["/usr/local/bin/uv"]),
        Judged(_finding("4", name="curl"), "nie_angefasst"),
    ]


def test_report_head_and_summary(tmp_path):
    run = _run(tmp_path)
    low = build_report(run, _judged(), 70, 80, ["prod"], 3)
    assert low["kopf"]["coverage_warnung"] is True
    assert build_report(run, _judged(), 94, 80, [], 0)["kopf"]["coverage_warnung"] is False
    assert low["zusammenfassung"] == {"geladen": 1, "nur_gelesen": 0, "nicht_zuordenbar": 0,
                                      "nie_angefasst": 3, "nicht_im_image": 0}
    assert list(low["zusammenfassung"]) == list(VERDICTS)
    assert low["kopf"]["filter"] == {"tags": ["prod"], "ausgefiltert": 3}
    assert low["kopf"]["pods"] == ["web-1"]
    assert low["kopf"]["image_digest"] == "sha256:aaaa"
    assert len(low["kopf"]["luecken"]) == 4 and low["kopf"]["nicht_lesbar"] == []
    assert low["kopf"]["luecken"][3] == (
        "Ein Rust-Crate kann zusätzlich in einem Programm stecken, das keine Spuren davon "
        "trägt; ‚nie angefasst' gilt bei cargo nur für die gefundenen Programme.")
    assert low["findings"][0]["beleg"] == ["/lib64/libc.so.6"]
    assert low["findings"][0]["epss"] is None and low["findings"][0]["tags"] == ["prod"]


def test_unreadable_paths_become_a_gap(tmp_path):
    run = _run(tmp_path, inv=inventory(unreadable=["/root", "/data"]))
    rep = build_report(run, [], 90, 80, [], 0)
    assert rep["kopf"]["nicht_lesbar"] == ["/data", "/root"]
    assert rep["kopf"]["luecken"][4] == ("2 Pfade waren für das Inventar nicht lesbar; "
                                         "Pakete darin fehlen im Inventar.")
    assert len(rep["kopf"]["luecken"]) == 5


def test_candidates_grouped_and_counted(tmp_path):
    rep = build_report(_run(tmp_path), _judged()[1:], 90, 80, [], 0)
    assert rep["kandidaten"] == [{"art": "programm", "name": "/usr/local/bin/uv", "findings": 2},
                                 {"art": "rpm", "name": "curl", "findings": 1}]


def test_pypi_is_not_a_candidate(tmp_path):
    j = [Judged(_finding("9", type="pypi", name="x"), "nie_angefasst")]
    assert build_report(_run(tmp_path), j, 90, 80, [], 0)["kandidaten"] == []


def test_csv_header_and_row(tmp_path):
    out = tmp_path / "out"
    j = [Judged(_finding("1", name="=cmd", epss=0.5, tags=("a", "b")), "geladen", ["/x", "/y"], note="a|b")]
    write_reports(build_report(_run(tmp_path / "run"), j, 90, 80, [], 0), str(out))
    with open(out / "bericht.csv", newline="", encoding="utf-8") as fh:
        rows = list(csv.reader(fh))
    assert rows[0] == ["urteil", "severity", "finding_id", "vuln_id", "type", "name", "version",
                       "epss", "beleg_guete", "beleg", "hinweis", "tags"]
    assert rows[1] == ["geladen", "High", "1", "CVE-1", "rpm", "'=cmd", "1", "0.5", "sicher",
                       "/x; /y", "a|b", "a; b"]


def test_csv_epss_empty_when_unknown(tmp_path):
    out = tmp_path / "out"
    write_reports(build_report(_run(tmp_path / "run"), _judged()[:1], 90, 80, [], 0), str(out))
    with open(out / "bericht.csv", newline="", encoding="utf-8") as fh:
        assert list(csv.reader(fh))[1][7] == ""


def test_markdown_contains_warning_only_below_threshold(tmp_path):
    run = _run(tmp_path / "run")
    low, high = tmp_path / "low", tmp_path / "high"
    write_reports(build_report(run, _judged(), 70, 80, [], 0), str(low))
    write_reports(build_report(run, _judged(), 94, 80, [], 0), str(high))
    text = (low / "bericht.md").read_text(encoding="utf-8")
    assert ("Achtung: Testabdeckung 70 % liegt unter der Schwelle von 80 %. "
            "Urteile ‚nie angefasst' sind entsprechend weniger belastbar.") in text
    assert "Achtung" not in (high / "bericht.md").read_text(encoding="utf-8")
    assert "Abhängigkeiten zwischen Paketen sind nicht geprüft." in text
    assert "Geladen heißt nicht ausgenutzt" in text


def test_markdown_escapes_cells(tmp_path):
    j = [Judged(_finding("1", name="a|b"), "geladen", note="line1\nline2")]
    out = tmp_path / "out"
    write_reports(build_report(_run(tmp_path / "run"), j, 90, 80, [], 0), str(out))
    text = (out / "bericht.md").read_text(encoding="utf-8")
    assert "a\\|b" in text and "line1 line2" in text


def test_json_is_valid_and_creates_out_dir(tmp_path):
    out = tmp_path / "new" / "dir"
    write_reports(build_report(_run(tmp_path / "run"), _judged(), 90, 80, [], 0), str(out))
    assert sorted(os.listdir(out)) == ["bericht.csv", "bericht.json", "bericht.md"]
    assert json.loads((out / "bericht.json").read_text(encoding="utf-8"))["schema"] == 1


def test_head_carries_lost_tail_and_restarts(tmp_path):
    run = _run(tmp_path / "run")
    run.health["restarts"] = 2
    rep = build_report(run, _judged(), 90, 80, [], 0)
    assert rep["kopf"]["gesundheit"]["lost_tail"] is False
    assert rep["kopf"]["gesundheit"]["restarts"] == 2
    out = tmp_path / "out"
    write_reports(rep, str(out))
    assert "- Neustarts des Containers: 2" in (out / "bericht.md").read_text(encoding="utf-8")


def test_non_utf8_path_survives_recorder_rundir_verdict_and_report(tmp_path):
    from libscanner.pod.recorder import Recorder
    from libscanner.pod.straceparse import Event
    from libscanner.rundir import write_lauf, write_pod
    from libscanner.verdict import judge

    odd = b"/x/\xff.so".decode("utf-8", "surrogateescape")
    rec = Recorder(str(tmp_path / "beobachtet.json"), proc_root=str(tmp_path / "proc"))
    rec.handle(Event(1, "open", odd, True))
    rec.snapshot(complete=True)
    beobachtet = json.loads((tmp_path / "beobachtet.json").read_bytes().decode("utf-8"))
    inv = inventory([{"type": "rpm", "name": "odd", "version": "1-1", "source": "rpmdb",
                      "files": [odd]}])
    meta = {"name": "web-1", "image_digest": "sha256:aaaa", "started": "", "exec_probes": []}
    run_dir = tmp_path / "run"
    write_pod(str(run_dir), meta, beobachtet, inv, [])
    write_lauf(str(run_dir), "app=web", ["web-1"])
    run = load_run(str(run_dir))
    assert [e["path"] for e in run.events] == [odd]
    judged = judge([_finding("1", name="odd", version="1-1")], run.inventory, run.events)
    assert judged[0].verdict == "geladen" and judged[0].evidence == [odd]
    out = tmp_path / "out"
    write_reports(build_report(run, judged, 90, 80, [], 0), str(out))
    rep = json.loads((out / "bericht.json").read_text(encoding="utf-8"))
    assert rep["findings"][0]["beleg"] == [odd]
    assert "/x/\\udcff.so" in (out / "bericht.md").read_text(encoding="utf-8")
    assert "/x/\\udcff.so" in (out / "bericht.csv").read_text(encoding="utf-8")


def test_lifecycle_hooks_are_listed_and_become_a_gap(tmp_path):
    run = _run(tmp_path / "run", lifecycle_hooks=[["sh", "-c", "warm up"], ["/bin/stop"]])
    rep = build_report(run, _judged(), 90, 80, [], 0)
    assert rep["kopf"]["lifecycle_hooks"] == [["sh", "-c", "warm up"], ["/bin/stop"]]
    gap = ("Lifecycle-Hooks laufen außerhalb der Messung und wurden nicht erfasst: "
           "sh -c warm up; /bin/stop.")
    assert gap in rep["kopf"]["luecken"]
    out = tmp_path / "out"
    write_reports(rep, str(out))
    text = (out / "bericht.md").read_text(encoding="utf-8")
    assert gap in text and "- Lifecycle-Hooks: sh -c warm up; /bin/stop\n" in text


def test_no_lifecycle_gap_without_hooks(tmp_path):
    rep = build_report(_run(tmp_path), _judged(), 90, 80, [], 0)
    assert rep["kopf"]["lifecycle_hooks"] == []
    assert not any("Lifecycle" in g for g in rep["kopf"]["luecken"])


def test_failed_write_leaves_no_partial_report_set(tmp_path, monkeypatch):
    import libscanner.report as report_mod
    rep = build_report(_run(tmp_path / "run"), _judged(), 90, 80, [], 0)
    out = tmp_path / "out"
    real = report_mod._write_text
    calls = []

    def failing(path, text):
        calls.append(path)
        if len(calls) == 3:
            raise OSError(28, "No space left on device")
        real(path, text)

    monkeypatch.setattr(report_mod, "_write_text", failing)
    with pytest.raises(OSError):
        write_reports(rep, str(out))
    assert os.listdir(out) == []
    monkeypatch.undo()
    write_reports(rep, str(out))
    assert sorted(os.listdir(out)) == ["bericht.csv", "bericht.json", "bericht.md"]


def test_ident_marker_is_its_own_gap_and_not_a_path(tmp_path):
    marker = "<Inventar lief nicht mit den Rechten der App>"
    run = _run(tmp_path / "run", inv=inventory(unreadable=["/root", marker],
                                               unscanned=[marker]))
    rep = build_report(run, [], 90, 80, [], 0)
    gaps = rep["kopf"]["luecken"]
    assert gaps[4] == ("1 Pfade waren für das Inventar nicht lesbar; "
                       "Pakete darin fehlen im Inventar.")
    assert gaps[5] == ("Das Inventar lief nicht mit demselben Benutzer und denselben Gruppen "
                       "wie die Anwendung (oder die Identität fehlt); Rust-Crates werden "
                       "deshalb nie als ‚nie angefasst' beurteilt.")
    assert len(gaps) == 6
    out = tmp_path / "out"
    write_reports(rep, str(out))
    md = (out / "bericht.md").read_text(encoding="utf-8")
    assert "\\<Inventar lief nicht mit den Rechten der App>" in md
    assert "<Inventar" not in md.replace("\\<Inventar", "")
    assert marker in json.loads((out / "bericht.json").read_text(encoding="utf-8"))["kopf"]["nicht_lesbar"]


def test_marker_only_does_not_claim_unreadable_paths(tmp_path):
    marker = "<Inventar lief nicht mit den Rechten der App>"
    run = _run(tmp_path / "run", inv=inventory(unreadable=[marker], unscanned=[marker]))
    gaps = build_report(run, [], 90, 80, [], 0)["kopf"]["luecken"]
    assert len(gaps) == 5 and gaps[4].startswith("Das Inventar lief nicht")
