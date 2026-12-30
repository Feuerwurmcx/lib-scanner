"""Report documents (JSON, CSV, Markdown) from a run and its verdicts."""
import csv
import io
import json
import os
from typing import Dict, List, Sequence, Tuple

from libscanner.findings import Finding, filter_by_tags
from libscanner.rundir import IDENT_MARKER, Run
from libscanner.verdict import VERDICTS, Judged, judge

DEFAULT_THRESHOLD = 80.0  # of the test coverage, in percent

CSV_COLUMNS = ("urteil", "severity", "finding_id", "vuln_id", "type", "name", "version",
               "epss", "beleg_guete", "beleg", "hinweis", "tags")

GAPS = (
    "Workloads desselben Images, die nicht im Lauf enthalten sind, wurden nicht gemessen.",
    "`kubectl exec`-Sitzungen und Zugriffe über io_uring werden nicht erfasst.",
    "Geladen heißt nicht ausgenutzt: Das Urteil gilt auf Datei- und Paketebene.",
    "Ein Rust-Crate kann zusätzlich in einem Programm stecken, das keine Spuren davon trägt; "
    "‚nie angefasst' gilt bei cargo nur für die gefundenen Programme.",
)
CANDIDATE_NOTE = "Abhängigkeiten zwischen Paketen sind nicht geprüft."


def _num(value: float) -> str:
    return "%g" % value


def _finding_entry(j: Judged) -> dict:
    f = j.finding
    return {"urteil": j.verdict, "severity": f.severity, "finding_id": f.id,
            "vuln_id": f.vuln_id, "type": f.type, "name": f.name, "version": f.version,
            "epss": f.epss, "beleg_guete": j.grade, "beleg": list(j.evidence),
            "hinweis": j.note, "tags": list(f.tags), "title": f.title}


def _candidates(judged: List[Judged]) -> List[dict]:
    counts = {}  # type: Dict[Tuple[str, str], int]
    for j in judged:
        if j.verdict != "nie_angefasst":
            continue
        if j.finding.type == "rpm":
            keys = [("rpm", j.finding.name or "")]
        elif j.finding.type == "cargo":
            keys = [("programm", path) for path in j.evidence]
        else:
            continue
        for key in keys:
            counts[key] = counts.get(key, 0) + 1
    rows = [{"art": art, "name": name, "findings": n} for (art, name), n in counts.items()]
    rows.sort(key=lambda r: (-r["findings"], r["name"], r["art"]))
    return rows


def _commands(commands: List[List[str]]) -> str:
    return "; ".join(" ".join(c) for c in commands)


def build_report(run: Run, judged: List[Judged], coverage: float, threshold: float,
                 tags: Sequence[str], filtered_out: int) -> dict:
    gaps = list(GAPS)
    unreadable = list(run.inventory.get("unreadable") or [])
    paths = [p for p in unreadable if p != IDENT_MARKER]
    if paths:
        gaps.append("%d Pfade waren für das Inventar nicht lesbar; "
                    "Pakete darin fehlen im Inventar." % len(paths))
    if IDENT_MARKER in unreadable:
        gaps.append("Das Inventar lief nicht mit demselben Benutzer und denselben Gruppen "
                    "wie die Anwendung (oder die Identität fehlt); Rust-Crates werden "
                    "deshalb nie als ‚nie angefasst' beurteilt.")
    hooks = [list(h) for h in run.lifecycle_hooks]
    if hooks:
        gaps.append("Lifecycle-Hooks laufen außerhalb der Messung und wurden nicht erfasst: "
                    "%s." % _commands(hooks))
    summary = {v: 0 for v in VERDICTS}
    for j in judged:
        summary[j.verdict] += 1
    return {
        "schema": 1,
        "kopf": {
            "image_digest": run.image_digest,
            "pods": [p.get("name") for p in run.pods],
            "zeitraum": {"von": run.window[0], "bis": run.window[1]},
            "coverage": coverage,
            "coverage_schwelle": threshold,
            "coverage_warnung": coverage < threshold,
            "gesundheit": dict(run.health),
            "exec_probes": [list(p) for p in run.exec_probes],
            "lifecycle_hooks": hooks,
            "filter": {"tags": list(tags), "ausgefiltert": filtered_out},
            "nicht_lesbar": unreadable,
            "luecken": gaps,
        },
        "zusammenfassung": summary,
        "findings": [_finding_entry(j) for j in judged],
        "kandidaten": _candidates(judged),
    }


def report_of(run: Run, findings: List[Finding], coverage: float, threshold: float,
              tags: Sequence[str]) -> dict:
    """The report on the findings that carry all ``tags``."""
    kept, dropped = filter_by_tags(findings, tags)
    judged = judge(kept, run.inventory, run.events)
    return build_report(run, judged, coverage, threshold, tags, dropped)


def _safe_cell(value: str) -> str:
    return "'" + value if value[:1] in ("=", "+", "-", "@") else value


def _csv(report: dict) -> str:
    buf = io.StringIO(newline="")
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)
    for f in report["findings"]:
        row = []
        for col in CSV_COLUMNS:
            v = f[col]
            if col == "epss":
                text = "" if v is None else repr(v)
            elif col in ("beleg", "tags"):
                text = "; ".join(v)
            else:
                text = "" if v is None else str(v)
            row.append(_safe_cell(text))
        writer.writerow(row)
    return buf.getvalue()


def _md(value: object) -> str:
    text = "" if value is None else str(value)
    text = text.replace("\r\n", " ").replace("\n", " ").replace("\r", " ")
    # "<" would start an HTML tag in rendered Markdown (the ident marker has one)
    return text.replace("|", "\\|").replace("<", "\\<")


def _markdown(report: dict) -> str:
    kopf = report["kopf"]
    out = ["# Laufzeit-Urteil", ""]
    out.append("- Image-Digest: %s" % _md(kopf["image_digest"]))
    out.append("- Pods: %s" % _md(", ".join(str(p) for p in kopf["pods"])))
    out.append("- Zeitraum: %s bis %s" % (_md(kopf["zeitraum"]["von"]), _md(kopf["zeitraum"]["bis"])))
    out.append("- Testabdeckung: %s %% (Schwelle %s %%)"
               % (_num(kopf["coverage"]), _num(kopf["coverage_schwelle"])))
    g = kopf["gesundheit"]
    out.append("- Messung: %d Zeilen, %d nicht auswertbar, %d nicht auflösbar"
               % (g["lines"], g["unparsed"], g["unresolved"]))
    out.append("- Neustarts des Containers: %d" % g.get("restarts", 0))
    out.append("- Exec-Probes: %d" % len(kopf["exec_probes"]))
    if kopf["lifecycle_hooks"]:
        out.append("- Lifecycle-Hooks: %s" % _md(_commands(kopf["lifecycle_hooks"])))
    flt = kopf["filter"]
    out.append("- Filter: %s; %d Findings ausgefiltert"
               % (_md(", ".join(flt["tags"]) or "keiner"), flt["ausgefiltert"]))
    out.append("")
    if kopf["coverage_warnung"]:
        out += ["> Achtung: Testabdeckung %s %% liegt unter der Schwelle von %s %%. "
                "Urteile ‚nie angefasst' sind entsprechend weniger belastbar."
                % (_num(kopf["coverage"]), _num(kopf["coverage_schwelle"])), ""]
    out += ["## Zusammenfassung", "", "| Urteil | Anzahl |", "| --- | --- |"]
    for verdict in VERDICTS:
        out.append("| %s | %d |" % (verdict, report["zusammenfassung"][verdict]))
    out += ["", "## Findings", ""]
    cols = ("urteil", "severity", "finding_id", "vuln_id", "type", "name", "version",
            "epss", "beleg_guete", "beleg", "hinweis")
    out += ["| " + " | ".join(cols) + " |", "| " + " | ".join("---" for _ in cols) + " |"]
    for f in report["findings"]:
        cells = []
        for col in cols:
            v = f[col]
            cells.append(_md("; ".join(v) if col == "beleg" else v))
        out.append("| " + " | ".join(cells) + " |")
    out += ["", "## Kandidaten (nie angefasst)", ""]
    if report["kandidaten"]:
        out += ["| Art | Name | Findings |", "| --- | --- | --- |"]
        for c in report["kandidaten"]:
            out.append("| %s | %s | %d |" % (c["art"], _md(c["name"]), c["findings"]))
    else:
        out.append("Keine.")
    out += ["", CANDIDATE_NOTE, "", "## Lücken", ""]
    out += ["- " + _md(t) for t in kopf["luecken"]]
    if kopf["nicht_lesbar"]:
        out.append("- Nicht lesbare Pfade: " + _md(", ".join(kopf["nicht_lesbar"])))
    out.append("")
    return "\n".join(out)


REPORT_FILES = ("bericht.json", "bericht.csv", "bericht.md")
_TMP_SUFFIX = ".tmp"


def _write_text(path: str, text: str) -> None:
    with open(path, "w", encoding="utf-8", newline="", errors="backslashreplace") as fh:
        fh.write(text)


def write_reports(report: dict, out_dir: str) -> None:
    """Write all three report files, or none: temporary names first, renamed at the end."""
    docs = [
        # ensure_ascii: non-UTF-8 file names (lone surrogates) stay escaped
        ("bericht.json", json.dumps(report, ensure_ascii=True, indent=2) + "\n"),
        ("bericht.csv", _csv(report)),
        ("bericht.md", _markdown(report)),
    ]
    os.makedirs(out_dir, exist_ok=True)
    written = []  # type: List[str]
    try:
        for name, text in docs:
            tmp = os.path.join(out_dir, name + _TMP_SUFFIX)
            written.append(tmp)
            _write_text(tmp, text)
    except BaseException:
        for tmp in written:
            try:
                os.remove(tmp)
            except OSError:
                pass
        raise
    for name, _text in docs:
        os.replace(os.path.join(out_dir, name + _TMP_SUFFIX), os.path.join(out_dir, name))


def remove_reports(out_dir: str) -> List[str]:
    """Delete stale report files (only the three report names); return the deleted names."""
    removed = []  # type: List[str]
    for name in REPORT_FILES:
        try:
            os.remove(os.path.join(out_dir, name))
        except FileNotFoundError:
            continue
        removed.append(name)
    return removed
