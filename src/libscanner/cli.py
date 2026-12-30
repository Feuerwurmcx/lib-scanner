"""Command line: ``lib-scanner report``, ``collect`` and ``ui``."""
import argparse
import http.client
import math
import os
import sys
from typing import List, NoReturn, Optional

from libscanner.collect import CollectError, collect
from libscanner.findings import fetch_findings, filter_by_tags, load_findings_file
from libscanner.report import build_report, remove_reports, write_reports
from libscanner.rundir import InvalidRun, load_run
from libscanner.verdict import judge

EXIT_OK, EXIT_ERROR, EXIT_INVALID_RUN = 0, 1, 2


class _UsageError(Exception):
    pass


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        raise _UsageError(message)


def _percent(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError("keine Zahl: %r" % text)
    if math.isnan(value) or not 0 <= value <= 100:
        raise argparse.ArgumentTypeError("muss eine Zahl von 0 bis 100 sein: %r" % text)
    return value


def _port(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError("keine ganze Zahl: %r" % text)
    if not 0 <= value <= 65535:
        raise argparse.ArgumentTypeError("muss eine Zahl von 0 bis 65535 sein: %r" % text)
    return value


def _build_parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="lib-scanner")
    sub = parser.add_subparsers(dest="command", required=True, parser_class=_Parser)
    rep = sub.add_parser("report", help="Bericht aus einem Lauf-Verzeichnis erzeugen")
    rep.add_argument("--run", required=True, metavar="DIR")
    rep.add_argument("--coverage", required=True, type=_percent, metavar="ZAHL")
    rep.add_argument("--out", required=True, metavar="DIR")
    rep.add_argument("--findings", metavar="DATEI")
    rep.add_argument("--defectdojo-url", metavar="URL")
    rep.add_argument("--product-id", type=int, metavar="N")
    rep.add_argument("--tag", action="append", default=[], metavar="T")
    rep.add_argument("--coverage-threshold", type=_percent, default=80.0, metavar="ZAHL")
    rep.add_argument("--image-digest", metavar="D")
    col = sub.add_parser("collect", help="Messdaten aus Pods per kubectl exec einsammeln")
    col.add_argument("--namespace", required=True, metavar="N")
    col.add_argument("--selector", required=True, metavar="S")
    col.add_argument("--container", required=True, metavar="C")
    col.add_argument("--out", required=True, metavar="DIR")
    col.add_argument("--kubectl", default="kubectl", metavar="PFAD")
    col.add_argument("--context", metavar="K")
    web = sub.add_parser("ui", help="lokale Oberfläche im Browser starten")
    web.add_argument("--data", default="~/.lib-scanner", metavar="DIR")
    web.add_argument("--port", type=_port, default=8642, metavar="N")
    web.add_argument("--no-browser", action="store_true")
    web.add_argument("--kubectl", default="kubectl", metavar="PFAD")
    return parser


def _err(message: str) -> None:
    print(message, file=sys.stderr)


def _report(args: argparse.Namespace) -> int:
    if (args.findings is None) == (args.defectdojo_url is None):
        _err("Genau eine Quelle angeben: --findings oder --defectdojo-url")
        return EXIT_ERROR
    token = ""
    if args.defectdojo_url is not None:
        if args.product_id is None:
            _err("--product-id ist mit --defectdojo-url erforderlich")
            return EXIT_ERROR
        token = os.environ.get("DEFECTDOJO_TOKEN", "")
        if not token:
            _err("Umgebungsvariable DEFECTDOJO_TOKEN ist nicht gesetzt")
            return EXIT_ERROR

    try:
        run = load_run(args.run, args.image_digest)
    except InvalidRun as exc:
        _err("Der Lauf ist ungültig, es wird kein Bericht geschrieben:")
        for problem in exc.problems:
            _err("  - " + problem)
        try:
            removed = remove_reports(args.out)
        except OSError as rm_exc:
            _err("Alte Berichtsdateien in %s konnten nicht gelöscht werden: %s"
                 % (args.out, rm_exc))
        else:
            if removed:
                _err("Alte Berichtsdateien in %s gelöscht: %s" % (args.out, ", ".join(removed)))
        return EXIT_INVALID_RUN

    try:
        if args.findings is not None:
            findings = load_findings_file(args.findings)
        else:
            findings = fetch_findings(args.defectdojo_url, token, args.product_id)
        kept, dropped = filter_by_tags(findings, args.tag)
        judged = judge(kept, run.inventory, run.events)
        report = build_report(run, judged, args.coverage, args.coverage_threshold,
                              args.tag, dropped)
        write_reports(report, args.out)
    except (ValueError, OSError, http.client.HTTPException) as exc:
        _err("Fehler: %s" % exc)
        return EXIT_ERROR
    return EXIT_OK


def _collect(args: argparse.Namespace) -> int:
    try:
        pods = collect(args.namespace, args.selector, args.container, args.out,
                       kubectl=[args.kubectl], context=args.context)
    except (CollectError, OSError) as exc:
        _err("Fehler: %s" % exc)
        return EXIT_ERROR
    for name in pods:
        print("Pod eingesammelt: %s" % name)
    print("Lauf-Verzeichnis: %s" % args.out)
    return EXIT_OK


def _ui(args: argparse.Namespace) -> int:
    # imported here: collect and report must not load the web interface
    from libscanner.ui.start import run_ui

    return run_ui(args.data, args.port, not args.no_browser, args.kubectl)


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except _UsageError as exc:
        _err("lib-scanner: %s" % exc)
        return EXIT_ERROR
    except SystemExit as exc:  # --help
        return 0 if exc.code in (0, None) else EXIT_ERROR
    if args.command == "report":
        return _report(args)
    if args.command == "collect":
        return _collect(args)
    if args.command == "ui":
        return _ui(args)
    return EXIT_ERROR  # pragma: no cover


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
