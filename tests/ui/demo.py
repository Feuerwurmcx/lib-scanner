"""The web interface with sample data: ``python tests/ui/demo.py`` from a checkout.

Nothing of this reaches a real system. The data directory is a temporary one,
DefectDojo is ``FakeDojo`` on 127.0.0.1, kubectl is ``fake_kubectl.py``, and the
token is made up for this process.
"""
import argparse
import os
import secrets
import shlex
import shutil
import signal
import socket
import sys
import tempfile
from datetime import timedelta
from pathlib import Path

if __name__ == "__main__":
    # The imports below take a moment. Until main() has something to clean up,
    # Ctrl+C just ends the program, without a traceback.
    signal.signal(signal.SIGINT, lambda signum, frame: sys.exit(0))

_HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(_HERE.parents[1] / "src"), str(_HERE.parent), str(_HERE)]

import fake_kubectl  # noqa: E402
from fake_dojo import FakeDojo, fake_finding  # noqa: E402
from libscanner.cli import _port  # noqa: E402
from libscanner.ui import start  # noqa: E402

EVERYWHERE = ("dev", "preprod", "prod")
_PRODUCTS = [(1, "beispiel-app"), (2, "beispiel-zweite")]
_WAIT = 120  # seconds for one background job
SIGNALS = tuple(getattr(signal, name) for name in ("SIGINT", "SIGTERM", "SIGHUP")
                if hasattr(signal, name))


def _finding(number, cve, package, version, severity, tags=EVERYWHERE, kind="rpm"):
    """A finding titled as the scanner import writes it."""
    where = "%s/sles/%s:%s" % (kind, package, version) if kind == "rpm" else (
        "%s/%s:%s" % (kind, package, version))
    cve = "CVE-BEISPIEL-%d" % cve
    title = "%s | %s" % (cve, where) if package else "%s | Fehler in der Konfiguration" % cve
    return fake_finding(number, title, severity=severity, tags=list(tags))


def _open_findings():
    """What is there to look at and to close."""
    two = ("dev", "preprod")
    rows = [
        # not in the image: python313 may be closed everywhere, libcurl4 still runs in prod
        (101, 1, "python313", "3.13.16-1.1", "High", EVERYWHERE + ("beispiel-modul",)),
        (102, 2, "python313", "3.13.16-1.1", "Medium", EVERYWHERE),
        (103, 3, "libopenssl3", "3.2.3-1.1", "Critical", EVERYWHERE),
        (104, 4, "libopenssl3", "3.2.3-1.1", "High", EVERYWHERE),
        (105, 5, "libopenssl3", "3.2.3-1.1", "Medium", EVERYWHERE),
        (106, 6, "libcurl4", "8.14.1-1.1", "High", EVERYWHERE),
        (107, 7, "libcurl4", "8.14.1-1.1", "Medium", EVERYWHERE),
        (108, 8, "libcurl4", "8.14.1-1.1", "Medium", EVERYWHERE),
        (109, 9, "libcurl4", "8.14.1-1.1", "Low", EVERYWHERE),
        (110, 10, "libtiff6", "4.7.0-1.1", "Low", two),
        # never touched; the server's flaw in an image with only the client
        (111, 11, "graphviz", "2.48.0-1.1", "High", EVERYWHERE),
        (112, 12, "graphviz", "2.48.0-1.1", "Medium", EVERYWHERE),
        (113, 14, "less", "643-1.1", "Medium", EVERYWHERE + ("beispiel-neu",)),
        (114, 19, "mariadb-client", "10.11.9-1.1", "High", EVERYWHERE),
        # loaded
        (115, 16, "libexpat1", "2.7.1-1.1", "High", EVERYWHERE),
        (116, 17, "libexpat1", "2.7.1-1.1", "Medium", EVERYWHERE),
        # only read
        (117, 20, "timezone", "2026a-1.1", "Low", EVERYWHERE),
    ]
    findings = [_finding(*row) for row in rows]
    findings.append(_finding(118, 18, "beispiel-crate", "1.4.0", "Low", ("dev",), "cargo"))
    findings.append(_finding(119, 21, "sqlparse", "0.5.0", "Medium", EVERYWHERE, "pypi"))
    return findings


def _history_findings():
    """Those that the seeded history is about."""
    rows = [
        (201, 101, "libzstd1", "1.5.5-1.1", "Low"),
        (202, 102, "libblkid1", "2.40.4-1.1", "Medium"),
        (204, 104, "libssh4", "0.11.1-1.1", "Medium"),
        (205, 105, "libxml2-2", "2.12.1-1.1", "High"),
        (206, 106, "libxml2-2", "2.12.1-1.1", "Medium"),
        (209, 109, "libsqlite3-0", "3.49.1-1.1", "Medium"),
        (210, 110, "libz1", "1.2.13-1.1", "Medium"),
        (211, 111, "libz1", "1.2.13-1.1", "Low"),
        (213, 113, "libzstd1", "1.5.5-1.1", "Medium"),
        (214, 114, "libssh4", "0.11.1-1.1", "Low"),
        (215, 115, "libsqlite3-0", "3.49.1-1.1", "Low"),
    ]
    findings = [_finding(*row) for row in rows]
    findings += [
        _finding(203, 103, "beispiel-crate", "0.9.0", "Low", ("dev",), "cargo"),
        _finding(207, 107, "libz1", "1.2.13-1.1", "High", ("dev", "preprod", "beispiel-modul")),
        _finding(208, 108, "urllib3", "2.2.1", "Medium", EVERYWHERE, "pypi"),
        _finding(212, 112, "", "", "Low"),  # names no package
    ]
    return findings


def _many_findings():
    return [_finding(1000 + n, 1000 + n, "libzstd1", "1.5.0-1.1", "Low") for n in range(55)]


# --- the filled example -------------------------------------------------------

class _Seed:
    """Fills the database the way a user would, with the services of the interface."""

    def __init__(self, dojo):
        from libscanner.ui import jobs, services
        from libscanner.ui.models import (ClusterTarget, Config, Environment, PlainTag,
                                          Product)

        self.jobs, self.services, self.dojo = jobs, services, dojo
        self.product = Product.objects.create(dojo_url=dojo.url, dojo_id=1,
                                              name=_PRODUCTS[0][1])
        config = Config.load()
        config.dojo_url, config.product = dojo.url, self.product
        config.save()
        self.targets = {}
        for tag in fake_kubectl.ENVIRONMENTS:
            environment = Environment.objects.create(product=self.product, tag=tag)
            self.targets[tag] = ClusterTarget.objects.create(
                environment=environment, context=fake_kubectl.CONTEXT,
                namespace="beispiel-" + tag, selector=fake_kubectl.SELECTOR)
        PlainTag.objects.create(product=self.product, tag="beispiel-modul")
        self.broken = {}  # finding id -> HTTP status of reading it
        dojo.before = self._before

    def _before(self, kind, finding_id):
        if kind != "finding":
            return
        status = self.broken.get(finding_id, self.broken.get("all"))
        if status:
            self.dojo.status["finding"] = status
        else:
            self.dojo.status.pop("finding", None)

    def _done(self, job):
        self.jobs.wait_idle(_WAIT)
        job.refresh_from_db()
        if job.status != job.DONE:
            raise RuntimeError("Die Beispieldaten ließen sich nicht anlegen: %s" % job.message)

    def run(self, selector):
        self._done(self.services.start_run(self.targets["dev"], selector,
                                           fake_kubectl.CONTAINER))
        return self.product.runs.latest("pk")

    def report(self, run):
        from libscanner.ui.models import Report

        self._done(self.services.start_report(run, "dev", 90.0, None))
        return Report.objects.latest("pk")

    def close(self, report, reason, comment, *ids, ignored=False):
        self.dojo.close_ignored = ignored
        shown = {f.id: f.shown for row in self.services.findings_of(report).rows
                 for f in row.findings}
        self._done(self.services.start_closing(report, [str(i) for i in ids], reason, comment,
                                               shown))
        self.dojo.close_ignored = False

    def reactivate(self, finding_id):
        """As a new scan import does."""
        self.dojo.findings[finding_id].update(active=True, is_mitigated=False, false_p=False,
                                              out_of_scope=False)

    def old_closures(self, many):
        """Entries without a job, older than everything else."""
        from django.utils import timezone

        from libscanner.ui.models import Closure

        def old(number, package, version, days):
            finding = self.dojo.findings[number]
            finding.update(active=False, is_mitigated=True, out_of_scope=True)
            row = Closure.objects.create(
                product=self.product, finding_id=str(number),
                vuln_id=finding["vulnerability_ids"][0]["vulnerability_id"], package=package,
                version=version, reason="Out of Scope", status=Closure.CLOSED,
                comment="Betrifft eine Funktion, die die App nicht ausliefert.")
            Closure.objects.filter(pk=row.pk).update(
                created=timezone.now() - timedelta(days=days))

        for n, finding in enumerate(many):
            old(finding["id"], "libzstd1", "1.5.0-1.1", 3 + len(many) - n)
        old(201, "libzstd1", "1.5.5-1.1", 2)

    def history(self, report):
        from django.utils import timezone

        from libscanner.ui.models import Closure

        self.close(report, "False Positive",
                   "Betrifft nur das Werkzeug blkid, die Bibliothek nutzt es nicht.", 202, 203)
        self.close(report, "Behoben", "libssh4: Finding nennt 0.11.1, installiert ist 0.11.3.",
                   204, ignored=True)
        Closure.objects.filter(finding_id="204").update(
            created=timezone.now() - timedelta(minutes=30))
        self.close(report, "Behoben",
                   "libxml2-2: Finding nennt 2.12.1, installiert ist 2.12.10.", 205, 206)
        self.close(report, "Behoben", "Neuere Versionen sind überall installiert.", 207, 208)

        # closed, reported again by a scan, closed again
        comment = "libsqlite3-0: Finding nennt 3.49.1, installiert ist 3.50.4."
        self.close(report, "Behoben", comment, 209)
        self.reactivate(209)
        self._done(self.services.start_refresh(self.product))
        self.close(report, "Behoben", comment, 209)

        # one works, one cannot be read, one is no longer active
        self.dojo.findings[212]["active"] = False
        self.broken[211] = 500
        self.close(report, "Behoben", "libz1: Finding nennt 1.2.13, installiert ist 1.3.1.",
                   210, 211, 212)
        del self.broken[211]

        # sent, but the finding stays active: the result is unknown
        self.close(report, "Behoben", "Neuere Versionen sind überall installiert.",
                   213, 214, 215, ignored=True)
        self.dojo.findings[215].update(active=False, is_mitigated=True)


def _seed(dojo, many, refused):
    seed = _Seed(dojo)
    seed.old_closures(many)
    seed.run(fake_kubectl.BROKEN_SELECTOR)
    run = seed.run(fake_kubectl.SELECTOR)
    first = seed.report(run)
    seed.history(first)
    # The report that stays: making it brings the history up to date.
    first.delete()
    seed.broken[214] = 502
    seed.reactivate(205)
    if refused:
        seed.broken["all"] = 401
    seed.report(run)
    seed.broken.clear()
    dojo.status.pop("finding", None)
    seed.reactivate(206)  # shows up with "Stand aktualisieren"


# --- the program --------------------------------------------------------------

def _arguments(argv):
    parser = argparse.ArgumentParser(
        prog="demo.py", description="Die Oberfläche mit Beispieldaten ausprobieren.")
    parser.add_argument("--port", type=_port, default=0, metavar="N",
                        help="Port auf 127.0.0.1 (Vorgabe: ein freier)")
    parser.add_argument("--leer", action="store_true",
                        help="ohne Einstellungen, Läufe und Verlauf beginnen")
    parser.add_argument("--viele", action="store_true",
                        help="mehr als 50 Einträge im Verlauf, damit er Seiten hat")
    parser.add_argument("--stoerung", action="store_true",
                        help="DefectDojo lehnt beim Bericht das Nachfragen ab (HTTP 401)")
    return parser.parse_args(argv)


def _isolate(data_dir, token):
    """Nothing of the user's environment may lead to a real system."""
    os.environ.pop("KUBECONFIG", None)
    for name in list(os.environ):
        if name.lower().endswith("_proxy"):
            del os.environ[name]
    os.environ["no_proxy"] = "*"  # also keeps the system's proxy out
    os.environ["DEFECTDOJO_TOKEN"] = token

    kubectl = os.path.join(data_dir, "kubectl")
    with open(kubectl, "w", encoding="utf-8") as stream:
        stream.write('#!/bin/sh\nexec %s %s "$@"\n' % (
            shlex.quote(sys.executable), shlex.quote(str(_HERE / "fake_kubectl.py"))))
    os.chmod(kubectl, 0o700)
    return kubectl


def _django(data_dir, kubectl):
    """The database of the interface, as ``lib-scanner ui`` sets it up."""
    start.prepare_data_dir(data_dir)
    os.environ["LIB_SCANNER_UI_DATA"] = data_dir
    os.environ["LIB_SCANNER_UI_KUBECTL"] = kubectl
    os.environ["DJANGO_SETTINGS_MODULE"] = "libscanner.ui.settings"

    import django
    from django.core.management import call_command

    django.setup()
    call_command("migrate", verbosity=0, interactive=False)


def _say(text):
    print(text, flush=True)


def _ignore_signals():
    for number in SIGNALS:
        signal.signal(number, signal.SIG_IGN)


def _interrupt(signum, frame):
    _ignore_signals()  # a second Ctrl+C must not cut the cleanup short
    raise KeyboardInterrupt


def _clean_up(data_dir):
    """Remove the temporary directory, after the jobs that may still write into it."""
    try:
        _say("Räume auf …")  # a job can take a while to end
    except OSError:
        pass  # the terminal is gone; the directory must go all the same
    jobs = sys.modules.get("libscanner.ui.jobs")  # None: none can have been started
    if jobs:
        try:
            jobs.wait_idle(_WAIT)
        except TimeoutError:
            pass  # remove what there is
    shutil.rmtree(data_dir, ignore_errors=True)


def _port_is_free(port):
    """Asked before the sample data is built; the server asks again when it starts."""
    with socket.socket() as probe:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)  # as the server does
        try:
            probe.bind((start.HOST, port))
        except OSError as exc:
            print(start.port_problem(port, exc), file=sys.stderr, flush=True)
            return False
    return True


def main(argv=None):
    args = _arguments(argv)
    if os.name == "nt":
        _say("Der Vorführbetrieb braucht macOS oder Linux.")
        return 1
    problem = start.requirements_problem()
    if problem:
        print(problem, file=sys.stderr, flush=True)
        return 1
    if args.port and not _port_is_free(args.port):
        return 1
    os.umask(0o077)
    delay = os.environ.get("LIB_SCANNER_DEMO_DELAY", "1.5")
    os.environ["LIB_SCANNER_DEMO_DELAY"] = "0"
    data_dir = ""
    try:
        for number in SIGNALS:
            signal.signal(number, _interrupt)  # all of them remove the temporary directory
        data_dir = tempfile.mkdtemp(prefix="lib-scanner-demo-")
        token = "beispiel-" + secrets.token_hex(12)
        kubectl = _isolate(data_dir, token)
        many = _many_findings() if args.viele else []
        findings = _open_findings()
        if not args.leer:
            findings += _history_findings() + many
        with FakeDojo(_PRODUCTS, findings, token) as dojo:
            _say("Vorführbetrieb: Alles sind Beispieldaten. Nichts wird an ein echtes "
                 "DefectDojo oder einen Cluster gesendet.\n"
                 "Die Links nach DefectDojo führen deshalb ins Leere. Beim Beenden mit Strg+C "
                 "wird alles gelöscht.\n"
                 "Daten: %s\nDefectDojo-Adresse: %s" % (data_dir, dojo.url))
            if args.leer:
                _say("Leerer Start. Trag unter Einstellungen die Adresse oben ein, wähle "
                     "„beispiel-app“ und leg die Umgebungen dev, preprod und prod an: Kontext "
                     "%s, Namespace beispiel-dev (-preprod, -prod), Selektor %s, Container "
                     "des Laufs: %s." % (fake_kubectl.CONTEXT, fake_kubectl.SELECTOR,
                                         fake_kubectl.CONTAINER))
            else:
                _say("Baue die Beispieldaten auf, das dauert ein paar Sekunden …")
                _django(data_dir, kubectl)
                _seed(dojo, many, args.stoerung)
            os.environ["LIB_SCANNER_DEMO_DELAY"] = delay
            return start.run_ui(data_dir, args.port, False, kubectl)
    except KeyboardInterrupt:
        return 0
    finally:
        _ignore_signals()
        if data_dir:
            _clean_up(data_dir)


if __name__ == "__main__":
    sys.exit(main())
