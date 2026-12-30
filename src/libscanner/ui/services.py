"""What the pages do with DefectDojo, the cluster and the database."""
import hashlib
import json
import os
import time
import urllib.parse
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from typing import (Any, Callable, Collection, Dict, Iterable, Iterator, List, Mapping, Optional,
                    Sequence, Tuple)

from django.conf import settings
from django.core.paginator import Page, Paginator
from django.db import Error as DatabaseError
from django.db import transaction
from django.db.models import F, IntegerField, Max, Q
from django.db.models.functions import Coalesce
from django.utils import timezone

from libscanner.collect import collect
from libscanner.findings import Finding
from libscanner.report import DEFAULT_THRESHOLD, report_of
from libscanner.rundir import InvalidRun, load_run
from libscanner.verdict import normalize_name
from libscanner.ui import clients, jobs
from libscanner.ui.cluster import ClusterReader, PackageSet, Target
from libscanner.ui.dojo import REASONS, CloseResult, DojoClient, DojoError, DojoFinding
from libscanner.ui.models import (ClusterTarget, Closure, EnvCheck, Environment, Job, Product,
                                  Report, Run, environment_signature)
from libscanner.ui.rules import EnvResult, comment_line, evaluate, lock_reason


# The settings page shows both lists on every call; asking takes a while.
_KEEP_SECONDS = 60
_PRODUCTS_TIMEOUT = 10
# an older check is repeated before a finding is closed as fixed
CHECK_MAX_AGE = timedelta(minutes=60)
_kept = {}  # type: dict  # what -> (key, time, list); only successful answers


def forget_lists() -> None:
    _kept.clear()


def _keep(what: str, key: tuple, ask: Callable[[], list], fresh: bool) -> list:
    entry = _kept.get(what)
    if not fresh and entry and entry[0] == key and time.monotonic() - entry[1] < _KEEP_SECONDS:
        return entry[2]
    _kept.pop(what, None)
    answer = ask()
    _kept[what] = (key, time.monotonic(), answer)
    return answer


def products(url: str, fresh: bool = False) -> List[Tuple[int, str]]:
    """``(id, name)`` of the products of the DefectDojo; raises DojoError."""
    token = os.environ.get("DEFECTDOJO_TOKEN", "")
    # an answer only counts for the address and token it was given to
    key = (url, hashlib.sha256(token.encode("utf-8", "surrogateescape")).hexdigest())

    def ask() -> list:
        client = clients.dojo_client(url, timeout=_PRODUCTS_TIMEOUT)
        return [(i, clients.scrub(name)) for i, name in client.products()]

    if not clients.token_is_set():
        return ask()  # raises, and says why
    return _keep("products", key, ask, fresh)


def contexts(fresh: bool = False) -> List[str]:
    """The contexts of kubectl; raises CollectError."""
    return _keep("contexts", (settings.UI_KUBECTL,),
                 lambda: clients.cluster_reader().contexts(), fresh)


def store_tags(product: Product, findings: Iterable[Finding]) -> None:
    """Remember the tags of ``findings``, which are all active ones of the product."""
    tags = sorted({clients.scrub(tag) for finding in findings for tag in finding.tags})
    product.known_tags, product.tags_loaded = tags, timezone.now()
    Product.objects.filter(pk=product.pk).update(known_tags=tags,
                                                 tags_loaded=product.tags_loaded)


def _load_tags(job: Job) -> None:
    product = job.product
    jobs.report_progress(job, "Lese die aktiven Findings")
    client = clients.dojo_client(product.dojo_url)
    store_tags(product, client.active_findings(product.dojo_id))


def start_tag_job(product: Product) -> Job:
    """Raises jobs.Busy."""
    return jobs.start(product, "tags", _load_tags)


# --- runs and reports ----------------------------------------------------------

def run_directory(run: Run) -> str:
    return os.path.join(str(settings.UI_DATA_DIR), run.directory)


def start_run(target: ClusterTarget, selector: str, container: str) -> Job:
    """A new run of one target of an environment. Raises jobs.Busy."""
    environment = target.environment

    def prepare(job: Job) -> None:
        run = Run.objects.create(
            product=environment.product, job=job, environment_tag=environment.tag,
            context=target.context, namespace=target.namespace, selector=selector,
            container=container)
        run.directory = os.path.join("laeufe", str(run.pk))
        run.save(update_fields=["directory"])

    return jobs.start(environment.product, "lauf",
                      lambda job: run_collect(job, job.runs.get(), target), prepare)


def run_collect(job: Job, run: Run, target: ClusterTarget) -> None:
    """Collect from the pods of ``target`` and check the result at once.

    An invalid run is a result, not a failure of the job. What else goes wrong
    is raised; ``jobs`` then marks the job and the run as failed.
    """
    directory = run_directory(run)
    os.makedirs(os.path.dirname(directory), exist_ok=True)
    try:
        os.mkdir(directory)
    except FileExistsError:  # after a restored database, say
        raise ValueError("Das Verzeichnis %s gibt es schon. Läufe werden nicht vermischt; "
                         "verschieb oder lösch es und starte den Lauf neu." % directory)

    def progress(number: int, total: int, name: str) -> None:
        jobs.report_progress(job, "Pod %d von %d: %s" % (number, total, name))

    pods = collect(target.namespace, run.selector, run.container, directory,
                   kubectl=[settings.UI_KUBECTL], runner=clients.kubectl_runner(),
                   context=target.context, progress=progress)
    status, digests, problems = _checked(directory, pods)
    Run.objects.filter(pk=run.pk).update(
        status=status, pods=pods, digests=digests,
        problems=[clients.scrub(p) for p in problems])


def _digests(directory: str, pods: List[str]) -> List[str]:
    found = set()
    for name in pods:
        try:
            with open(os.path.join(directory, "pods", name, "pod.json"), "rb") as stream:
                found.add(json.load(stream)["image_digest"])
        except (OSError, ValueError, KeyError, TypeError):
            pass  # load_run names what is wrong with it
    return sorted(clients.scrub(str(d)) for d in found)


def _checked(directory: str, pods: List[str]) -> Tuple[str, List[str], List[str]]:
    """``(status, image digests, problems)`` of a collected run.

    Pods with different images make a run that a report can only be made of
    with one of the digests; it is valid if that works for any of them.
    """
    digests = _digests(directory, pods)
    try:
        load_run(directory)
        return Run.VALID, digests, []
    except InvalidRun as exc:
        if len(digests) < 2:
            return Run.INVALID, digests, exc.problems
        unusable = []  # type: List[str]
        usable = False
        for digest in digests:
            try:
                load_run(directory, digest)
                usable = True
            except InvalidRun as one:
                unusable += ["Image %s: %s" % (digest, p) for p in one.problems]
        if usable:
            return Run.VALID, digests, unusable
        # without the hint of the command line about --image-digest
        return Run.INVALID, digests, [
            p for p in exc.problems if not p.startswith("Die Pods haben mehrere Image-Digests")]


def _scrubbed(value: Any) -> Any:
    """``value`` with every text in it fit for the database and a page."""
    if isinstance(value, str):
        return clients.scrub(value)
    if isinstance(value, list):
        return [_scrubbed(v) for v in value]
    if isinstance(value, dict):
        return {_scrubbed(k): _scrubbed(v) for k, v in value.items()}
    return value


def create_report(job: Job, run: Run, tag: str, coverage: float,
                  image_digest: Optional[str]) -> Report:
    """What ``lib-scanner report`` does, with DefectDojo as the source."""
    directory = run_directory(run)
    if not os.path.isdir(directory):
        raise ValueError("Das Verzeichnis dieses Laufs gibt es nicht mehr: %s" % directory)
    try:
        loaded = load_run(directory, image_digest)
    except InvalidRun as exc:
        lead = ("Für diesen Image-Digest lässt sich der Lauf nicht auswerten"
                if image_digest in run.unusable_digests
                else "Der Lauf ist nicht mehr auswertbar")
        raise ValueError("%s: %s" % (lead, "; ".join(exc.problems)))
    product = run.product
    jobs.report_progress(job, "Lese die aktiven Findings")
    client = clients.dojo_client(product.dojo_url)
    findings = client.active_findings(product.dojo_id)
    store_tags(product, findings)  # all of them, before the filter
    _refresh_for_report(job, product, findings, client)
    jobs.report_progress(job, "Bewerte die Findings")
    data = report_of(loaded, findings, coverage, DEFAULT_THRESHOLD, [tag])
    return Report.objects.create(run=run, tag=tag, coverage="%g" % coverage,
                                 data=_scrubbed(data))


def _refresh_for_report(job: Job, product: Product, active: Sequence[Finding],
                        client: DojoClient) -> None:
    """A history that cannot be refreshed does not cost the report."""
    try:
        with _noting_refresh(job):
            jobs.report_progress(job, "Frage den Stand der geschlossenen Findings ab")
            refresh_closures(product, active, client,
                             lambda text: jobs.report_progress(job, text))
    except Exception:
        pass  # noted


def start_report(run: Run, tag: str, coverage: float, image_digest: Optional[str]) -> Job:
    """Raises jobs.Busy."""
    def work(job: Job) -> None:
        create_report(job, run, tag, coverage, image_digest)
        _check_after_report(job)

    return jobs.start(run.product, "bericht", work)


# --- the check of the environments ----------------------------------------------

_NO_PODS = "keine laufenden Pods"
_CHECK_LOST = "Das Ergebnis der Prüfung ließ sich nicht speichern"


def _target_name(target: Target) -> str:
    name = "Ziel %s/%s" % (target.context, target.namespace)
    return "%s (%s)" % (name, target.selector) if target.selector else name


def _read_environment(reader: ClusterReader, targets: Sequence[Target], ignored: Sequence[str],
                      progress: Callable[[int, int, str], None]
                      ) -> Tuple[Optional[List[dict]], str]:
    """``(PackageSets as dicts, "")``, or ``(None, why)`` if a target cannot be read."""
    contexts = {}  # namespace -> contexts it is read in
    for target in targets:
        contexts.setdefault(target.namespace, set()).add(target.context)
    sets, errors = [], []
    for target in targets:
        try:
            found = reader.read_target(target, ignored, progress)
        except Exception as exc:  # whatever it is: an older check must not stay
            reason = str(exc)
            if not isinstance(exc, jobs.KNOWN_ERRORS):
                jobs.print_traceback()
                reason = jobs.UNEXPECTED
            errors.append("%s: %s" % (_target_name(target), reason))
            continue
        if not found:
            # it must not vanish behind the containers of another target
            found = [PackageSet(_target_name(target), None, None,
                                {"rpm": _NO_PODS, "pypi": _NO_PODS}, [])]
        elif len(targets) > 1:  # pods of two targets can have the same name
            prefix = target.namespace
            if len(contexts[prefix]) > 1:
                prefix = "%s/%s" % (target.context, prefix)
            for one in found:
                one.label = "%s/%s" % (prefix, one.label)
        sets.extend(found)
    if errors:
        return None, clients.scrub("; ".join(errors))
    return _scrubbed([s.to_dict() for s in sets]), ""


def _store_check(environment_id: int, signature: str, sets: Optional[list],
                 error: str, read_from: datetime) -> None:
    """The new check replaces the older ones of the environment; its age counts
    from ``read_from``, not from now."""
    with transaction.atomic():
        if not Environment.objects.filter(pk=environment_id).exists():
            return  # deleted meanwhile
        check = EnvCheck.objects.create(environment_id=environment_id, signature=signature,
                                        sets=sets, error=error)
        # auto_now_add would take the time of storing
        EnvCheck.objects.filter(pk=check.pk).update(created=read_from)
        EnvCheck.objects.filter(environment_id=environment_id).exclude(pk=check.pk).delete()


def check_environments(job: Job, environments: Sequence[Environment]) -> None:
    """Read what is installed in each environment and store it as its EnvCheck.

    An environment that cannot be read gets a check with the reason.
    """
    reader = clients.cluster_reader()  # one for all: the same image is read once
    # before any pod is listed: a later environment may reuse what was read for an earlier one
    read_from = timezone.now()
    for number, one in enumerate(environments, 1):
        where = "Prüfe Umgebung %d von %d: %s" % (number, len(environments), one.tag)
        jobs.report_progress(job, where)

        def progress(number: int, total: int, name: str, where: str = where) -> None:
            jobs.report_progress(job, "%s, Pod %d von %d: %s" % (where, number, total, name))

        # targets, ignored containers and signature of one moment: if the
        # settings change from here on, this check does not count for them
        with transaction.atomic():
            environment = Environment.objects.filter(pk=one.pk).first()
            if environment is None:
                continue
            targets = [t.to_target() for t in environment.targets.all()]
            ignored = environment.ignored_containers
        signature = environment_signature(targets, ignored)
        sets, error = _read_environment(reader, targets, ignored, progress)
        _store_check(environment.pk, signature, sets, error, read_from)


def _check_after_report(job: Job) -> None:
    """The report exists by now; nothing here may take that back."""
    environments = []  # type: List[Environment]
    try:
        environments = list(job.product.environments.all())
        if environments:
            check_environments(job, environments)
    except Exception as exc:
        jobs.print_traceback()
        lost = not environments  # not even they could be read
        # an older check must not pass for the one that failed
        for environment in environments:
            try:
                _store_check(environment.pk, environment.signature(), None, jobs.UNEXPECTED,
                             timezone.now())
            except Exception:
                jobs.print_traceback()
                lost = True
        if lost:
            # nothing else would show it; saved with the end of the job
            job.message = clients.scrub("%s: %s" % (_CHECK_LOST, exc))


def start_check(product: Product) -> Job:
    """Raises jobs.Busy."""
    def work(job: Job) -> None:
        check_environments(job, list(job.product.environments.all()))

    return jobs.start(product, "pruefung", work)


@dataclass
class EnvState:
    """What the last check of an environment is worth now.

    ``checked`` is None if there is no check that counts. ``sets`` is None then,
    and also if the check failed, which ``error`` explains.
    """

    environment: Environment
    sets: Optional[List[PackageSet]]
    checked: Optional[datetime]
    error: str = ""

    @property
    def tag(self) -> str:
        return self.environment.tag

    @property
    def old(self) -> bool:
        """Older than allowed, or of an unknown age: the clock was changed since."""
        return self.checked is not None and not (
            timedelta(0) <= timezone.now() - self.checked <= CHECK_MAX_AGE)

    @property
    def ahead(self) -> bool:
        return self.checked is not None and self.checked > timezone.now()

    def result(self, kind: Optional[str], name: Optional[str],
               version: Optional[str]) -> EnvResult:
        if self.error:
            return EnvResult("unklar", (), "Prüfung fehlgeschlagen: %s" % self.error, ())
        return evaluate(kind, name, version, self.sets)


def environment_state(environment: Environment) -> EnvState:
    check = environment.checks.order_by("-pk").first()
    if check is None or check.signature != environment.signature():
        return EnvState(environment, None, None)
    if check.sets is None or check.error:
        return EnvState(environment, None, check.created, check.error or jobs.UNEXPECTED)
    return EnvState(environment, [PackageSet.from_dict(s) for s in check.sets], check.created)


def has_report(job: Job) -> bool:
    """Did this job of kind "bericht" store its report? Only one job runs at a time."""
    return Report.objects.filter(
        run__product=job.product_id, created__gte=job.started,
        created__lte=job.finished or timezone.now()).exists()


@dataclass
class UnfinishedCheck:
    job: Job  # the last one that should have checked
    behind: List[EnvState]  # the environments without a check since it started


def unfinished_check(product: Product,
                     states: Sequence[EnvState]) -> Optional[UnfinishedCheck]:
    """What the pages must say if an older check still counts; else None.

    Seen from the checks themselves, so it also holds if the job could not
    store its result or was cut off.
    """
    last = product.jobs.filter(kind__in=("bericht", "pruefung")).exclude(
        status=Job.RUNNING).order_by("-pk")
    # a report that never came into being had no check to do
    job = next((j for j in last
                if j.kind != "bericht" or j.status == Job.DONE or has_report(j)), None)
    # A job that ended well checked every environment it saw. One without a check
    # was added since, and one that looks old or ahead now is the clock's doing.
    if job is None or (job.status == Job.DONE and _CHECK_LOST not in job.message):
        return None
    behind = [s for s in states if s.checked is None or s.checked < job.started or s.ahead]
    return UnfinishedCheck(job, behind) if behind else None


# --- findings ---------------------------------------------------------------------

@dataclass
class FindingRow:
    id: str
    vuln_id: str
    severity: str
    title: str
    tags: List[str]
    evidence: List[str]
    url: str
    lock: str  # why it must not be closed as fixed; "" if it may be
    suggestion: str  # comment for "Behoben", "" if there is none
    shown: str  # the results on the page, to be sent with the form: _shown_results
    note: str = ""
    grade: str = ""
    sent: bool = False  # sent before, and nobody knows with what result
    sent_message: str = ""


@dataclass
class PackageRow:
    """The findings on one package, version and verdict.

    A finding without a package has a row of its own; ``title`` is set then.
    """

    kind: Optional[str]
    name: Optional[str]
    version: Optional[str]
    verdict: str
    findings: List[FindingRow] = field(default_factory=list)
    results: Dict[str, EnvResult] = field(default_factory=dict)  # by environment
    title: str = ""


@dataclass
class FindingsData:
    rows: List[PackageRow]
    environments: List[EnvState]  # in the order they were created
    left_out: int  # findings closed since the report; those only sent stay


def finding_url(product: Product, finding_id: str) -> str:
    """The page of a finding in DefectDojo."""
    return "%s/finding/%s" % (product.dojo_url, urllib.parse.quote(finding_id, safe=""))


def _closed_since(report: Report):
    """Closures since the report. One that a changed clock has misdated is not
    among them; then only DefectDojo says that the finding is closed."""
    return report.run.product.closures.filter(
        status=Closure.CLOSED, created__gt=report.created, created__lte=timezone.now())


def _unresolved(product: Product):
    """Closures sent with an unknown result, of any time: until that is known,
    their findings must not be sent again."""
    return product.closures.filter(status=Closure.SENT)


def _shown_results(entry: dict, results: Mapping[str, EnvResult]) -> str:
    """The state and versions in ``results`` (by environment) as one short value.

    A page carries it for each finding, so that a closing can tell whether the
    checks still say what the comment was written for.
    """
    text = json.dumps([entry["type"], entry["name"], entry["version"], sorted(
        [tag, result.state, list(result.versions)] for tag, result in results.items())])
    return hashlib.sha256(text.encode("ascii")).hexdigest()


def findings_of(report: Report) -> FindingsData:
    """The findings of a report as they stand now, with the results of the checks."""
    product = report.run.product
    # one JSON to parse per environment, however many findings there are
    states = [environment_state(e) for e in
              product.environments.order_by("pk").prefetch_related("targets")]
    environments = [s.tag for s in states]
    plain = {p.tag for p in product.plain_tags.all()}
    closed = set(_closed_since(report).values_list("finding_id", flat=True))
    unresolved = dict(_unresolved(product).order_by("pk").values_list("finding_id", "message"))

    rows, known = [], {}  # known: (kind, name, version) -> results by environment
    by_key = {}  # type: Dict[tuple, Tuple[PackageRow, List[dict]]]
    left_out = 0
    for number, entry in enumerate(report.data["findings"]):
        if entry["finding_id"] in closed:
            left_out += 1
            continue
        kind, name, version = entry["type"], entry["name"], entry["version"]
        key = (kind, name, version, entry["urteil"])
        if not kind or not name:
            key = (number,)
        if key not in by_key:
            row = PackageRow(kind, name, version, entry["urteil"],
                             title="" if kind and name else entry["title"])
            by_key[key] = (row, [])
            rows.append(row)
        by_key[key][1].append(entry)

    for row, entries in by_key.values():
        package = (row.kind, row.name, row.version)
        results = known.setdefault(package, {})
        tags = {tag for entry in entries for tag in entry["tags"]}
        for state in states:
            if state.tag in tags:
                if state.tag not in results:
                    results[state.tag] = state.result(*package)
                row.results[state.tag] = results[state.tag]
        for entry in entries:
            own = {tag: row.results[tag] for tag in entry["tags"] if tag in row.results}
            suggestion = ""
            if row.name and row.version:
                suggestion = comment_line(row.name, row.version, own)
            row.findings.append(FindingRow(
                id=entry["finding_id"], vuln_id=entry["vuln_id"], severity=entry["severity"],
                title=entry["title"], tags=entry["tags"], evidence=entry["beleg"],
                url=finding_url(product, entry["finding_id"]),
                lock=lock_reason(entry["tags"], environments, plain, own),
                suggestion=suggestion, shown=_shown_results(entry, own),
                note=entry["hinweis"], grade=entry["beleg_guete"],
                sent=entry["finding_id"] in unresolved,
                sent_message=unresolved.get(entry["finding_id"], "")))
    return FindingsData(rows, states, left_out)


# --- closing ------------------------------------------------------------------------

_FIXED = REASONS[0]
_TOO_OLD = "Die Prüfung ist inzwischen älter als 60 Minuten"
_AHEAD = "Der Zeitpunkt der Prüfung liegt in der Zukunft"
_UNRESOLVED = ("Ergebnis unbekannt: Das Finding wurde schon einmal abgeschickt. Sieh in "
               "DefectDojo nach.")
_CHANGED = ("Die Prüfung ergibt inzwischen etwas anderes (%s). Sieh dir den Kommentar noch "
            "einmal an.")
# the page shows the environments of the report, so looking again would not help
_NEW_ENVIRONMENTS = (" Das Finding hat seit dem Bericht weitere Umgebungen bekommen (%s). "
                     "Erstell dafür einen neuen Bericht.")
_NOT_REPEATED = ("Die wiederholte Prüfung wurde nicht gespeichert, oder die Umgebung wurde "
                 "inzwischen geändert")


class _Stop(Exception):
    """Nothing more may be sent: the database cannot be written, or DefectDojo
    refuses the token."""


def _package_text(kind: Optional[str], name: Optional[str], version: Optional[str]) -> str:
    if not name and not version:
        return "ohne Paketangabe"
    return " ".join(p for p in ("/".join(p for p in (kind, name) if p), version) if p)


def _difference(entry: dict, now: DojoFinding) -> str:
    """Why the finding is no longer the one of the report; "" if it is."""
    if not now.active:
        return "Das Finding ist in DefectDojo nicht mehr aktiv."
    before = (entry["type"], entry["name"], entry["version"])
    # the report went through the same scrubbing
    after = tuple(_scrubbed([now.finding.type, now.finding.name, now.finding.version]))

    def key(kind, name, version):
        return (kind, normalize_name(kind, name) if name else None, version)

    if key(*before) == key(*after):
        return ""
    return "Das Finding nennt inzwischen etwas anderes als der Bericht: %s statt %s." % (
        _package_text(*after), _package_text(*before))


class _Closing:
    """One order: the chosen findings of a report, one reason, one comment.

    ``shown`` is what the page showed of the checks: finding id to FindingRow.shown.
    """

    def __init__(self, job: Job, report: Report, entries: List[dict], reason: str,
                 comment: str, shown: Mapping[str, str]) -> None:
        self._job, self._report, self._entries = job, report, entries
        self._product = report.run.product
        self._reason, self._comment, self._shown = reason, comment, shown
        self._client = clients.dojo_client(self._product.dojo_url)
        self._pending = list(entries)  # those without a row of this job
        # environments whose check is repeated by this job, and since when
        self._repeated = set()  # type: Collection[int]
        self._repeated_since = None  # type: Optional[datetime]
        self._repeat_error = ""

    def run(self) -> None:
        total = len(self._entries)
        try:
            findings = []
            for number, entry in enumerate(self._entries, 1):
                self._progress("Lese Finding %d von %d" % (number, total))
                findings.append(self._read(entry))
            if self._reason == _FIXED:
                self._repeat_checks({tag for f in findings if f for tag in f.finding.tags})
            for number, entry in enumerate(self._entries, 1):
                if entry in self._pending:
                    self._progress("Finding %d von %d" % (number, total))
                    self._close(entry)
        except _Stop as stop:
            left = len(self._pending)
            text = str(stop)
            if left:
                text += " %s nicht versucht." % ("1 Finding wurde" if left == 1
                                                 else "%d Findings wurden" % left)
            raise ValueError(text)

    def _progress(self, text: str) -> None:
        try:
            jobs.report_progress(self._job, text)
        except Exception as exc:
            jobs.print_traceback()
            raise _Stop("Der Stand ließ sich nicht speichern: %s." % exc)

    def _read(self, entry: dict) -> Optional[DojoFinding]:
        """The finding as it is now; None if it cannot be closed, which is stored."""
        try:
            now = self._client.finding(entry["finding_id"])
        except DojoError as exc:
            if exc.status == 401:
                raise _Stop(str(exc))
            self._store(entry, Closure.FAILED, "Das Finding ließ sich nicht lesen. %s" % exc)
            return None
        difference = _difference(entry, now)
        if difference:
            self._store(entry, Closure.SKIPPED, difference)
            return None
        return now

    def _repeat_checks(self, tags: Collection[str]) -> None:
        """Check the environments again whose last check does not count or is too old."""
        self._repeated_since = timezone.now()
        try:
            states = [environment_state(e) for e in self._product.environments.order_by("pk")
                      if e.tag in tags]
            repeat = [s.environment for s in states if s.checked is None or s.error or s.old]
            self._repeated = {e.pk for e in repeat}
            if repeat:
                check_environments(self._job, repeat)
        except Exception as exc:  # not a reason to stop: without a new check they lock
            jobs.print_traceback()
            self._repeat_error = "Die Prüfung ließ sich nicht wiederholen: %s" % exc

    def _judge(self, entry: dict, now: Finding) -> Tuple[str, dict]:
        """``(why it must not be closed or "", evidence)``, from the settings, the
        checks and the tags of this moment."""
        fixed = self._reason == _FIXED
        states = [environment_state(e) for e in
                  self._product.environments.order_by("pk").prefetch_related("targets")]
        plain = {p.tag for p in self._product.plain_tags.all()}
        results, evidence = {}, {}
        on_page = {}  # what the page would show now: the environments of the report
        for state in states:
            if state.tag not in now.tags and state.tag not in entry["tags"]:
                continue
            result = state.result(now.type, now.name, now.version)
            if state.tag in entry["tags"]:
                on_page[state.tag] = result
            if state.tag not in now.tags:
                continue
            if fixed:
                result = self._counting(state, result)
            results[state.tag] = result
            evidence[state.tag] = {
                "state": result.state, "versions": list(result.versions),
                "detail": result.detail, "unreadable": list(result.unreadable),
                "checked": state.checked.isoformat() if state.checked else None}
        lock = ""
        if fixed:
            lock = (lock_reason(now.tags, [s.tag for s in states], plain, results)
                    or self._change(entry, on_page, results))
        return lock, {"required": fixed, "version": now.version, "tags": list(now.tags),
                      "plain_tags": [t for t in now.tags if t in plain],
                      "environments": evidence}

    def _change(self, entry: dict, on_page: Mapping[str, EnvResult],
                results: Mapping[str, EnvResult]) -> str:
        """What the checks say now, if the page the order came from did not show it."""
        added = [tag for tag in results if tag not in on_page]
        if not added and self._shown.get(entry["finding_id"]) == _shown_results(entry, on_page):
            return ""
        text = _CHANGED % "; ".join("%s: %s" % (tag, _result_text(r.state, r.versions, "ist"))
                                    for tag, r in {**on_page, **results}.items())
        return text + _NEW_ENVIRONMENTS % ", ".join(added) if added else text

    def _counting(self, state: EnvState, result: EnvResult) -> EnvResult:
        """``result``, unless its check must not be relied on."""
        if state.environment.pk in self._repeated and (
                state.checked is None or state.checked < self._repeated_since):
            return replace(result, state="unklar", detail=self._repeat_error or _NOT_REPEATED)
        if state.old and result.state in ("weg", "neuer"):
            return replace(result, state="unklar", detail=_AHEAD if state.ahead else _TOO_OLD)
        return result

    def _close(self, entry: dict) -> None:
        now = self._read(entry)
        if now is None:
            return
        try:
            # one transaction: the settings cannot change between decision and row
            with transaction.atomic():
                same = {"finding_id": entry["finding_id"]}
                if _unresolved(self._product).filter(**same).exists():
                    lock, evidence = _UNRESOLVED, {}
                elif _closed_since(self._report).filter(**same).exists():
                    lock, evidence = ("Das Finding wurde seit diesem Bericht schon geschlossen. "
                                      "Ist es noch offen, erstell einen neuen Bericht."), {}
                else:
                    lock, evidence = self._judge(entry, now.finding)
                row = self._create(entry, Closure.SKIPPED if lock else Closure.SENT, lock,
                                   evidence)
        except DatabaseError as exc:
            raise self._not_stored(entry, exc)
        except Exception:
            jobs.print_traceback()
            self._store(entry, Closure.FAILED, "Nicht abgeschickt. %s" % jobs.UNEXPECTED)
            return
        self._pending.remove(entry)
        if not lock:
            self._send(entry, row)

    def _send(self, entry: dict, row: Closure) -> None:
        try:
            result = self._client.close(entry["finding_id"], self._reason, self._comment)
        except Exception:  # nobody knows how far it got
            jobs.print_traceback()
            result = CloseResult(False, "Stand unklar. %s" % jobs.UNEXPECTED, unclear=True)
        status = (Closure.CLOSED if result.ok else Closure.SENT if result.unclear
                  else Closure.FAILED)
        try:
            Closure.objects.filter(pk=row.pk).update(status=status,
                                                     message=clients.scrub(result.message))
        except Exception as exc:
            jobs.print_traceback()
            raise _Stop("%s wurde abgeschickt, das Ergebnis ließ sich aber nicht speichern: %s. "
                        "Das Ergebnis war: %s" % (closure_label(row), exc, result.message))
        if result.token_refused:
            raise _Stop("DefectDojo lehnt den Token ab (HTTP 401).")

    def _create(self, entry: dict, status: str, message: str, evidence: dict) -> Closure:
        return Closure.objects.create(
            product=self._product, job=self._job, finding_id=entry["finding_id"],
            vuln_id=entry["vuln_id"], package=entry["name"] or "",
            version=entry["version"] or "", reason=self._reason, comment=self._comment,
            evidence=_scrubbed(evidence), status=status, message=clients.scrub(message))

    def _store(self, entry: dict, status: str, message: str) -> None:
        """The row of a finding that is not sent."""
        try:
            self._create(entry, status, message, {})
        except Exception as exc:
            raise self._not_stored(entry, exc)
        self._pending.remove(entry)

    def _not_stored(self, entry: dict, error: Exception) -> _Stop:
        jobs.print_traceback()
        return _Stop("%s wurde nicht abgeschickt, weil sich das nicht speichern ließ: %s."
                     % (_label(entry["vuln_id"], entry["name"], entry["finding_id"]), error))


def close_findings(job: Job, report: Report, finding_ids: Sequence[str], reason: str,
                   comment: str, shown: Mapping[str, str]) -> None:
    """Close the findings in DefectDojo, one after the other, each at most once.

    Every finding gets a Closure with what became of it, and it is written
    before anything is sent. ``shown`` maps the findings to what the page showed
    of the checks (FindingRow.shown): "Behoben" closes only what is still like
    that, because the comment was written for it. Raises DojoError or ValueError
    if the rest was not tried.
    """
    wanted = set(finding_ids)
    entries = {e["finding_id"]: e for e in report.data["findings"] if e["finding_id"] in wanted}
    if (not wanted or len(entries) != len(wanted) or reason not in REASONS
            or not comment.strip() or clients.contains_token(comment)):
        raise ValueError("Der Auftrag passt nicht zum Bericht. Es wurde nichts geschlossen.")
    chosen = [entries[i] for i in dict.fromkeys(finding_ids)]
    _Closing(job, report, chosen, reason, comment, shown).run()


def start_closing(report: Report, finding_ids: Sequence[str], reason: str, comment: str,
                  shown: Mapping[str, str]) -> Job:
    """Raises jobs.Busy."""
    return jobs.start(
        report.run.product, "schliessen",
        lambda job: close_findings(job, report, finding_ids, reason, comment, shown))


def _label(vuln_id: str, package: Optional[str], finding_id: str) -> str:
    text = vuln_id or "Finding %s" % finding_id
    return "%s (%s)" % (text, package) if package else text


def closure_label(closure: Closure) -> str:
    """What a page calls the finding of a closure."""
    return _label(closure.vuln_id, closure.package, closure.finding_id)


@dataclass
class ClosingResults:
    """The findings of a closing with one outcome, by message."""

    title: str
    failed: bool
    messages: List[Tuple[str, List[Tuple[str, str]]]]  # message, [(label, url)]


@dataclass
class ClosingSummary:
    job: Job
    reason: str
    closed: int
    others: List[ClosingResults]
    open: Dict[str, str]  # finding id -> why it was not closed


def last_closing(product: Product) -> Optional[ClosingSummary]:
    """What the last closing did; None if there is a report since, or while it runs."""
    job = product.jobs.filter(kind="schliessen").order_by("-pk").first()
    if (job is None or job.status == Job.RUNNING
            or Report.objects.filter(run__product=product, created__gt=job.started,
                                     created__lte=timezone.now()).exists()):
        return None
    rows = list(job.closures.order_by("pk"))
    others = []
    for status, title in ((Closure.SENT, "unklar, in DefectDojo nachsehen"),
                          (Closure.FAILED, "fehlgeschlagen"),
                          (Closure.SKIPPED, "übersprungen")):
        messages = {}  # type: Dict[str, List[Tuple[str, str]]]
        for row in rows:
            if row.status == status:
                messages.setdefault(row.message, []).append(
                    (closure_label(row), finding_url(product, row.finding_id)))
        if messages:
            count = sum(len(found) for found in messages.values())
            others.append(ClosingResults("%d %s" % (count, title), status == Closure.FAILED,
                                         list(messages.items())))
    return ClosingSummary(
        job, rows[0].reason if rows else "",
        sum(1 for r in rows if r.status in (Closure.CLOSED, Closure.REOPENED)), others,
        {r.finding_id: r.message for r in rows if r.status in (Closure.FAILED, Closure.SKIPPED)})


# --- history ----------------------------------------------------------------------

REFRESH_FAILED = "Der Stand der geschlossenen Findings ließ sich nicht aktualisieren"
# A finding still open may be closed a while after the request: DefectDojo, or a
# proxy before it, can take long. Only after this time it counts as not closed.
_NOT_EFFECTIVE_AFTER = timedelta(minutes=10)
# The entries that say something about the finding as it is now.
_ASKABLE = (Closure.CLOSED, Closure.SENT, Closure.REOPENED)
_NOT_READ = "Der Stand ließ sich nicht lesen."
_ORDERS_PER_PAGE = 50


def _newest_askable(product: Product, **filters):
    """``{"finding_id": ..., "newest": pk}`` of the newest askable entry per finding."""
    return (product.closures.filter(status__in=_ASKABLE, **filters)
            .values("finding_id").annotate(newest=Max("pk")))


def has_closures_to_ask(product: Product) -> bool:
    return product.closures.filter(status__in=_ASKABLE).exists()


def refresh_closures(product: Product, active: Sequence[Finding], client: DojoClient,
                     progress: Optional[Callable[[str], None]] = None) -> int:
    """Bring the history up to date; returns how many findings are newly reopened.

    ``active`` are all active findings of the product. Only the newest askable
    entry of a finding changes. That a finding is missing from the list does not
    say that it is closed (deleted, moved, or the token sees less), so a change
    to "closed" needs the finding itself. Reads only; raises DojoError if the
    token is refused or DefectDojo stops answering, after what the list says is
    stored.
    """
    open_ids = {finding.id for finding in active}
    newest = _newest_askable(product).values("newest")  # a subquery, however many
    rows = list(product.closures.filter(pk__in=newest).order_by("pk"))
    sent = [r for r in rows if r.status == Closure.SENT]
    missing = [r for r in rows
               if r.status == Closure.REOPENED and r.finding_id not in open_ids]
    reads = _SingleReads(client, len(sent) + len(missing), progress)
    # first: a sent entry that failed leaves an older one as the newest of its finding
    for row in sent:
        _resolve(row, reads)

    reopened = 0
    now = timezone.now()
    missing = []
    with transaction.atomic():
        newest = _newest_askable(product).values("newest")
        for row in (product.closures.filter(pk__in=newest)
                    .exclude(pk__in=[r.pk for r in sent]).order_by("pk")):
            # what was just read of the finding itself counts more than the list
            is_open = reads.active.get(row.finding_id, row.finding_id in open_ids or None)
            changes = {}  # type: Dict[str, Any]
            if is_open:
                reopened += row.status == Closure.CLOSED
                changes = {"status": Closure.REOPENED, "checked": now,
                           "message": _without_read_error(row.message)}
            elif is_open is False:
                changes = {"status": Closure.CLOSED, "checked": now}
            elif row.status == Closure.REOPENED:
                missing.append(row)
            elif open_ids:  # an empty list says nothing about a finding
                changes = {"checked": now}
            if changes:
                Closure.objects.filter(pk=row.pk).update(**changes)
    for row in missing:
        _reread(row, reads)
    reads.finish()
    return reopened


class _SingleReads:
    """Reads findings one by one until that becomes pointless."""

    def __init__(self, client: DojoClient, total: int,
                 progress: Optional[Callable[[str], None]]) -> None:
        self._client, self._total, self._progress = client, total, progress
        self._number = 0
        self._stopped = None  # type: Optional[DojoError]
        self._left = 0
        self.active = {}  # type: Dict[str, bool]  # by finding id, of those read

    def read(self, finding_id: str) -> Optional[DojoFinding]:
        """None if it was not asked for; raises DojoError if it cannot be read."""
        self._number += 1
        if self._stopped:
            self._left += 1
            return None
        if self._progress:
            self._progress("Stand %d von %d" % (self._number, self._total))
        try:
            state = self._client.finding(finding_id)
        except DojoError as exc:
            if exc.status == 401 or exc.no_answer:
                self._stopped = exc
            if exc.status == 401:
                return None
            raise
        self.active[finding_id] = state.active
        return state

    def finish(self) -> None:
        """Raises if the token was refused or DefectDojo did not answer."""
        if self._stopped is None:
            return
        if self._stopped.status == 401 or not self._left:
            raise self._stopped
        raise DojoError("%s %s nicht nachgefragt." % (
            self._stopped, "1 Finding wurde" if self._left == 1
            else "%d Findings wurden" % self._left))


def _without_read_error(message: str) -> str:
    return "" if message.startswith(_NOT_READ) else message


def _update(row: Closure, status: str, message: str) -> None:
    """The result of a single read; ``checked`` is the time of the question."""
    Closure.objects.filter(pk=row.pk).update(status=status, message=clients.scrub(message),
                                             checked=timezone.now())


def _reread(row: Closure, reads: _SingleReads) -> None:
    """A reopened finding that the list of active ones does not have."""
    try:
        state = reads.read(row.finding_id)
    except DojoError as exc:
        _update(row, row.status, "%s %s" % (_NOT_READ, exc))
        return
    if state is not None:
        _update(row, row.status if state.active else Closure.CLOSED,
                _without_read_error(row.message))


def _resolve(row: Closure, reads: _SingleReads) -> None:
    """What became of a finding that was sent with an unknown result."""
    status, message = Closure.SENT, row.message
    try:
        state = reads.read(row.finding_id)
    except DojoError as exc:
        message = "%s %s" % (_NOT_READ, exc)
    else:
        if state is None:
            return
        age = timezone.now() - row.created
        if not state.active and state.marked_as(row.reason):
            status = Closure.CLOSED
            message = ("Beim Nachlesen war das Finding geschlossen. Ob dein Kommentar dort "
                       "steht, siehst du in DefectDojo.")
        elif not state.active:
            status = Closure.FAILED
            message = ("Das Finding ist in DefectDojo geschlossen, aber nicht als %s markiert. "
                       "Prüfe es dort." % row.reason)
        elif timedelta(0) <= age < _NOT_EFFECTIVE_AFTER:
            if message.startswith(_NOT_READ):  # it can be read now
                message = "Stand unklar: Das Finding ist noch aktiv."
        else:  # old enough, or of an unknown age: the clock was changed since
            status = Closure.FAILED
            message = ("Das Schließen ist nicht wirksam geworden: Das Finding ist noch aktiv. "
                       "Der Kommentar kann trotzdem schon gespeichert sein. Sieh in DefectDojo "
                       "nach, bevor du es erneut versuchst.")
    _update(row, status, message)


@contextmanager
def _noting_refresh(job: Job) -> Iterator[None]:
    """Stores on the job whether the refresh made inside worked."""
    def note(text: str) -> None:
        Job.objects.filter(pk=job.pk).update(refresh_note=clients.scrub(text))

    note("%s: Der Vorgang wurde unterbrochen." % REFRESH_FAILED)  # stays if cut off
    try:
        yield
    except Exception as exc:
        known = isinstance(exc, jobs.KNOWN_ERRORS + (DatabaseError,))
        if not known:
            jobs.print_traceback()
        note("%s: %s" % (REFRESH_FAILED, str(exc) if known else jobs.UNEXPECTED))
        raise
    note("")


def _refresh(job: Job) -> None:
    product = job.product
    with _noting_refresh(job):
        jobs.report_progress(job, "Lese die aktiven Findings")
        client = clients.dojo_client(product.dojo_url)
        active = client.active_findings(product.dojo_id)
        store_tags(product, active)
        jobs.report_progress(job, "Frage den Stand der geschlossenen Findings ab")
        refresh_closures(product, active, client,
                         lambda text: jobs.report_progress(job, text))


def start_refresh(product: Product) -> Job:
    """Raises jobs.Busy."""
    return jobs.start(product, "verlauf", _refresh)


def refresh_problem(product: Product) -> str:
    """Why the latest refresh failed; "" if it did not."""
    job = (product.jobs.filter(refresh_note__isnull=False).exclude(status=Job.RUNNING)
           .order_by("-pk").first())
    return job.refresh_note if job else ""


def _result_text(state: str, versions: Sequence[str], verb: str) -> str:
    """The result of one environment in words; ``verb`` is "ist" or "war"."""
    if state == "weg":
        return "nicht installiert"
    if state == "neuer":
        return "neuer, installiert %s %s" % (verb, ", ".join(versions))
    if state == "noch_da":
        return "noch da (%s)" % (", ".join(versions) or "Version unbekannt")
    return "nicht prüfbar"


@dataclass
class EnvEvidence:
    tag: str
    state: str
    versions: List[str]
    detail: str
    unreadable: List[str]
    checked: Optional[datetime]

    @property
    def text(self) -> str:
        return _result_text(self.state, self.versions, "war")


@dataclass
class Entry:
    """One closure, ready for the page."""

    closure: Closure
    url: str
    environments: List[EnvEvidence]
    superseded: bool  # a newer entry of the finding says how it is now
    # from when on a finding that is still active counts as not closed
    resolvable: Optional[datetime]


@dataclass
class Order:
    """The entries of one closing, or one entry whose job is gone."""

    created: datetime
    reason: str
    comment: str
    entries: List[Entry]


def history(product: Product, number: Any) -> Tuple[Page, List[Order]]:
    """One page of the closings of a product, the newest first.

    ``number`` is what the address asks for, whatever it is. The number of
    database queries does not grow with the number of entries.
    """
    # a row without a job is an order of its own, told apart by its negative key
    groups = (product.closures
              .values(group=Coalesce("job_id", -F("pk"), output_field=IntegerField()))
              .annotate(newest=Max("pk")).order_by("-newest"))
    page = Paginator(groups, _ORDERS_PER_PAGE).get_page(number)
    keys = [g["group"] for g in page.object_list]
    rows = list(product.closures.filter(
        Q(job_id__in=[k for k in keys if k > 0])
        | Q(job_id=None, pk__in=[-k for k in keys if k < 0])).order_by("pk"))
    newest = {r["finding_id"]: r["newest"] for r in _newest_askable(
        product, finding_id__in=[r.finding_id for r in rows])}
    now = timezone.now()
    grouped = {}  # type: Dict[int, List[Closure]]
    for row in rows:
        grouped.setdefault(row.job_id or -row.pk, []).append(row)
    orders = []
    for key in keys:
        found = grouped.get(key)
        if not found:
            continue  # deleted meanwhile
        first = found[0]
        orders.append(Order(first.created, first.reason, first.comment, [
            _entry(product, row, row.pk < newest.get(row.finding_id, 0)
                   and row.status in _ASKABLE, now) for row in found]))
    return page, orders


def _entry(product: Product, row: Closure, superseded: bool, now: datetime) -> Entry:
    environments = []
    for tag, result in row.evidence.get("environments", {}).items():
        checked = result.get("checked")
        environments.append(EnvEvidence(
            tag, result["state"], result["versions"], result["detail"], result["unreadable"],
            datetime.fromisoformat(checked) if checked else None))
    resolvable = None
    if row.status == Closure.SENT and timedelta(0) <= now - row.created < _NOT_EFFECTIVE_AFTER:
        resolvable = row.created + _NOT_EFFECTIVE_AFTER
    return Entry(row, finding_url(product, row.finding_id), environments, superseded, resolvable)
