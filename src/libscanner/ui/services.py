"""What the pages do with DefectDojo, the cluster and the database."""
import hashlib
import json
import os
import time
from typing import Any, Callable, Iterable, List, Optional, Tuple

from django.conf import settings
from django.utils import timezone

from libscanner.collect import collect
from libscanner.findings import Finding
from libscanner.report import DEFAULT_THRESHOLD, report_of
from libscanner.rundir import InvalidRun, load_run
from libscanner.ui import clients, jobs
from libscanner.ui.models import ClusterTarget, Job, Product, Report, Run


# The settings page shows both lists on every call; asking takes a while.
_KEEP_SECONDS = 60
_PRODUCTS_TIMEOUT = 10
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
    findings = clients.dojo_client(product.dojo_url).active_findings(product.dojo_id)
    store_tags(product, findings)  # all of them, before the filter
    jobs.report_progress(job, "Bewerte die Findings")
    data = report_of(loaded, findings, coverage, DEFAULT_THRESHOLD, [tag])
    return Report.objects.create(run=run, tag=tag, coverage="%g" % coverage,
                                 data=_scrubbed(data))


def start_report(run: Run, tag: str, coverage: float, image_digest: Optional[str]) -> Job:
    """Raises jobs.Busy."""
    def work(job: Job) -> None:
        create_report(job, run, tag, coverage, image_digest)

    return jobs.start(run.product, "bericht", work)
