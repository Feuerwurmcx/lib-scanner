"""What the pages do with DefectDojo, the cluster and the database."""
import hashlib
import os
import time
from typing import Callable, Iterable, List, Tuple

from django.conf import settings
from django.utils import timezone

from libscanner.findings import Finding
from libscanner.ui import clients, jobs
from libscanner.ui.models import Job, Product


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
