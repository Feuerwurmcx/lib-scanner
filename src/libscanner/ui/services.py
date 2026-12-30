"""What the pages do with DefectDojo, the cluster and the database."""
from typing import Iterable

from libscanner.findings import Finding
from libscanner.ui import clients, jobs
from libscanner.ui.models import Job, Product


def store_tags(product: Product, findings: Iterable[Finding]) -> None:
    """Remember the tags of ``findings``, which are all active ones of the product."""
    tags = sorted({clients.scrub(tag) for finding in findings for tag in finding.tags})
    product.known_tags = tags
    Product.objects.filter(pk=product.pk).update(known_tags=tags)


def _load_tags(job: Job) -> None:
    product = job.product
    jobs.report_progress(job, "Lese die aktiven Findings")
    client = clients.dojo_client(product.dojo_url)
    store_tags(product, client.active_findings(product.dojo_id))


def start_tag_job(product: Product) -> Job:
    """Raises jobs.Busy."""
    return jobs.start(product, "tags", _load_tags)
