"""What the web interface keeps in its database.

Settings, runs and closures belong to a product. A closure is the record of a
change in DefectDojo, so nothing that is deleted takes one with it.
"""
import hashlib
import json

from django.db import models

from libscanner.ui.cluster import Target

RUNNING = "laeuft"
ABORTED = "abgebrochen"


def _default_ignored() -> list:
    return ["istio-proxy"]


class Product(models.Model):
    dojo_url = models.TextField()
    dojo_id = models.IntegerField()
    name = models.TextField()
    known_tags = models.JSONField(default=list, blank=True)
    tags_loaded = models.DateTimeField(null=True, blank=True)  # None: never

    class Meta:
        constraints = [models.UniqueConstraint(fields=["dojo_url", "dojo_id"],
                                               name="product_once")]


class Config(models.Model):
    """The one row of settings that belong to no product."""

    dojo_url = models.TextField(blank=True)
    product = models.ForeignKey(Product, models.SET_NULL, null=True, blank=True,
                                related_name="+")

    @classmethod
    def load(cls) -> "Config":
        return cls.objects.get_or_create(pk=1)[0]


def environment_signature(targets, ignored) -> str:
    """Of targets (anything with context, namespace, selector) and ignored containers;
    their order does not count."""
    rows = sorted([t.context, t.namespace, t.selector] for t in targets)
    text = json.dumps([rows, sorted(set(ignored))])
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class Environment(models.Model):
    product = models.ForeignKey(Product, models.CASCADE, related_name="environments")
    tag = models.TextField()
    ignored_containers = models.JSONField(default=_default_ignored, blank=True)

    class Meta:
        ordering = ["tag"]
        constraints = [models.UniqueConstraint(fields=["product", "tag"],
                                               name="environment_once")]

    def signature(self) -> str:
        """Changes whenever a check of this environment would read something else."""
        return environment_signature(self.targets.all(), self.ignored_containers)


class ClusterTarget(models.Model):
    environment = models.ForeignKey(Environment, models.CASCADE, related_name="targets")
    # required: what the current context of kubectl is can change at any time
    context = models.TextField()
    namespace = models.TextField()
    selector = models.TextField(blank=True)

    class Meta:
        ordering = ["pk"]
        constraints = [models.CheckConstraint(condition=~models.Q(context=""),
                                              name="target_has_context")]

    def to_target(self) -> Target:
        return Target(self.context, self.namespace, self.selector)


class PlainTag(models.Model):
    """A tag that is known not to name an environment."""

    product = models.ForeignKey(Product, models.CASCADE, related_name="plain_tags")
    tag = models.TextField()

    class Meta:
        ordering = ["tag"]
        constraints = [models.UniqueConstraint(fields=["product", "tag"],
                                               name="plain_tag_once")]


class Job(models.Model):
    """One background job, see ``jobs``."""

    RUNNING = RUNNING
    DONE = "fertig"
    FAILED = "fehler"
    ABORTED = ABORTED
    STATUSES = [(s, s) for s in (RUNNING, DONE, FAILED, ABORTED)]

    product = models.ForeignKey(Product, models.PROTECT, related_name="jobs")
    kind = models.CharField(max_length=20)
    status = models.CharField(max_length=20, choices=STATUSES, default=RUNNING)
    progress = models.TextField(blank=True)
    message = models.TextField(blank=True)
    # of the refresh of the history: None if this job did none, "" if it worked. Not in
    # ``message``, which the error of the job replaces.
    refresh_note = models.TextField(null=True, blank=True)
    started = models.DateTimeField(auto_now_add=True)
    finished = models.DateTimeField(null=True, blank=True)

    class Meta:
        constraints = [models.UniqueConstraint(
            fields=["status"], condition=models.Q(status=RUNNING), name="one_running_job")]


def _known_status(statuses: list, name: str) -> models.CheckConstraint:
    return models.CheckConstraint(
        condition=models.Q(status__in=[s for s, _ in statuses]), name=name)


_RUN_STATUSES = [(s, s) for s in (RUNNING, "gueltig", "ungueltig", "fehler", ABORTED)]
_CLOSURE_STATUSES = [(s, s) for s in (
    "gesendet", "geschlossen", "fehlgeschlagen", "uebersprungen", "wieder_offen")]


class Run(models.Model):
    RUNNING = RUNNING
    VALID = "gueltig"
    INVALID = "ungueltig"
    FAILED = "fehler"
    ABORTED = ABORTED
    STATUSES = _RUN_STATUSES

    product = models.ForeignKey(Product, models.PROTECT, related_name="runs")
    job = models.ForeignKey(Job, models.SET_NULL, null=True, blank=True, related_name="runs")
    # copied from the target: an environment that changes later does not change a run
    environment_tag = models.TextField()
    context = models.TextField(blank=True)
    namespace = models.TextField(blank=True)
    selector = models.TextField(blank=True)
    container = models.TextField(blank=True)
    directory = models.TextField(blank=True)  # relative to UI_DATA_DIR
    status = models.CharField(max_length=20, choices=STATUSES, default=RUNNING)
    problems = models.JSONField(default=list, blank=True)
    pods = models.JSONField(default=list, blank=True)
    digests = models.JSONField(default=list, blank=True)  # of the images of the pods
    created = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [_known_status(_RUN_STATUSES, "run_status")]

    @property
    def unusable_digests(self) -> list:
        """The images of a valid run that no report can be made of; see its problems."""
        return [d for d in self.digests
                if any(p.startswith("Image %s: " % d) for p in self.problems)]


class Report(models.Model):
    run = models.ForeignKey(Run, models.CASCADE, related_name="reports")
    tag = models.TextField()
    coverage = models.TextField(blank=True)
    data = models.JSONField()  # the form of report.build_report
    created = models.DateTimeField(auto_now_add=True)


class EnvCheck(models.Model):
    """What was installed in an environment at one time."""

    environment = models.ForeignKey(Environment, models.CASCADE, related_name="checks")
    signature = models.CharField(max_length=64)  # Environment.signature() at that time
    sets = models.JSONField(null=True, blank=True)  # PackageSet.to_dict(); None: failed
    error = models.TextField(blank=True)
    created = models.DateTimeField(auto_now_add=True)


class Closure(models.Model):
    # written before the request to DefectDojo; if it stays, the result is unknown
    SENT = "gesendet"
    CLOSED = "geschlossen"
    FAILED = "fehlgeschlagen"
    SKIPPED = "uebersprungen"
    REOPENED = "wieder_offen"
    STATUSES = _CLOSURE_STATUSES

    product = models.ForeignKey(Product, models.PROTECT, related_name="closures")
    job = models.ForeignKey(Job, models.SET_NULL, null=True, blank=True,
                            related_name="closures")
    finding_id = models.TextField()
    vuln_id = models.TextField(blank=True)
    package = models.TextField(blank=True)
    version = models.TextField(blank=True)
    reason = models.TextField(blank=True)
    comment = models.TextField(blank=True)
    evidence = models.JSONField(default=dict, blank=True)
    status = models.CharField(max_length=20, choices=STATUSES)
    message = models.TextField(blank=True)
    created = models.DateTimeField(auto_now_add=True)
    checked = models.DateTimeField(null=True, blank=True)

    class Meta:
        constraints = [_known_status(_CLOSURE_STATUSES, "closure_status")]
