"""The pages."""
import ipaddress
import urllib.parse

from django.db import transaction
from django.db.models import Prefetch
from django.http import Http404, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.views.decorators.http import require_GET, require_POST, require_safe

from libscanner.kubectl import CollectError
from libscanner.verdict import SEVERITIES, VERDICTS
from libscanner.ui import clients, jobs, services
from libscanner.ui.dojo import REASONS, DojoError
from libscanner.ui.forms import (AddressForm, CloseForm, EnvironmentForm, PlainTagForm,
                                   ReportForm, RunForm, TargetFormSet)
from libscanner.ui.models import (ClusterTarget, Config, Environment, Job, PlainTag, Product,
                                  Report, Run, environment_signature)

# shown with a link to the settings: reloading would only send the POST again
_CHANGED = ("Die Umgebung wurde inzwischen geändert. Öffne die Einstellungen neu und trag "
            "deine Änderung noch einmal ein.")
_SWITCHED = "Das Produkt wurde inzwischen gewechselt. Es wurde nichts gespeichert."
_BUSY = "Es läuft schon ein Vorgang."
_SWITCHED_CHECK = "Das Produkt wurde inzwischen gewechselt. Es wurde nichts geprüft."
_SWITCHED_CLOSE = "Das Produkt wurde inzwischen gewechselt. Es wurde nichts geschlossen."
_SWITCHED_HISTORY = "Das Produkt wurde inzwischen gewechselt. Es wurde nichts abgefragt."
_NO_REPORT = ("Diesen Bericht gibt es für das gewählte Produkt nicht. Es wurde nichts "
              "geschlossen.")
_NEW_CHECK = "Die Prüfung ergibt inzwischen etwas anderes als auf der Seite davor. "
_VERDICT_NAMES = {"nicht_im_image": "Nicht im Image", "nie_angefasst": "Nie angefasst",
                  "geladen": "Geladen", "nicht_zuordenbar": "Nicht zuordenbar",
                  "nur_gelesen": "Nur gelesen"}
_VERDICT_HINTS = {
    "nicht_im_image": "Das gemessene Image enthält diese Version nicht. Hier lohnt sich das "
                      "Schließen am meisten.",
    "nie_angefasst": "Installiert, aber die App hat im Test keine Datei daraus geöffnet. "
                     "Kandidaten zum Entfernen aus dem Image.",
    "nicht_zuordenbar": "Zu wenig Belege für ein Urteil.",
    "nur_gelesen": "Die App hat Dateien daraus gelesen, im Test aber keinen Code daraus "
                   "benutzt.",
    "geladen": "Der Code wurde im Test benutzt. Diese zuerst beheben.",
}
# what a check cannot see, whatever the report says
_CHECK_GAPS = (
    "Workloads, die gerade nicht laufen (CronJobs), sieht die Prüfung nicht. Das gilt auch "
    "für Workloads, die auf null skaliert sind.",
    "Fertige Init-Container werden nicht gelesen: Steckt die alte Version noch in einem davon, "
    "läuft sie beim nächsten Start des Pods wieder.",
    "Container mit gleichem Image und gleichen Einstellungen werden nur einmal gelesen. "
    "Pakete, die erst beim Start eines Containers installiert werden oder auf einem Volume "
    "liegen, können dabei fehlen.",
    "Neuer heißt nicht, dass die Lücke behoben ist: Betrifft das CVE auch die neue Version, "
    "meldet der Scanner dafür ein eigenes Finding.",
)


# --- runs ------------------------------------------------------------------------

def _targets(product):
    """Every target of every environment of the product."""
    return list(ClusterTarget.objects.filter(environment__product=product)
                .select_related("environment__product")
                .order_by("environment__tag", "pk"))


def _valid_runs(product):
    return list(product.runs.filter(status=Run.VALID).order_by("-pk"))


def _target_choices(product, targets):
    """``(target, selector, container)`` to choose from, with what to prefill.

    A wrong prefill would collect from the wrong pods unnoticed: a selector is
    only taken from the target itself or from its own last run that got through.
    """
    of_target, of_environment = {}, {}
    for run in product.runs.exclude(status__in=(Run.FAILED, Run.ABORTED)).order_by("pk"):
        of_target[run.environment_tag, run.context, run.namespace] = (run.selector,
                                                                      run.container)
        of_environment[run.environment_tag] = run.container
    choices = []
    for target in targets:
        tag = target.environment.tag
        selector, container = of_target.get((tag, target.context, target.namespace),
                                            ("", of_environment.get(tag, "")))
        choices.append((target, target.selector or selector, container))
    return choices


def _verdicts(report):
    summary = report.data["zusammenfassung"]
    return [(v, _VERDICT_NAMES[v], summary[v]) for v in reversed(VERDICTS) if summary[v]]


def _runs_page(request, run_form=None, report_form=None, error=""):
    """The page of the runs; asks neither DefectDojo nor the cluster."""
    product = Config.load().product
    context = {"product": product, "error": error,
               "job": Job.objects.filter(status=Job.RUNNING).first(),
               "poll": request.method != "POST"}
    if product:
        targets = _target_choices(product, _targets(product))
        valid = _valid_runs(product)
        if run_form is None:
            initial = {}
            if len(targets) == 1:
                target, selector, container = targets[0]
                initial = {"target": str(target.pk), "selector": selector,
                           "container": container}
            run_form = RunForm(initial=initial)
        if report_form is None:
            initial = {"run": str(valid[0].pk), "tag": valid[0].environment_tag} if valid else {}
            report_form = ReportForm(initial=initial)
        runs = list(product.runs.order_by("-pk").select_related("job").prefetch_related(
            Prefetch("reports", Report.objects.order_by("-pk"))))
        for run in runs:
            run.shown_reports = [(r, _verdicts(r)) for r in run.reports.all()]
        last_job = product.jobs.filter(kind__in=("lauf", "bericht")).order_by("-pk").first()
        context.update(
            targets=targets, valid_runs=valid, runs=runs, run_form=run_form,
            report_form=report_form,
            # a page is reloaded when a job ends; what went wrong must be on it
            last_job=last_job,
            # while it runs, the note only says what stays if it is cut off
            history_problem=(last_job.refresh_note
                             if last_job and last_job.status != Job.RUNNING else ""))
        _add_unfinished_check(product, context)
    return render(request, "ui/laeufe.html", context)


def _add_unfinished_check(product, context):
    """The same notice as on the Findings page, also after a later run."""
    states = [services.environment_state(e) for e in product.environments.order_by("pk")]
    context["unfinished"] = services.unfinished_check(product, states)
    job = context["last_job"]
    # a failed job "bericht" with its report only missed the check, which the notice says
    if (job and job.kind == "bericht" and job.status in (Job.FAILED, Job.ABORTED)
            and services.has_report(job)):
        context["last_job"] = None


@require_safe
def laeufe(request):
    return _runs_page(request)


@require_POST
def new_run(request):
    product = Config.load().product
    if not product:
        return redirect("laeufe")
    form = RunForm(request.POST, targets=_targets(product))
    if not form.is_valid():
        return _runs_page(request, run_form=form)
    data = form.cleaned_data
    try:
        services.start_run(data["target"], data["selector"], data["container"])
    except jobs.Busy:
        return _runs_page(request, run_form=form, error=_BUSY)
    return redirect("laeufe")


@require_POST
def new_report(request):
    product = Config.load().product
    if not product:
        return redirect("laeufe")
    form = ReportForm(request.POST, runs=_valid_runs(product), known_tags=product.known_tags)
    if not form.is_valid():
        return _runs_page(request, report_form=form)
    data = form.cleaned_data
    try:
        services.start_report(data["run"], data["tag"], data["coverage"], data["image_digest"])
    except jobs.Busy:
        return _runs_page(request, report_form=form, error=_BUSY)
    return redirect("laeufe")


# --- findings ---------------------------------------------------------------------

def _chosen_report(wanted, product):
    """``(the report to show or None, all reports)``; 404 for one of another product."""
    reports = Report.objects.filter(run__product=product).order_by("-pk")
    if wanted is None:
        report = reports.select_related("run__product").first()
    elif wanted.isascii() and wanted.isdigit() and len(wanted) < 19:
        report = get_object_or_404(reports.select_related("run__product"), pk=int(wanted))
    else:
        raise Http404
    return report, list(reports.defer("data").select_related("run"))


def _severities(findings):
    """``(css class, "2 High")`` per severity, the worst first."""
    counts = {}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    order = sorted(counts, key=lambda s: (SEVERITIES.index(s) if s in SEVERITIES
                                          else len(SEVERITIES), s))
    return [(s if s in SEVERITIES else "", "%d %s" % (counts[s], s or "ohne Schwere"))
            for s in order]


def _shown_rows(data, verdict):
    """The rows of one verdict, ready for the columns of the environments."""
    rows = [r for r in data.rows if r.verdict == verdict]
    for row in rows:
        row.severities = _severities(row.findings)
        locked = sum(1 for f in row.findings if f.lock)
        row.locked = ("" if not locked else "gesperrt" if locked == len(row.findings)
                      else "%d von %d gesperrt" % (locked, len(row.findings)))
        row.unknown = sum(1 for f in row.findings if f.sent)
        row.cells = [(state.tag, row.results.get(state.tag)) for state in data.environments]
        for finding in row.findings:
            finding.severity_class = finding.severity if finding.severity in SEVERITIES else ""
    return rows


def _findings_page(request, error="", switched=False, form=None, report=None):
    """Asks neither DefectDojo nor the cluster.

    ``form`` is a refused CloseForm for ``report``: its input is on the page again.
    """
    product = Config.load().product
    context = {"product": product, "error": error,
               "job": Job.objects.filter(status=Job.RUNNING).first(),
               "poll": request.method != "POST"}
    if not product:
        return render(request, "ui/findings.html", context)
    # after a change of product the address still names a report of the old one
    query = request.GET.copy()
    if switched:
        query.pop("bericht", None)
    if report:
        query["bericht"] = str(report.pk)
    report, reports = _chosen_report(query.get("bericht"), product)
    closing = services.last_closing(product)
    context.update(report=report, reports=reports, query=query.urlencode(), closing=closing)
    if not report:
        states = [services.environment_state(e) for e in product.environments.order_by("pk")]
        context.update(environments=states,
                       unfinished=services.unfinished_check(product, states))
        return render(request, "ui/findings.html", context)

    data = services.findings_of(report)
    order = list(reversed(VERDICTS))  # "Nicht im Image" first
    counts = {v: sum(len(r.findings) for r in data.rows if r.verdict == v) for v in order}
    verdict = request.GET.get("urteil")
    if verdict not in order:
        verdict = next((v for v in order if counts[v]), order[0])
    rows = _shown_rows(data, verdict)
    for row in rows:
        for finding in row.findings:
            finding.not_closed = closing.open.get(finding.id, "") if closing else ""
    context.update(
        environments=data.environments, left_out=data.left_out, rows=rows,
        unfinished=services.unfinished_check(product, data.environments),
        total=sum(counts.values()), verdict=verdict,
        tabs=[(v, _VERDICT_NAMES[v], counts[v]) for v in order],
        hint=_VERDICT_HINTS[verdict], head=report.data["kopf"], gaps=_CHECK_GAPS,
        # the texts of the report are written for Markdown
        report_gaps=[g.replace("`kubectl exec`", "kubectl exec")
                     for g in report.data["kopf"]["luecken"]],
        # columns of the table: tick, package, severity, version, one per environment
        detail_span=1 + len(data.environments), columns=4 + len(data.environments))
    if form:
        ticked = form.data.getlist("finding")
        comment, note = _kept_comment(form, [f for row in rows for f in row.findings
                                             if f.id in ticked and not f.sent])
        context.update(ticked=ticked, reason=form.data.get("grund"), comment=comment,
                       error=" ".join(filter(None, (error, note))))
    return render(request, "ui/findings.html", context)


def _kept_comment(form, ticked):
    """``(comment, what to say about it)`` for the page of a refused CloseForm.

    The page carries what the checks say now. A comment written for another
    result must not be sent with that, so the current suggestion replaces it.
    """
    comment = form.data.get("kommentar", "")
    if clients.contains_token(comment):  # the token must not be on any page
        comment = ""
    if form.data.get("grund") in REASONS[1:] or all(form.shown(f.id) == f.shown for f in ticked):
        return comment, ""
    # as ui.js joins them
    current = "\n".join(dict.fromkeys(f.suggestion for f in ticked if f.suggestion))
    note = _NEW_CHECK + ("Im Kommentar steht jetzt der aktuelle Vorschlag." if current else
                         "Einen Vorschlag für den Kommentar gibt es dafür nicht.")
    before = comment.replace("\r\n", "\n").strip()
    if before and before != current:
        note += " Vorher stand dort: „%s“" % before
    return current, note


def _back_to_findings(request):
    kept = [(k, request.GET[k]) for k in ("bericht", "urteil") if k in request.GET]
    return redirect(reverse("findings") + ("?" + urllib.parse.urlencode(kept) if kept else ""))


@require_safe
def findings(request):
    return _findings_page(request)


@require_POST
def check_now(request):
    product = _current_product(request)
    if not product:
        return _findings_page(request, error=_SWITCHED_CHECK, switched=True)
    try:
        services.start_check(product)
    except jobs.Busy:
        return _findings_page(request, error=_BUSY)
    return _back_to_findings(request)


@require_POST
def close(request):
    product = _current_product(request)
    if not product:
        return _findings_page(request, error=_SWITCHED_CLOSE, switched=True)
    wanted = request.POST.get("bericht")
    ids = Report.objects.filter(run__product=product).values_list("pk", flat=True)
    pk = next((pk for pk in ids if str(pk) == wanted), None)
    if pk is None:
        return _findings_page(request, error=_NO_REPORT, switched=True)
    report = Report.objects.select_related("run__product").get(pk=pk)
    form = CloseForm(request.POST, report=report)
    if not form.is_valid():
        errors = [text for field in form.errors.values() for text in field]
        return _findings_page(request, error=" ".join(errors), form=form, report=report)
    data = form.cleaned_data
    try:
        services.start_closing(report, data["finding"], data["grund"], data["kommentar"],
                               {i: form.shown(i) for i in data["finding"]})
    except jobs.Busy:
        return _findings_page(request, error=_BUSY, form=form, report=report)
    return _back_to_findings(request)


# --- history ----------------------------------------------------------------------

def _history_page(request, error=""):
    """Asks neither DefectDojo nor the cluster."""
    product = Config.load().product
    context = {"product": product, "error": error,
               "job": Job.objects.filter(status=Job.RUNNING).first(),
               "poll": request.method != "POST"}
    if product:
        page, orders = services.history(product, request.GET.get("seite"))
        context.update(page=page, orders=orders, problem=services.refresh_problem(product),
                       can_refresh=services.has_closures_to_ask(product))
    return render(request, "ui/verlauf.html", context)


@require_safe
def verlauf(request):
    return _history_page(request)


@require_POST
def refresh_history(request):
    product = _current_product(request)
    if not product:
        return _history_page(request, error=_SWITCHED_HISTORY)
    if services.has_closures_to_ask(product):
        try:
            services.start_refresh(product)
        except jobs.Busy:
            return _history_page(request, error=_BUSY)
    return redirect("verlauf")


# --- settings --------------------------------------------------------------------

def _unencrypted(url: str) -> bool:
    """Would the token go over the network in the clear?"""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "http":
        return False
    host = parts.hostname or ""
    if host == "localhost" or host.endswith(".localhost"):
        return False
    try:
        return not ipaddress.ip_address(host).is_loopback
    except ValueError:
        return True


def _products(url: str, fresh: bool):
    """``(products of the DefectDojo, "")`` or ``(None, why not)``."""
    try:
        return services.products(url, fresh), ""
    except DojoError as exc:
        return None, clients.scrub(str(exc))


def _contexts(fresh: bool):
    """``(contexts of kubectl, "")`` or ``(None, why not)``."""
    try:
        return services.contexts(fresh), ""
    except CollectError as exc:
        return None, clients.scrub(str(exc))


def _environment_forms(prefix, data=None, environment=None, known_tags=(), tag=""):
    """The form and the target rows of one environment, new or existing.

    With ``data`` the rows get no initial values: Django skips an added row that
    equals its initial one, and saving would then drop that target.
    """
    initial, rows = {"ignored": "istio-proxy", "tag": tag}, []
    if environment:
        initial = {"ignored": ", ".join(environment.ignored_containers)}
    if environment and data is None:
        rows = [{"context": t.context, "namespace": t.namespace, "selector": t.selector}
                for t in environment.targets.all()]
    form = EnvironmentForm(data, prefix=prefix, initial=initial, known_tags=known_tags,
                           with_tag=environment is None)
    return form, TargetFormSet(data, prefix=prefix + "-ziel", initial=rows)


def _settings_page(request, address_form=None, new=None, changed=None, signatures=None,
                   error="", product_error="", reopen=False):
    """The settings page. ``new`` and ``changed`` (pk) carry forms with errors.

    ``signatures`` (pk) are those a refused request came with: its forms must not
    get fresh ones, or sending them again would overwrite what it did not see.
    """
    config = Config.load()
    product = config.product
    fresh = request.GET.get("neu") == "1"  # the link "Neu laden"
    context = {
        "config": config,
        "token_set": clients.token_is_set(),
        "unencrypted": _unencrypted(config.dojo_url),
        "address_form": address_form or AddressForm(initial={"dojo_url": config.dojo_url}),
        "error": error,
        "reopen": reopen,
        "products": None,
        "product_error": product_error,
        "job": Job.objects.filter(status=Job.RUNNING).first(),
        # a page that answers a POST is not reloaded, that would lose the input
        "poll": request.method != "POST",
    }
    if config.dojo_url:
        context["other_addresses"] = list(
            Product.objects.exclude(dojo_url=config.dojo_url).order_by("dojo_url")
            .values_list("dojo_url", flat=True).distinct())
        products, reason = _products(config.dojo_url, fresh)
        context["products"] = products
        context["product_error"] = product_error or reason
        if products is not None and product:
            names = dict(products)
            context["product_missing"] = product.dojo_id not in names
            if names.get(product.dojo_id, product.name) != product.name:
                product.name = names[product.dojo_id]
                product.save(update_fields=["name"])
    context["product"] = product
    if product:
        environments = list(product.environments.prefetch_related("targets"))
        plain = list(product.plain_tags.all())
        sorted_tags = {e.tag for e in environments} | {p.tag for p in plain}
        contexts, context_error = _contexts(fresh)
        changed, signatures = changed or {}, signatures or {}
        context.update(
            contexts=contexts,
            context_error=context_error,
            environments=[
                (e, *(changed.get(e.pk)
                      or _environment_forms("env%d" % e.pk, environment=e)),
                 signatures[e.pk] if e.pk in signatures else e.signature())
                for e in environments],
            new=new or _environment_forms(
                "neu", known_tags=product.known_tags, tag=request.GET.get("tag", "")),
            plain_tags=plain,
            unsorted_tags=[t for t in product.known_tags if t not in sorted_tags],
            last_tag_job=product.jobs.filter(kind="tags").order_by("-pk").first(),
        )
    return render(request, "ui/einstellungen.html", context)


@require_safe
def einstellungen(request):
    return _settings_page(request)


@require_POST
def save_address(request):
    form = AddressForm(request.POST)
    if not form.is_valid():
        return _settings_page(request, address_form=form)
    with transaction.atomic():
        config = Config.load()
        url = form.cleaned_data["dojo_url"]
        if url != config.dojo_url:
            config.dojo_url, config.product = url, None
            config.save()
            services.forget_lists()
    return redirect("einstellungen")


@require_POST
def choose_product(request):
    url = Config.load().dojo_url
    if not url or request.POST.get("adresse") != url:
        return _settings_page(request, error="Die Adresse wurde inzwischen geändert.")
    products, reason = _products(url, fresh=True)
    if products is None:
        return _settings_page(request, product_error=reason)
    chosen = [(i, name) for i, name in products if str(i) == request.POST.get("dojo_id")]
    if not chosen:
        return _settings_page(request, error="Wähle ein Produkt aus der Liste.")
    dojo_id, name = chosen[0]
    with transaction.atomic():
        config = Config.load()
        if config.dojo_url != url:
            return redirect("einstellungen")
        product, _ = Product.objects.update_or_create(
            dojo_url=url, dojo_id=dojo_id, defaults={"name": name})
        config.product = product
        config.save()
    try:
        services.start_tag_job(product)
    except jobs.Busy:
        pass  # the running job is on the page; "Tags neu laden" stays available
    return redirect("einstellungen")


def _current_product(request):
    """The chosen product, if the form was made for it, else None."""
    product = Config.load().product
    if product and request.POST.get("product") == str(product.pk):
        return product
    return None


def _save_environment(request, product, environment=None):
    """Create or change an environment from the POST data; else show the errors."""
    pk = environment.pk if environment else None
    signature = request.POST.get("signature", "")  # of the state the form was made from
    form, targets = _environment_forms("env%d" % pk if pk else "neu", request.POST,
                                       environment, known_tags=product.known_tags)
    valid = form.is_valid()
    if targets.is_valid() and valid:
        # Checked and written in one transaction, so that a tag is never both.
        # Nothing is rendered in here: that would hold the write lock.
        with transaction.atomic():
            if pk:
                # it may have been deleted meanwhile; saving would bring it back
                environment = Environment.objects.filter(pk=pk, product=product).first()
            else:
                environment = _new_environment(product, form)
            # Another tab may have saved since: what it added must not get lost.
            # Sending the stored state again (a double click) changes nothing.
            if (pk and environment and signature != environment.signature()
                    and environment_signature(targets.targets, form.cleaned_data["ignored"])
                    != environment.signature()):
                form.add_error(None, _CHANGED)
            if environment and not form.errors:
                environment.ignored_containers = form.cleaned_data["ignored"]
                environment.save()
                environment.targets.all().delete()
                ClusterTarget.objects.bulk_create(
                    ClusterTarget(environment=environment, context=t.context,
                                  namespace=t.namespace, selector=t.selector)
                    for t in targets.targets)
                return redirect("einstellungen")
        if pk and environment is None:
            return _settings_page(request, error="Die Umgebung wurde inzwischen gelöscht. Es "
                                                 "wurde nichts gespeichert.")
    if pk:
        return _settings_page(request, changed={pk: (form, targets)},
                              signatures={pk: signature})
    return _settings_page(request, new=(form, targets))


def _new_environment(product, form):
    """An unsaved environment with the tag of the form; None with an error if taken."""
    tag = form.cleaned_data["tag"]
    if product.environments.filter(tag=tag).exists():
        form.add_error("tag", "Die Umgebung „%s“ gibt es schon." % tag)
    elif product.plain_tags.filter(tag=tag).exists():
        form.add_error("tag", "Das Tag „%s“ ist als „keine Umgebung“ eingetragen. "
                              "Entferne es dort zuerst." % tag)
    else:
        return Environment(product=product, tag=tag)
    return None


@require_POST
def create_environment(request):
    product = _current_product(request)
    if not product:
        return _settings_page(request, error=_SWITCHED)
    return _save_environment(request, product)


@require_POST
def change_environment(request, pk):
    product = Config.load().product
    environment = get_object_or_404(Environment, pk=pk, product=product)
    return _save_environment(request, product, environment)


@require_POST
def delete_environment(request, pk):
    product = Config.load().product
    signature = request.POST.get("signature", "")
    with transaction.atomic():
        environment = get_object_or_404(Environment, pk=pk, product=product)
        stale = signature != environment.signature()
        if not stale:
            environment.delete()
    if stale:
        return _settings_page(request, error=_CHANGED, reopen=True,
                              signatures={pk: signature})
    return redirect("einstellungen")


@require_POST
def add_plain_tag(request):
    product = _current_product(request)
    if not product:
        return _settings_page(request, error=_SWITCHED)
    form = PlainTagForm(request.POST)
    if not form.is_valid():
        return _settings_page(request, error=" ".join(form.errors["tag"]))
    tag = form.cleaned_data["tag"]
    with transaction.atomic():  # render after it, not while it holds the write lock
        taken = product.environments.filter(tag=tag).exists()
        if not taken:
            PlainTag.objects.get_or_create(product=product, tag=tag)
    if taken:
        return _settings_page(request, error="Das Tag „%s“ ist eine Umgebung. Lösch die "
                                             "Umgebung zuerst." % tag)
    return redirect("einstellungen")


@require_POST
def delete_plain_tag(request, pk):
    get_object_or_404(PlainTag, pk=pk, product=Config.load().product).delete()
    return redirect("einstellungen")


@require_POST
def reload_tags(request):
    product = _current_product(request)
    if not product:
        return _settings_page(request, error=_SWITCHED)
    try:
        services.start_tag_job(product)
    except jobs.Busy:
        return _settings_page(request, error="Es läuft schon ein Vorgang. Warte, bis er "
                                             "fertig ist.")
    return redirect("einstellungen")


@require_GET
def job_state(request, pk):
    job = get_object_or_404(Job, pk=pk)
    return JsonResponse({"status": job.status, "progress": job.progress,
                         "message": job.message})
