"""The pages. All but the start page and the settings are placeholders for now."""
import ipaddress
import urllib.parse

from django.db import transaction
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_GET, require_POST, require_safe

from libscanner.kubectl import CollectError
from libscanner.ui import clients, jobs, services
from libscanner.ui.dojo import DojoError
from libscanner.ui.forms import AddressForm, EnvironmentForm, PlainTagForm, TargetFormSet
from libscanner.ui.models import ClusterTarget, Config, Environment, Job, PlainTag, Product

_PRODUCTS_TIMEOUT = 10
_SWITCHED = "Das Produkt wurde inzwischen gewechselt. Es wurde nichts gespeichert."


@require_safe
def laeufe(request):
    return render(request, "ui/laeufe.html")


def _placeholder(request, title):
    return render(request, "ui/placeholder.html", {"title": title})


@require_safe
def findings(request):
    return _placeholder(request, "Findings")


@require_safe
def verlauf(request):
    return _placeholder(request, "Verlauf")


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


def _products(url: str):
    """``(products of the DefectDojo, "")`` or ``(None, why not)``."""
    try:
        client = clients.dojo_client(url, timeout=_PRODUCTS_TIMEOUT)
        return [(i, clients.scrub(name)) for i, name in client.products()], ""
    except DojoError as exc:
        return None, clients.scrub(str(exc))


def _contexts():
    """``(contexts of kubectl, "")`` or ``(None, why not)``."""
    try:
        return clients.cluster_reader().contexts(), ""
    except CollectError as exc:
        return None, clients.scrub(str(exc))


def _environment_forms(prefix, data=None, environment=None, known_tags=(), tag=""):
    """The form and the target rows of one environment, new or existing."""
    initial, rows = {"ignored": "istio-proxy", "tag": tag}, []
    if environment:
        initial = {"ignored": ", ".join(environment.ignored_containers)}
        rows = [{"context": t.context, "namespace": t.namespace, "selector": t.selector}
                for t in environment.targets.all()]
    form = EnvironmentForm(data, prefix=prefix, initial=initial, known_tags=known_tags,
                           with_tag=environment is None)
    return form, TargetFormSet(data, prefix=prefix + "-ziel", initial=rows)


def _settings_page(request, address_form=None, new=None, changed=None, error="",
                   product_error=""):
    """The settings page. ``new`` and ``changed`` (pk) carry forms with errors."""
    config = Config.load()
    product = config.product
    context = {
        "config": config,
        "token_set": clients.token_is_set(),
        "unencrypted": _unencrypted(config.dojo_url),
        "address_form": address_form or AddressForm(initial={"dojo_url": config.dojo_url}),
        "error": error,
        "products": None,
        "product_error": product_error,
        "job": Job.objects.filter(status=Job.RUNNING).first(),
        # a page that answers a POST is not reloaded, that would lose the input
        "poll": request.method != "POST",
    }
    if config.dojo_url:
        products, reason = _products(config.dojo_url)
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
        contexts, context_error = _contexts()
        changed = changed or {}
        context.update(
            contexts=contexts,
            context_error=context_error,
            environments=[
                (e, *(changed.get(e.pk)
                      or _environment_forms("env%d" % e.pk, environment=e)))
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
    return redirect("einstellungen")


@require_POST
def choose_product(request):
    url = Config.load().dojo_url
    if not url or request.POST.get("adresse") != url:
        return _settings_page(request, error="Die Adresse wurde inzwischen geändert.")
    products, reason = _products(url)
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
    prefix = "env%d" % environment.pk if environment else "neu"
    form, targets = _environment_forms(prefix, request.POST, environment,
                                       known_tags=product.known_tags)
    valid = form.is_valid()
    if targets.is_valid() and valid:
        # checked and written in one transaction: a tag is never both
        with transaction.atomic():
            if environment is None:
                tag = form.cleaned_data["tag"]
                if product.environments.filter(tag=tag).exists():
                    form.add_error("tag", "Die Umgebung „%s“ gibt es schon." % tag)
                elif product.plain_tags.filter(tag=tag).exists():
                    form.add_error("tag", "Das Tag „%s“ ist als „keine Umgebung“ eingetragen. "
                                          "Entferne es dort zuerst." % tag)
                else:
                    environment = Environment(product=product, tag=tag)
            if not form.errors:
                environment.ignored_containers = form.cleaned_data["ignored"]
                environment.save()
                environment.targets.all().delete()
                ClusterTarget.objects.bulk_create(
                    ClusterTarget(environment=environment, context=t.context,
                                  namespace=t.namespace, selector=t.selector)
                    for t in targets.targets)
                return redirect("einstellungen")
    if environment:
        return _settings_page(request, changed={environment.pk: (form, targets)})
    return _settings_page(request, new=(form, targets))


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
    get_object_or_404(Environment, pk=pk, product=Config.load().product).delete()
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
    with transaction.atomic():
        if product.environments.filter(tag=tag).exists():
            return _settings_page(request, error="Das Tag „%s“ ist eine Umgebung. Lösch die "
                                                 "Umgebung zuerst." % tag)
        PlainTag.objects.get_or_create(product=product, tag=tag)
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
