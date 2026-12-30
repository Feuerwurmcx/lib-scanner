import html
import re

import pytest
from django.test import Client

from conftest import DOJO_URL, make_product
from fake_dojo import fake_finding
from libscanner.ui import clients, jobs
from libscanner.ui.cluster import Target
from libscanner.ui.dojo import DojoError
from libscanner.ui.models import (ClusterTarget, Config, EnvCheck, Environment, Job, PlainTag,
                                  Product)

PAGE = "/einstellungen/"
HINT = ("Trag alle Namespaces ein, deren Images in dieses DefectDojo-Produkt gescannt werden. "
        "Einen fehlenden kann das Werkzeug nicht erkennen.")


def _page(client, path=PAGE):
    response = client.get(path)
    assert response.status_code == 200
    return response.content.decode()


def _config():
    return Config.load()


def _chosen(dojo, **fields):
    """A chosen product that lives in the FakeDojo."""
    return make_product(url=dojo.url, **fields)


def _env_data(product, targets, tag=None, ignored="istio-proxy", prefix="neu", delete=()):
    """The POST data of an environment form; targets are (context, namespace, selector)."""
    data = {"product": product.pk, prefix + "-ignored": ignored,
            prefix + "-ziel-TOTAL_FORMS": len(targets),
            prefix + "-ziel-INITIAL_FORMS": 0}
    if tag is not None:
        data[prefix + "-tag"] = tag
    for i, (context, namespace, selector) in enumerate(targets):
        row = "%s-ziel-%d-" % (prefix, i)
        data.update({row + "context": context, row + "namespace": namespace,
                     row + "selector": selector})
        if i in delete:
            data[row + "DELETE"] = "on"
    return data


def _targets(environment):
    return sorted((t.context, t.namespace, t.selector) for t in environment.targets.all())


def _make_env(product, tag="dev", namespace="NAMESPACE"):
    environment = Environment.objects.create(product=product, tag=tag)
    ClusterTarget.objects.create(environment=environment, namespace=namespace)
    return environment


# --- address and token -----------------------------------------------------------

def test_the_page_says_that_the_token_is_missing(client, db):
    assert "DEFECTDOJO_TOKEN ist nicht gesetzt" in _page(client)


def test_the_page_says_that_the_token_is_set_but_not_its_value(client, db, token):
    page = _page(client)
    assert "DEFECTDOJO_TOKEN ist gesetzt" in page and token not in page


@pytest.mark.parametrize("entered,saved", [
    ("  https://dojo.example/  ", "https://dojo.example"),
    ("https://dojo.example/dojo//", "https://dojo.example/dojo"),
    ("http://127.0.0.1:8080", "http://127.0.0.1:8080"),
])
def test_the_address_is_saved_without_spaces_and_slash(client, db, entered, saved):
    response = client.post(PAGE + "adresse/", {"dojo_url": entered})
    assert (response.status_code, response["Location"]) == (302, PAGE)
    assert _config().dojo_url == saved
    assert 'value="%s"' % saved in _page(client)


@pytest.mark.parametrize("entered", [
    "dojo.example", "ftp://dojo.example", "https://user:pw@dojo.example",
    "https://dojo.example/?a=1", "https://dojo.example/?", "https://dojo.example/#x",
    "https://dojo.example/#", "https://dojo .example", "https://dojo.example:abc",
])
def test_an_unusable_address_is_refused_and_shown_again(client, db, entered):
    response = client.post(PAGE + "adresse/", {"dojo_url": entered})
    assert response.status_code == 200
    page = response.content.decode()
    assert "DefectDojo-Adresse ist unbrauchbar" in page
    assert html.escape(entered) in page
    assert _config().dojo_url == ""


@pytest.mark.parametrize("url,warns", [
    ("http://dojo.example", True), ("http://10.1.2.3", True),
    ("https://dojo.example", False), ("http://localhost:8080", False),
    ("http://127.0.0.2", False), ("http://[::1]:8080", False),
])
def test_http_to_another_host_gets_a_warning(client, db, url, warns):
    client.post(PAGE + "adresse/", {"dojo_url": url})
    assert _config().dojo_url == url
    assert ("unverschlüsselt" in _page(client)) is warns


def test_a_new_address_drops_the_chosen_product_but_keeps_its_settings(client, db):
    product = make_product()
    _make_env(product)
    client.post(PAGE + "adresse/", {"dojo_url": DOJO_URL + "/"})
    assert _config().product == product  # the same address: nothing changes
    client.post(PAGE + "adresse/", {"dojo_url": "https://other.example"})
    assert _config().product is None
    assert Environment.objects.get().product == product


# --- products --------------------------------------------------------------------

def test_the_products_are_offered_by_name(client, db, dojo):
    client.post(PAGE + "adresse/", {"dojo_url": dojo.url})
    page = _page(client)
    select = page[page.index('<select name="dojo_id"'):]
    select = select[:select.index("</select>")]
    assert re.findall(r'<option value="(\d*)"[^>]*>([^<]*)<', select)[1:] == [
        ("1", "app"), ("2", "zweite")]
    assert 'name="dojo_id" type=' not in page and 'type="number"' not in page


def test_the_products_are_fetched_with_a_short_timeout(client, db, dojo, monkeypatch):
    seen = []
    real = clients.dojo_client

    def spy(url, **kwargs):
        seen.append(kwargs.get("timeout"))
        return real(url, **kwargs)

    monkeypatch.setattr(clients, "dojo_client", spy)
    client.post(PAGE + "adresse/", {"dojo_url": dojo.url})
    _page(client)
    assert seen == [10]


def test_other_pages_do_not_ask_defectdojo(client, db, dojo):
    _chosen(dojo)
    for path in ("/laeufe/", "/findings/", "/verlauf/"):
        _page(client, path)
    assert dojo.requests == []


def test_choosing_a_product_stores_it_and_loads_its_tags(client, job_db, dojo):
    dojo.findings = {i: fake_finding(i, tags=tags, product=2)
                     for i, tags in ((1, ["dev", "modul"]), (2, ["prod", "dev"]))}
    client.post(PAGE + "adresse/", {"dojo_url": dojo.url})
    response = client.post(PAGE + "produkt/", {"dojo_id": "2", "adresse": dojo.url})
    assert (response.status_code, response["Location"]) == (302, PAGE)
    jobs.wait_idle(10)
    product = _config().product
    assert (product.dojo_url, product.dojo_id, product.name) == (dojo.url, 2, "zweite")
    assert product.known_tags == ["dev", "modul", "prod"]
    assert [(j.kind, j.status) for j in Job.objects.all()] == [("tags", "fertig")]
    assert re.search(r'<option value="2" selected>zweite<', _page(client))


def test_the_name_of_the_product_is_refreshed(client, db, dojo):
    _chosen(dojo, name="alt")
    _page(client)
    assert Product.objects.get().name == "app"


@pytest.mark.parametrize("data", [{"dojo_id": "99"}, {"dojo_id": "x"}, {"dojo_id": ""}, {}])
def test_only_a_product_from_the_list_can_be_chosen(client, db, dojo, data):
    client.post(PAGE + "adresse/", {"dojo_url": dojo.url})
    response = client.post(PAGE + "produkt/", dict(data, adresse=dojo.url))
    assert "Wähle ein Produkt aus der Liste" in response.content.decode()
    assert _config().product is None and not Product.objects.exists()


def test_a_list_from_an_old_address_does_not_count(client, db, dojo):
    client.post(PAGE + "adresse/", {"dojo_url": dojo.url})
    response = client.post(PAGE + "produkt/", {"dojo_id": "1", "adresse": DOJO_URL})
    assert "Adresse wurde inzwischen geändert" in response.content.decode()
    assert _config().product is None


def test_a_failed_request_shows_the_reason_and_keeps_the_product(client, db, dojo):
    product = _chosen(dojo)
    dojo.status["products"] = 500
    page = _page(client)
    assert "DefectDojo antwortet mit HTTP 500" in page and "app" in page
    assert _config().product == product
    response = client.post(PAGE + "produkt/", {"dojo_id": "2", "adresse": dojo.url})
    assert "HTTP 500" in response.content.decode()
    assert _config().product == product


def test_without_token_the_product_stays_and_the_page_says_why(client, db):
    make_product()
    page = _page(client)
    assert "Die Umgebungsvariable DEFECTDOJO_TOKEN ist nicht gesetzt." in page
    assert "app" in page


@pytest.mark.parametrize("environment", ["", "  "])
def test_dojo_client_needs_a_token(monkeypatch, environment):
    monkeypatch.setenv("DEFECTDOJO_TOKEN", environment)
    with pytest.raises(DojoError, match="DEFECTDOJO_TOKEN ist nicht gesetzt"):
        clients.dojo_client(DOJO_URL)


def test_an_echoed_token_never_reaches_the_page_or_database(client, job_db, dojo, token):
    dojo.products = [(1, "app " + token)]
    dojo.findings = {1: fake_finding(1, tags=["tag-" + token])}
    client.post(PAGE + "adresse/", {"dojo_url": dojo.url})
    client.post(PAGE + "produkt/", {"dojo_id": "1", "adresse": dojo.url})
    jobs.wait_idle(10)
    assert token not in _page(client)
    product = Product.objects.get()
    assert token not in product.name + str(product.known_tags)
    dojo.status["products"] = 400
    dojo.error_body = "bad token " + token
    page = _page(client)
    assert "HTTP 400" in page and token not in page


def test_switching_the_product_shows_the_other_environments(client, db, dojo):
    first = _chosen(dojo)
    _make_env(first, namespace="eins")
    second = make_product(url=dojo.url, dojo_id=2, name="zweite", chosen=False)
    _make_env(second, tag="prod", namespace="zwei")
    assert 'value="eins"' in _page(client) and 'value="zwei"' not in _page(client)
    config = _config()
    config.product = second
    config.save()
    assert 'value="zwei"' in _page(client) and 'value="eins"' not in _page(client)


def test_choosing_while_a_job_runs_starts_no_second_one(client, db, dojo):
    other = make_product(dojo_id=9, chosen=False)
    Job.objects.create(product=other, kind="lauf")
    client.post(PAGE + "adresse/", {"dojo_url": dojo.url})
    response = client.post(PAGE + "produkt/", {"dojo_id": "1", "adresse": dojo.url})
    assert response.status_code == 302
    assert _config().product.dojo_id == 1 and Job.objects.count() == 1


# --- environments ----------------------------------------------------------------

def test_create_change_and_delete_an_environment_with_two_targets(client, db, cluster):
    product = make_product()
    cluster.contexts = ["kontext", "zwei"]
    data = _env_data(product, [("kontext", " eins ", "app=a"), ("", "zwei", ""), ("", "", "")],
                     tag="dev", ignored="istio-proxy, sidecar")
    response = client.post(PAGE + "umgebung/", data)
    assert (response.status_code, response["Location"]) == (302, PAGE)
    environment = Environment.objects.get()
    assert (environment.product, environment.tag) == (product, "dev")
    assert environment.ignored_containers == ["istio-proxy", "sidecar"]
    assert _targets(environment) == [("", "zwei", ""), ("kontext", "eins", "app=a")]
    assert environment.targets.get(namespace="eins").to_target() == Target("kontext", "eins",
                                                                           "app=a")
    page = _page(client)
    assert 'value="eins"' in page and 'value="app=a"' in page and HINT in page
    assert '<option value="kontext" selected>' in page

    before = environment.signature()
    prefix = "env%d" % environment.pk
    data = _env_data(product, [("zwei", "drei", ""), ("", "zwei", "")], prefix=prefix,
                     ignored="", delete=(1,))
    data[prefix + "-tag"] = "anders"  # the tag of an environment cannot be changed
    response = client.post(PAGE + "umgebung/%d/" % environment.pk, data)
    assert response.status_code == 302
    environment.refresh_from_db()
    assert (environment.tag, environment.ignored_containers) == ("dev", [])
    assert _targets(environment) == [("zwei", "drei", "")]
    assert environment.signature() != before

    response = client.post(PAGE + "umgebung/%d/loeschen/" % environment.pk)
    assert response.status_code == 302
    assert not Environment.objects.exists() and not ClusterTarget.objects.exists()


def test_new_environment_offers_the_default_and_empty_rows(client, db):
    make_product()
    page = _page(client)
    assert 'value="istio-proxy"' in page
    assert 'name="neu-ziel-1-namespace"' in page and HINT in page


def test_a_stored_context_that_kubectl_no_longer_knows_stays_selected(client, db):
    environment = _make_env(make_product())
    environment.targets.update(context="weg")
    assert '<option value="weg" selected>' in _page(client)


def test_without_contexts_the_context_is_typed(client, db, cluster, monkeypatch):
    make_product()
    assert '<select name="neu-ziel-0-context"' in _page(client)

    def broken(argv, **kwargs):
        raise OSError("kein kubectl")

    cluster_reader = clients.cluster_reader()
    cluster_reader.runner = broken
    monkeypatch.setattr(clients, "cluster_reader", lambda: cluster_reader)
    page = _page(client)
    assert '<input type="text" name="neu-ziel-0-context"' in page
    assert "kubectl nicht ausführbar" in page


@pytest.mark.parametrize("field,value,label", [
    ("neu-ziel-0-context", "--kubeconfig=x", "Kontext"),
    ("neu-ziel-0-context", "a\x01b", "Kontext"),
    ("neu-ziel-0-namespace", "-A", "Namespace"),
    ("neu-ziel-0-namespace", "a\nb", "Namespace"),
    ("neu-ziel-0-selector", "--all", "Selektor"),
    ("neu-ziel-0-selector", "a=\x7fb", "Selektor"),
    ("neu-ignored", "proxy, -x", "Container"),
    ("neu-ignored", "a\x1cb", "Container"),
    ("neu-tag", "de\x02v", "Tag"),
])
def test_dangerous_values_are_refused_and_shown_again(client, db, field, value, label):
    product = make_product()
    data = _env_data(product, [("", "NAMESPACE", "")], tag="dev")
    data[field] = value
    response = client.post(PAGE + "umgebung/", data)
    assert response.status_code == 200
    page = response.content.decode()
    assert re.search(r"%s (darf nicht mit|enthält Steuerzeichen)" % label, page)
    assert 'value="%s"' % html.escape(value) in page
    assert not Environment.objects.exists()


@pytest.mark.parametrize("targets,delete,message", [
    ([("", "", "")], (), "mindestens ein Ziel"),
    ([("", "a", "")], (0,), "mindestens ein Ziel"),
    ([("", "", "app=a")], (), "Namespace fehlt"),
    ([("k", "a", "x=1"), ("k", " a ", "x=1")], (), "Zwei Ziele sind gleich"),
])
def test_targets_are_checked(client, db, targets, delete, message):
    data = _env_data(make_product(), targets, tag="dev", delete=delete)
    response = client.post(PAGE + "umgebung/", data)
    assert message in response.content.decode()
    assert not Environment.objects.exists()


def test_an_environment_needs_a_tag_that_is_new(client, db):
    product = make_product()
    _make_env(product)
    for tag, message in (("", "Tag fehlt"), ("dev", "gibt es schon")):
        response = client.post(PAGE + "umgebung/",
                               _env_data(product, [("", "a", "")], tag=tag))
        assert message in response.content.decode()
    assert Environment.objects.count() == 1


def test_a_typed_tag_is_trimmed_but_a_known_one_kept_exactly(client, db):
    product = make_product(known_tags=["prod "])
    for tag in (" dev ", "prod "):
        client.post(PAGE + "umgebung/", _env_data(product, [("", "a", "")], tag=tag))
    assert sorted(e.tag for e in Environment.objects.all()) == ["dev", "prod "]


def test_forms_of_another_product_are_refused(client, db):
    old = make_product(dojo_id=2, name="alt", chosen=False)
    environment = _make_env(old)
    make_product()
    response = client.post(PAGE + "umgebung/", _env_data(old, [("", "a", "")], tag="prod"))
    assert "Produkt wurde inzwischen gewechselt" in response.content.decode()
    response = client.post(PAGE + "tag/", {"product": old.pk, "tag": "modul"})
    assert "Produkt wurde inzwischen gewechselt" in response.content.decode()
    assert client.post(PAGE + "umgebung/%d/loeschen/" % environment.pk).status_code == 404
    assert client.post(PAGE + "umgebung/%d/" % environment.pk, {}).status_code == 404
    assert Environment.objects.count() == 1 and not PlainTag.objects.exists()


def test_the_signature_ignores_the_order(db):
    product = make_product()
    one = Environment.objects.create(product=product, tag="a", ignored_containers=["x", "y"])
    two = Environment.objects.create(product=product, tag="b", ignored_containers=["y", "x"])
    for environment, names in ((one, ("n1", "n2")), (two, ("n2", "n1"))):
        for name in names:
            ClusterTarget.objects.create(environment=environment, namespace=name)
    assert one.signature() == two.signature()
    before = one.signature()
    one.ignored_containers = ["x"]
    assert one.signature() != before
    one.ignored_containers = ["x", "y"]
    ClusterTarget.objects.filter(environment=one, namespace="n1").update(selector="a=b")
    assert one.signature() != before


def test_checks_go_with_their_environment(client, db):
    environment = _make_env(make_product())
    EnvCheck.objects.create(environment=environment, signature="x", sets=None, error="nein")
    client.post(PAGE + "umgebung/%d/loeschen/" % environment.pk)
    assert not EnvCheck.objects.exists()


# --- tags ------------------------------------------------------------------------

def test_new_tags_get_the_two_buttons(client, db):
    product = make_product(known_tags=["dev", "modul", "prod"])
    _make_env(product)
    page = _page(client)
    section = page[page.index("noch nicht eingeordnet"):]
    section = section[:section.index("</section>")]
    assert "modul" in section and "prod" in section and ">dev<" not in section
    assert section.count(">Keine Umgebung</button>") == 2
    assert 'href="?tag=prod#neu"' in section and ">Umgebung</a>" in section
    assert 'name="neu-tag" value="prod"' in _page(client, PAGE + "?tag=prod")


def test_a_tag_is_environment_or_not_never_both(client, db):
    product = make_product(known_tags=["dev", "modul"])
    _make_env(product)
    response = client.post(PAGE + "tag/", {"product": product.pk, "tag": "dev"})
    assert "ist eine Umgebung" in response.content.decode()
    assert not PlainTag.objects.exists()

    for _ in range(2):  # a second click changes nothing
        response = client.post(PAGE + "tag/", {"product": product.pk, "tag": "modul"})
        assert response.status_code == 302
    assert [t.tag for t in PlainTag.objects.all()] == ["modul"]
    response = client.post(PAGE + "umgebung/",
                           _env_data(product, [("", "a", "")], tag="modul"))
    assert "keine Umgebung" in response.content.decode()
    assert Environment.objects.count() == 1

    plain = PlainTag.objects.get()
    assert PAGE + "tag/%d/loeschen/" % plain.pk in _page(client)
    assert client.post(PAGE + "tag/%d/loeschen/" % plain.pk).status_code == 302
    assert not PlainTag.objects.exists()


def test_reloading_the_tags_runs_in_the_background(client, job_db, dojo):
    product = _chosen(dojo, known_tags=["alt"])
    dojo.findings = {1: fake_finding(1, tags=["neu"])}
    response = client.post(PAGE + "tags-laden/", {"product": product.pk})
    assert (response.status_code, response["Location"]) == (302, PAGE)
    jobs.wait_idle(10)
    product.refresh_from_db()
    assert product.known_tags == ["neu"]


def test_a_failed_tag_job_is_shown(client, job_db, dojo):
    product = _chosen(dojo, known_tags=["alt"])
    dojo.status["findings"] = 500
    client.post(PAGE + "tags-laden/", {"product": product.pk})
    jobs.wait_idle(10)
    assert "HTTP 500" in _page(client)
    product.refresh_from_db()
    assert product.known_tags == ["alt"]


def test_a_running_job_is_shown_and_polled(client, db):
    product = make_product()
    job = Job.objects.create(product=product, kind="tags", progress="<b>läuft</b>")
    page = _page(client)
    assert 'data-job-url="/vorgang/%d.json"' % job.pk in page
    assert 'data-job-done="%s"' % PAGE in page
    assert "&lt;b&gt;läuft&lt;/b&gt;" in page
    assert '<script src="/static/ui/ui.js" defer></script>' in page
    response = client.post(PAGE + "tags-laden/", {"product": product.pk})
    refused = response.content.decode()
    assert "Es läuft schon ein Vorgang" in refused
    assert "data-job-url" not in refused  # a reload would lose what was entered


# --- methods and CSRF ------------------------------------------------------------

CHANGING = ["adresse/", "produkt/", "umgebung/", "umgebung/1/", "umgebung/1/loeschen/",
            "tag/", "tag/1/loeschen/", "tags-laden/"]


@pytest.mark.parametrize("path", CHANGING)
def test_changes_only_by_post_with_csrf_token(db, path):
    client = Client(enforce_csrf_checks=True)
    assert client.get(PAGE + path).status_code == 405
    assert client.post(PAGE + path, {}).status_code == 403


def test_every_form_carries_the_csrf_token(client, db):
    product = make_product(known_tags=["modul", "x"])
    _make_env(product)
    PlainTag.objects.create(product=product, tag="x")
    page = _page(client)
    forms = re.findall(r"<form\b.*?</form>", page, re.S)
    assert len(forms) >= 7
    for form in forms:
        assert 'method="post"' in form and "csrfmiddlewaretoken" in form
