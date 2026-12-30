import html
import json
import re
import shutil

import pytest
from django.test import Client

from conftest import make_product
from fake_dojo import fake_finding
from libscanner.cli import main
from libscanner.ui import clients, jobs, services, views
from libscanner.ui.models import ClusterTarget, Environment, Job, Report, Run
from test_collect import FakeKubectl, k8s_pod

PAGE = "/laeufe/"
NEW = "/laeufe/neu/"
REPORT = "/laeufe/bericht/"
BUSY = "Es läuft schon ein Vorgang."


@pytest.fixture(autouse=True)
def data_dir(tmp_path, settings):
    settings.UI_DATA_DIR = tmp_path / "daten"
    return settings.UI_DATA_DIR


@pytest.fixture
def kubectl(monkeypatch):
    """The FakeKubectl that a run talks to; set ``.pods``, ``.files``, ``.fail``."""
    fake = FakeKubectl(pods=[k8s_pod("web-1"), k8s_pod("web-2")])
    monkeypatch.setattr(clients, "kubectl_runner", lambda: fake)
    return fake


def _environment(product, tag="dev", targets=(("kontext", "NAMESPACE", "app=web"),)):
    environment = Environment.objects.create(product=product, tag=tag)
    return [ClusterTarget.objects.create(environment=environment, context=c, namespace=n,
                                         selector=s) for c, n, s in targets]


def _page(client, path=PAGE):
    response = client.get(path)
    assert response.status_code == 200
    return response.content.decode()


def _start(client, target, selector="app=web", container="app"):
    response = client.post(NEW, {"target": target.pk, "selector": selector,
                                 "container": container})
    jobs.wait_idle(10)
    return response


def _report(client, run, tag="dev", coverage="85", image_digest=""):
    response = client.post(REPORT, {"run": run.pk, "tag": tag, "coverage": coverage,
                                    "image_digest": image_digest})
    jobs.wait_idle(10)
    return response


def _setup(dojo=None, **fields):
    product = make_product(**({"url": dojo.url} if dojo else {}), **fields)
    return product, _environment(product)[0]


def _valid_run(client, target):
    assert _start(client, target).status_code == 302
    run = Run.objects.latest("pk")
    assert run.status == Run.VALID, (run.problems, run.job.message)
    return run


def _options(page, name):
    """``[(value, attributes)]`` of the select with this name."""
    select = re.search(r'<select name="%s"[^>]*>(.*?)</select>' % name, page, re.S).group(1)
    return [(re.search(r'value="([^"]*)"', attrs).group(1), attrs)
            for attrs in re.findall(r"<option([^>]*)>", select)]


def _value(page, name):
    attrs = re.search(r'<input[^>]*name="%s"[^>]*>' % name, page).group(0)
    return html.unescape(re.search(r'value="([^"]*)"', attrs).group(1))


# --- runs -------------------------------------------------------------------------

def test_a_new_run_collects_and_is_listed(job_db, client, kubectl, data_dir):
    _, target = _setup()
    run = _valid_run(client, target)

    assert run.pods == ["web-1", "web-2"] and run.job.status == Job.DONE
    assert (data_dir / "laeufe" / str(run.pk) / "lauf.json").exists()
    assert services.run_directory(run) == str(data_dir / "laeufe" / str(run.pk))
    for argv in kubectl.calls:
        assert argv[:3] == ["kubectl", "--context", "kontext"]
        assert argv[argv.index("-n") + 1] == "NAMESPACE"
    page = _page(client)
    for text in ("web-1", "web-2", "gültig", "kontext", "NAMESPACE", "app=web"):
        assert text in page


def test_an_old_run_keeps_what_it_was_made_from(job_db, client, kubectl):
    _, target = _setup()
    _valid_run(client, target)
    ClusterTarget.objects.filter(pk=target.pk).update(context="neu", namespace="anders",
                                                      selector="app=neu")

    row = _page(client).split("<tbody>")[1]
    assert "kontext" in row and "NAMESPACE" in row and "anders" not in row


def test_progress_names_the_pod(job_db, client, kubectl, monkeypatch):
    _, target = _setup()
    seen = []
    monkeypatch.setattr(jobs, "report_progress", lambda job, text: seen.append(text))
    _valid_run(client, target)

    assert seen == ["Pod 1 von 2: web-1", "Pod 2 von 2: web-2"]


def test_an_invalid_run_shows_every_reason_and_offers_no_report(job_db, client, kubectl):
    _, target = _setup()
    kubectl.files = {"beobachtet.json": "{}"}
    _start(client, target)

    run = Run.objects.get()
    assert run.status == Run.INVALID and run.job.status == Job.DONE
    assert len(run.problems) == 2  # one per pod
    page = html.unescape(_page(client))
    for problem in run.problems:
        assert problem in page
    assert "Bericht erstellen</button>" not in page
    assert client.post(REPORT, {"run": run.pk, "tag": "dev", "coverage": "85"}).status_code == 200
    assert not Job.objects.filter(kind="bericht").exists()


def test_a_kubectl_error_is_shown_word_for_word(job_db, client, kubectl):
    _, target = _setup()
    kubectl.fail = ("get pods", "Unable to connect to the server: <dial tcp>\nno route")
    _start(client, target)

    run = Run.objects.get()
    assert run.status == Run.FAILED and run.job.status == Job.FAILED
    page = _page(client)
    assert "Unable to connect to the server: &lt;dial tcp&gt;\nno route" in page


def test_an_unexpected_error_does_not_leave_the_run_running(job_db, client, kubectl,
                                                            monkeypatch, capsys):
    _, target = _setup()

    def broken(*args, **kwargs):
        raise RuntimeError("kaputt")

    monkeypatch.setattr(services, "collect", broken)
    _start(client, target)

    run = Run.objects.get()
    assert run.status == Run.FAILED and run.job.status == Job.FAILED
    assert jobs.UNEXPECTED in _page(client)
    assert "RuntimeError" in capsys.readouterr().err


def test_an_existing_run_directory_is_not_reused(job_db, client, kubectl, data_dir):
    _, target = _setup()
    first = _valid_run(client, target)
    other = data_dir / "laeufe" / str(first.pk + 1)
    other.mkdir()
    (other / "alt.txt").write_text("alt")
    kubectl.calls.clear()
    _start(client, target)

    run = Run.objects.latest("pk")
    assert run.pk == first.pk + 1 and run.status == Run.FAILED
    assert "gibt es schon" in run.job.message
    assert [p.name for p in other.iterdir()] == ["alt.txt"] and kubectl.calls == []


def test_a_running_job_refuses_a_second_run_and_leaves_nothing(busy, client, kubectl,
                                                              data_dir):
    _, target = _setup()
    response = client.post(NEW, {"target": target.pk, "selector": "app=web",
                                 "container": "app"})

    page = response.content.decode()
    assert response.status_code == 200 and BUSY in page
    assert _value(page, "selector") == "app=web"
    assert not Run.objects.exists() and not data_dir.exists()


def test_with_one_target_it_is_preselected(db, client):
    _, target = _setup()
    page = _page(client)

    assert "selected" in dict(_options(page, "target"))[str(target.pk)]
    assert _value(page, "selector") == "app=web" and _value(page, "container") == ""


def test_with_several_targets_one_must_be_chosen(db, client):
    product = make_product()
    _environment(product, "dev")
    _environment(product, "prod", (("k2", "n2", ""), ("k3", "n3", "app=drei")))
    page = _page(client)

    options = _options(page, "target")
    assert len(options) == 4 and not any("selected" in attrs for _, attrs in options)
    response = client.post(NEW, {"target": "", "selector": "a=b", "container": "app"})
    assert "Wähle eine Umgebung." in response.content.decode()
    assert not Run.objects.exists()


@pytest.mark.parametrize("field, value", [
    ("selector", ""), ("container", ""), ("selector", "-A"), ("container", "--all"),
    ("container", "a\x07b")])
def test_selector_and_container_are_checked(db, client, field, value):
    _, target = _setup()
    data = {"target": target.pk, "selector": "app=web", "container": "app", field: value}
    page = client.post(NEW, data).content.decode()

    assert 'class="error"' in page and not Job.objects.exists()


TOKEN_REFUSED = "Das Feld enthält den Wert von DEFECTDOJO_TOKEN. Er wurde deshalb verworfen."


@pytest.mark.parametrize("field", ["selector", "container"])
def test_the_token_is_refused_in_a_run(db, client, token, field):
    _, target = _setup()
    data = {"target": target.pk, "selector": "app=web", "container": "app", field: token}
    page = client.post(NEW, data).content.decode()

    assert TOKEN_REFUSED in page and token not in page and not Run.objects.exists()


@pytest.mark.parametrize("field", ["tag", "coverage", "image_digest"])
def test_the_token_is_refused_in_a_report(db, client, token, field):
    product, _ = _setup()
    run = Run.objects.create(product=product, environment_tag="dev", status=Run.VALID)
    data = {"run": run.pk, "tag": "dev", "coverage": "85", "image_digest": "", field: token}
    page = client.post(REPORT, data).content.decode()

    assert TOKEN_REFUSED in page and token not in page and not Job.objects.exists()


def test_a_target_of_another_product_is_refused(db, client):
    _setup()
    foreign = _environment(make_product(dojo_id=2, name="zweite", chosen=False))[0]
    response = client.post(NEW, {"target": foreign.pk, "selector": "a=b", "container": "app"})

    assert "gibt es so nicht mehr" in response.content.decode()
    assert not Run.objects.exists() and not Job.objects.exists()


def _prefill(client, target):
    """``(selector, container)`` that choosing this target fills in."""
    attrs = dict(_options(_page(client), "target"))[str(target.pk)]
    return tuple(html.unescape(re.search(r'data-%s="([^"]*)"' % name, attrs).group(1))
                 for name in ("selector", "container"))


def _two_targets(product, first="", second=""):
    return _environment(product, "dev", (("k1", "ns1", first), ("k2", "ns2", second)))


def test_the_selector_of_a_target_wins_over_the_last_run(job_db, client, kubectl):
    first, second = _two_targets(make_product(), "app=a", "app=b")
    _start(client, first, selector="app=getippt", container="app")

    assert _prefill(client, first) == ("app=a", "app")
    assert _prefill(client, second) == ("app=b", "app")  # container of the environment


def test_a_target_without_selector_takes_only_its_own_last_one(job_db, client, kubectl):
    first, second = _two_targets(make_product())
    _start(client, first, selector="app=eins", container="app")

    assert _prefill(client, first) == ("app=eins", "app")
    assert _prefill(client, second) == ("", "app")


def test_the_container_is_the_one_of_the_same_target_first(job_db, client, kubectl):
    first, second = _two_targets(make_product())
    kubectl.pods = [k8s_pod("web-1", container="eins")]
    _start(client, first, container="eins")
    kubectl.pods = [k8s_pod("web-1", container="zwei")]
    _start(client, second, container="zwei")

    assert _prefill(client, first)[1] == "eins" and _prefill(client, second)[1] == "zwei"


def test_a_selector_changed_in_the_settings_is_prefilled(job_db, client, kubectl):
    _, target = _setup()
    _start(client, target, selector="app=web")
    ClusterTarget.objects.filter(pk=target.pk).update(selector="app=neu")

    assert _prefill(client, target) == ("app=neu", "app")
    assert _value(_page(client), "selector") == "app=neu"


@pytest.mark.parametrize("status", [Run.FAILED, Run.ABORTED])
def test_a_failed_run_prefills_nothing(job_db, client, kubectl, status):
    first, _ = _two_targets(make_product())
    _start(client, first, selector="app=gut", container="app")
    kubectl.fail = ("get pods", "nichts")
    _start(client, first, selector="app=vertippt", container="falsch")
    Run.objects.filter(pk=Run.objects.latest("pk").pk).update(status=status)

    assert _prefill(client, first) == ("app=gut", "app")


def test_the_submitted_selector_is_used_and_listed(job_db, client, kubectl):
    first, second = _two_targets(make_product(), "app=a", "app=b")
    _start(client, second, selector="app=a")  # as typed, without any script

    run = Run.objects.get()
    assert (run.context, run.selector) == ("k2", "app=a")
    assert "app=a" in _page(client).split("<tbody>")[1]
    assert any("app=a" in argv for argv in kubectl.calls)


# --- several images -----------------------------------------------------------------

def test_pods_with_different_images_need_a_digest_for_the_report(job_db, client, kubectl,
                                                               dojo):
    _, target = _setup(dojo)
    kubectl.pods = [k8s_pod("web-1", digest="sha256:aaa"),
                    k8s_pod("web-2", digest="sha256:bbb")]
    run = _valid_run(client, target)

    assert run.digests == ["sha256:aaa", "sha256:bbb"]
    page = _page(client)
    assert "sha256:aaa" in page and "sha256:bbb" in page
    refused = _report(client, run)
    assert "verschiedene Images" in refused.content.decode()
    assert not Job.objects.filter(kind="bericht").exists()

    assert _report(client, run, image_digest="sha256:bbb").status_code == 302
    assert Report.objects.get().data["kopf"]["pods"] == ["web-2"]


class _OneImageBroken(FakeKubectl):
    """The observation of the pods in ``broken`` cannot be evaluated."""

    broken = ()

    def __call__(self, argv, **kwargs):
        if argv[-1].endswith("beobachtet.json") and set(self.broken) & set(argv):
            self.files = {"beobachtet.json": "{}"}
        try:
            return super().__call__(argv, **kwargs)
        finally:
            self.files = {}


def _two_images(monkeypatch, *broken):
    fake = _OneImageBroken(pods=[k8s_pod("web-1", digest="sha256:aaa"),
                                 k8s_pod("web-2", digest="sha256:bbb")])
    fake.broken = broken
    monkeypatch.setattr(clients, "kubectl_runner", lambda: fake)
    return fake


def test_with_one_usable_image_the_run_is_valid_and_marks_the_other(job_db, client,
                                                                   monkeypatch, dojo):
    _, target = _setup(dojo)
    _two_images(monkeypatch, "web-2")
    run = _valid_run(client, target)

    assert run.problems == ["Image sha256:bbb: web-2/beobachtet.json hat nicht das Schema 1"]
    assert run.unusable_digests == ["sha256:bbb"]
    page = _page(client)
    assert run.problems[0] in page
    assert page.count("nicht auswertbar</span>") == 1
    assert re.search(r'sha256:bbb\s*<span class="st bad">nicht auswertbar</span>', page)

    _report(client, run, image_digest="sha256:bbb")
    message = Job.objects.get(kind="bericht").message
    assert "nicht das Schema" in message and "nicht mehr" not in message
    assert not Report.objects.exists()
    _report(client, run, image_digest="sha256:aaa")
    assert Report.objects.get().data["kopf"]["pods"] == ["web-1"]


def test_with_no_usable_image_the_run_is_invalid_with_all_reasons(job_db, client,
                                                                  monkeypatch):
    _, target = _setup()
    _two_images(monkeypatch, "web-1", "web-2")
    _start(client, target)

    run = Run.objects.get()
    assert run.status == Run.INVALID
    assert run.problems == ["web-%d/beobachtet.json hat nicht das Schema 1" % n
                            for n in (1, 2)]
    page = html.unescape(_page(client))
    assert "--image-digest" not in page and "Digest angeben" not in page
    assert "sha256:aaa" in page and "sha256:bbb" in page


@pytest.mark.parametrize("images", [1, 2])
def test_a_digest_the_run_does_not_have_is_a_form_error(job_db, client, kubectl, images):
    _, target = _setup()
    kubectl.pods = [k8s_pod("web-%d" % n, digest="sha256:" + "ab"[n - 1] * 3)
                    for n in range(1, images + 1)]
    run = _valid_run(client, target)
    response = _report(client, run, image_digest="sha256:ccc")

    assert response.status_code == 200
    assert "Diesen Image-Digest hat der Lauf nicht." in response.content.decode()
    assert not Job.objects.filter(kind="bericht").exists()


def test_an_unreachable_cluster_is_not_called_a_missing_permission(job_db, client, kubectl):
    _, target = _setup()
    kubectl.can_i, kubectl.can_i_rc = "", 1
    kubectl.fail = ("auth can-i", "Unable to connect to the server: no such host")
    _start(client, target)

    page = html.unescape(_page(client))
    assert "kubectl konnte die Berechtigung nicht prüfen:\nUnable to connect to the server: "\
        "no such host" in page
    assert "Keine Berechtigung" not in page


# --- reports ------------------------------------------------------------------------

def _findings(dojo):
    dojo.findings = {f["id"]: f for f in (
        fake_finding(1, tags=["dev", "beispiel-modul"]),
        fake_finding(2, "CVE-2026-0002 | app | rpm/glibc:2.38", tags=["dev"]),
        fake_finding(3, tags=["prod"]))}


def test_a_report_is_the_same_as_the_one_of_the_command_line(job_db, client, kubectl, dojo,
                                                            tmp_path):
    product, target = _setup(dojo)
    _findings(dojo)
    run = _valid_run(client, target)
    assert _report(client, run, coverage="79,5").status_code == 302

    out = tmp_path / "cli"
    assert main(["report", "--run", services.run_directory(run), "--coverage", "79.5",
                 "--out", str(out), "--defectdojo-url", dojo.url, "--product-id", "1",
                 "--tag", "dev"]) == 0
    expected = json.loads((out / "bericht.json").read_text())
    report = Report.objects.get()
    assert report.data == expected
    assert report.data["zusammenfassung"] == expected["zusammenfassung"]
    assert sum(report.data["zusammenfassung"].values()) == 2
    assert (report.run, report.tag, report.coverage) == (run, "dev", "79.5")
    product.refresh_from_db()
    assert product.known_tags == ["beispiel-modul", "dev", "prod"]  # of all findings

    page = _page(client)
    assert 'href="/findings/?bericht=%d"' % report.pk in page
    assert "79.5 %" in page and "unter der Schwelle" in page


def test_a_tag_without_findings_gives_an_empty_report_as_the_command_line_does(
        job_db, client, kubectl, dojo):
    _, target = _setup(dojo)
    _findings(dojo)
    run = _valid_run(client, target)
    _report(client, run, tag="gibtsnicht")

    assert sum(Report.objects.get().data["zusammenfassung"].values()) == 0
    assert "Kein Finding mit diesem Tag" in _page(client)


def test_the_report_form_is_prefilled_with_the_newest_run(job_db, client, kubectl):
    product, target = _setup()
    prod = _environment(product, "prod")[0]
    old = _valid_run(client, target)
    new = _valid_run(client, prod)
    page = _page(client)

    options = _options(page, "run")
    assert [value for value, _ in options] == [str(new.pk), str(old.pk)]
    assert 'data-tag="prod"' in options[0][1] and 'data-tag="dev"' in options[1][1]
    assert _value(page, "tag") == "prod"


@pytest.mark.parametrize("coverage", ["", "101", "100,1", "-1", "nan", "inf", "1e1", "8_5",
                                      "85%", "acht"])
def test_coverage_outside_0_to_100_starts_nothing(job_db, client, kubectl, coverage):
    _, target = _setup()
    run = _valid_run(client, target)
    response = _report(client, run, coverage=coverage)

    assert response.status_code == 200 and 'class="error"' in response.content.decode()
    assert not Job.objects.filter(kind="bericht").exists()


@pytest.mark.parametrize("coverage, stored", [("0", "0"), ("85", "85"), ("85.5", "85.5"),
                                              ("85,5", "85.5"), ("100", "100")])
def test_coverage_spellings(job_db, client, kubectl, dojo, coverage, stored):
    _, target = _setup(dojo)
    run = _valid_run(client, target)
    _report(client, run, coverage=coverage)

    assert Report.objects.get().coverage == stored


def test_a_run_of_another_product_gets_no_report(job_db, client, kubectl):
    _, target = _setup()
    run = _valid_run(client, target)
    make_product(dojo_id=2, name="zweite")
    response = _report(client, run)

    assert "Wähle einen gültigen Lauf." in response.content.decode()
    assert not Job.objects.filter(kind="bericht").exists()


def test_if_defectdojo_fails_there_is_no_report(job_db, client, kubectl, dojo):
    _, target = _setup(dojo)
    run = _valid_run(client, target)
    dojo.status["findings"] = 403
    _report(client, run)

    assert not Report.objects.exists()
    job = Job.objects.get(kind="bericht")
    assert job.status == Job.FAILED and job.message in html.unescape(_page(client))


@pytest.mark.parametrize("damage, text", [
    (lambda d: shutil.rmtree(d), "gibt es nicht mehr"),
    (lambda d: (d / "pods/web-1/inventar.json").write_text("{"), "nicht mehr auswertbar")])
def test_a_run_directory_lost_since_gives_a_german_error(job_db, client, kubectl, dojo,
                                                        data_dir, damage, text):
    _, target = _setup(dojo)
    run = _valid_run(client, target)
    damage(data_dir / "laeufe" / str(run.pk))
    _report(client, run)

    job = Job.objects.get(kind="bericht")
    assert job.status == Job.FAILED and text in job.message
    assert not Report.objects.exists() and text in _page(client)


def test_a_running_job_refuses_a_report(job_db, client, kubectl):
    _, target = _setup()
    run = _valid_run(client, target)
    release = __import__("threading").Event()
    jobs.start(make_product(dojo_id=999, name="andere", chosen=False), "tags",
               lambda job: release.wait(30))
    try:
        page = client.post(REPORT, {"run": run.pk, "tag": "dev",
                                    "coverage": "85"}).content.decode()
    finally:
        release.set()

    assert BUSY in page and _value(page, "coverage") == "85"
    assert not Report.objects.exists()


# --- the page -------------------------------------------------------------------

def test_without_a_product_the_page_links_to_the_settings(db, client):
    page = _page(client)

    assert "Wähle zuerst" in page and 'href="/einstellungen/"' in page.split("<main")[1]
    assert "<form" not in page


def test_without_environments_the_page_says_what_to_do(db, client):
    make_product()
    page = _page(client)

    assert "Leg zuerst eine Umgebung an" in page and "Lauf starten" not in page
    assert 'href="/einstellungen/"' in page.split("<main")[1]


def test_the_page_says_that_a_run_only_collects(db, client):
    _setup()
    assert "Ein Lauf sammelt nur ein" in _page(client)


def test_no_get_asks_the_cluster_or_defectdojo(db, client, dojo, cluster):
    _setup(dojo)
    for path in ("/", PAGE, "/findings/", "/verlauf/"):
        client.get(path, follow=True)

    assert cluster.calls == [] and dojo.requests == []


def test_starting_needs_a_csrf_token(db):
    client = Client(enforce_csrf_checks=True)
    assert client.post(NEW, {}).status_code == 403
    assert client.post(REPORT, {}).status_code == 403


def test_a_changed_environment_offers_to_open_the_settings_again(db, client):
    _, target = _setup()
    response = client.post("/einstellungen/umgebung/%d/loeschen/" % target.environment_id,
                           {"signature": "alt"})

    page = response.content.decode()
    assert views._CHANGED in html.unescape(page) and "Lade die Seite neu" not in page
    assert '<a href="/einstellungen/">Einstellungen neu öffnen</a>' in page
