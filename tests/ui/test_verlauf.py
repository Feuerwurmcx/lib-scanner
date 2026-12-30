"""The history of closed findings: what is asked, what changes, what the page says."""
import html
import re
from datetime import timedelta

import pytest
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from conftest import make_product
from fake_dojo import fake_finding
from fakes import FakePod
from libscanner.ui import clients, jobs, services
from libscanner.ui.dojo import DojoError
from libscanner.ui.models import Closure, Job, Report
from test_findings_seite import _boxes, _env, _finding
from test_findings_seite import _report as _stored_report
from test_laeufe import (_report, _setup, _valid_run,  # noqa: F401
                         data_dir, kubectl)

PAGE = "/verlauf/"
REFRESH = "/verlauf/aktualisieren/"
OLD_IMAGE = "Der Scan sieht vermutlich noch ein altes Image."
NOT_EFFECTIVE = "Das Schließen ist nicht wirksam geworden"
TITLE = "CVE-BEISPIEL-%s | app | rpm/python313:3.13.16"
EVIDENCE = {
    "required": True, "version": "3.13.16", "tags": ["dev", "prod", "beispiel-modul"],
    "plain_tags": ["beispiel-modul"],
    "environments": {
        "dev": {"state": "neuer", "versions": ["3.13.18-1.1"], "detail": "", "unreadable": [],
                "checked": "2026-12-29T10:00:00+00:00"},
        "prod": {"state": "weg", "versions": [], "detail": "", "unreadable": [],
                 "checked": "2026-12-29T10:01:00+00:00"}}}


def _closure(product, number=1, status=Closure.CLOSED, reason="Behoben", job=None, age=None,
             **fields):
    values = dict(
        product=product, job=job, finding_id=str(number), vuln_id="CVE-BEISPIEL-%s" % number,
        package="python313", version="3.13.16", reason=reason, comment="Ein Kommentar.",
        evidence=EVIDENCE, status=status, message="")
    values.update(fields)
    row = Closure.objects.create(**values)
    if age is not None:
        Closure.objects.filter(pk=row.pk).update(created=timezone.now() - timedelta(minutes=age))
    return row


def _findings(dojo, *active):
    """Findings in DefectDojo: the numbers in ``active`` are open."""
    dojo.findings = {n: fake_finding(n, TITLE % n, tags=["dev"]) for n in active}


def _inactive(dojo, number, **flags):
    dojo.findings[number] = fake_finding(number, TITLE % number, active=False, **flags)


def _refresh(dojo, product):
    client = clients.dojo_client(dojo.url)
    return services.refresh_closures(product, client.active_findings(product.dojo_id), client)


def _now(row):
    row.refresh_from_db()
    return row


def _text(client, query=""):
    response = client.get(PAGE + query)
    assert response.status_code == 200
    return html.unescape(response.content.decode())


def _job(product, kind="schliessen", status=Job.DONE, **fields):
    return Job.objects.create(product=product, kind=kind, status=status, **fields)


def _posts(dojo):
    return [r for r in dojo.requests if r.startswith("POST")]


# --- closed and reopened ----------------------------------------------------------

@pytest.mark.django_db
def test_a_reopened_finding_is_said_so_with_what_the_closing_was_based_on(client, dojo):
    product = make_product(url=dojo.url)
    _findings(dojo, 1)
    row = _closure(product)

    assert _refresh(dojo, product) == 1
    assert _now(row).status == Closure.REOPENED and row.checked is not None
    assert _refresh(dojo, product) == 0

    page = _text(client)
    assert "wieder geöffnet" in page and OLD_IMAGE in page
    assert "Geschlossen wurde aufgrund von: dev: neuer, installiert war 3.13.18-1.1; " \
           "prod: nicht installiert." in page
    assert "Stand vom %s" % timezone.localtime(row.checked).strftime("%d.%m.%Y") in page
    assert not _posts(dojo)


@pytest.mark.django_db
@pytest.mark.parametrize("reason", ["False Positive", "Out of Scope"])
def test_a_reopened_finding_of_another_reason_says_nothing_about_the_image(client, dojo,
                                                                           reason):
    product = make_product(url=dojo.url)
    _findings(dojo, 1)
    row = _closure(product, reason=reason)
    _refresh(dojo, product)

    assert _now(row).status == Closure.REOPENED
    page = _text(client)
    assert OLD_IMAGE not in page and "Geschlossen wurde aufgrund von" not in page
    assert page.count("False Positive") == (reason == "False Positive")


@pytest.mark.django_db
def test_a_reopened_finding_that_is_inactive_again_is_closed(dojo):
    product = make_product(url=dojo.url)
    _inactive(dojo, 1)
    row = _closure(product, status=Closure.REOPENED)

    assert _refresh(dojo, product) == 0
    assert _now(row).status == Closure.CLOSED and row.checked is not None


@pytest.mark.django_db
def test_only_the_newest_entry_of_a_finding_changes(client, dojo):
    product = make_product(url=dojo.url)
    _findings(dojo, 1)
    first = _closure(product)
    second = _closure(product)
    later = [_closure(product, status=s) for s in (Closure.SKIPPED, Closure.FAILED)]

    assert _refresh(dojo, product) == 1
    assert [_now(r).status for r in [first, second] + later] == [
        Closure.CLOSED, Closure.REOPENED, Closure.SKIPPED, Closure.FAILED]
    assert first.checked is None and later[0].checked is None
    assert "Gilt nicht mehr" in _text(client)


@pytest.mark.django_db
@pytest.mark.parametrize("status", [Closure.FAILED, Closure.SKIPPED])
@pytest.mark.parametrize("active", [True, False])
def test_failed_and_skipped_entries_never_change(dojo, status, active):
    product = make_product(url=dojo.url)
    _findings(dojo, *[1] if active else [])
    row = _closure(product, status=status, message="vorher")

    assert not services.has_closures_to_ask(product)
    assert _refresh(dojo, product) == 0
    assert (_now(row).status, row.message, row.checked) == (status, "vorher", None)


# --- missing from the list of active findings ---------------------------------------

def _elsewhere(dojo, *numbers):
    """Findings that are open, but not in the list of the product."""
    for number in numbers:
        dojo.findings[number] = fake_finding(number, TITLE % number, product=7)


def _single_reads(dojo):
    return [r for r in dojo.requests if re.search(r"/findings/\d+/", r)]


@pytest.mark.django_db
def test_a_reopened_finding_missing_from_the_list_but_active_stays(dojo):
    product = make_product(url=dojo.url)
    _elsewhere(dojo, 1)
    row = _closure(product, status=Closure.REOPENED, message="Geschlossen als Behoben.")

    _refresh(dojo, product)

    assert (_now(row).status, row.message) == (Closure.REOPENED, "Geschlossen als Behoben.")
    assert row.checked is not None and _single_reads(dojo) == ["GET /api/v2/findings/1/"]


@pytest.mark.django_db
def test_a_reopened_finding_that_cannot_be_found_stays_with_the_reason(dojo):
    product = make_product(url=dojo.url)
    _findings(dojo)
    row = _closure(product, status=Closure.REOPENED)

    _refresh(dojo, product)

    assert _now(row).status == Closure.REOPENED
    assert "ließ sich nicht lesen" in row.message and "404" in row.message
    _inactive(dojo, 1)  # it can be read again
    _refresh(dojo, product)
    assert (_now(row).status, row.message) == (Closure.CLOSED, "")


@pytest.mark.django_db
def test_an_empty_list_does_not_close_or_confirm_anything(dojo):
    product = make_product(url=dojo.url)
    _elsewhere(dojo, 1, 2, 3, 4)
    reopened = [_closure(product, n, status=Closure.REOPENED) for n in (1, 2)]
    closed = [_closure(product, n) for n in (3, 4)]

    assert _refresh(dojo, product) == 0

    assert [_now(r).status for r in reopened] == [Closure.REOPENED] * 2
    assert [(_now(r).status, r.checked) for r in closed] == [(Closure.CLOSED, None)] * 2
    assert len(_single_reads(dojo)) == 2


@pytest.mark.django_db
def test_a_closed_finding_missing_from_a_list_with_others_was_asked_about(dojo):
    product = make_product(url=dojo.url)
    _findings(dojo, 2)
    row = _closure(product)

    _refresh(dojo, product)

    assert _now(row).status == Closure.CLOSED and row.checked is not None
    assert not _single_reads(dojo)


@pytest.mark.django_db
@pytest.mark.parametrize("listed", [True, False])
def test_an_older_entry_is_not_left_closed_when_the_sent_one_finds_it_active(dojo, listed):
    product = make_product(url=dojo.url)
    _findings(dojo, *[1] if listed else [])
    if not listed:
        _elsewhere(dojo, 1)
    older = _closure(product)
    sent = _closure(product, status=Closure.SENT, age=60)

    assert _refresh(dojo, product) == 1

    assert (_now(sent).status, _now(older).status) == (Closure.FAILED, Closure.REOPENED)
    assert len(_single_reads(dojo)) == 1


@pytest.mark.django_db
def test_what_the_list_says_is_stored_although_the_token_is_refused_later(dojo):
    product = make_product(url=dojo.url)
    _findings(dojo, 1, 2)
    listed = _closure(product, 1)
    _closure(product, 2, status=Closure.SENT, age=60)
    dojo.status["finding"] = 401

    with pytest.raises(DojoError):
        _refresh(dojo, product)

    assert _now(listed).status == Closure.REOPENED and listed.checked is not None


@pytest.mark.django_db
@pytest.mark.parametrize("failure", ["no answer", 504])
def test_the_single_reads_stop_when_defectdojo_does_not_answer(dojo, failure):
    product = make_product(url=dojo.url)
    _findings(dojo, 9)
    _elsewhere(dojo, 1, 2, 3)
    rows = [_closure(product, n, status=Closure.SENT, age=60) for n in (1, 2)]
    rows.append(_closure(product, 3, status=Closure.REOPENED))
    listed = _closure(product, 9)
    if failure == 504:
        dojo.status["finding"] = 504
    else:
        dojo.wire["finding"] = b""

    with pytest.raises(DojoError) as error:
        _refresh(dojo, product)

    assert "2 Findings wurden nicht nachgefragt" in str(error.value)
    assert len(_single_reads(dojo)) == 1
    assert "ließ sich nicht lesen" in _now(rows[0]).message
    assert [(_now(r).status, r.message, r.checked) for r in rows[1:]] == [
        (Closure.SENT, "", None), (Closure.REOPENED, "", None)]
    assert _now(listed).status == Closure.REOPENED


@pytest.mark.django_db
def test_the_single_reads_are_counted(dojo):
    product = make_product(url=dojo.url)
    _elsewhere(dojo, 1, 2)
    _closure(product, 1, status=Closure.SENT, age=60)
    _closure(product, 2, status=Closure.REOPENED)
    seen = []
    client = clients.dojo_client(dojo.url)

    services.refresh_closures(product, [], client, seen.append)

    assert seen == ["Stand 1 von 2", "Stand 2 von 2"]


# --- sent with an unknown result --------------------------------------------------

@pytest.mark.django_db
@pytest.mark.parametrize("reason,flags", [("Behoben", {}),
                                          ("False Positive", {"false_p": True}),
                                          ("Out of Scope", {"out_of_scope": True})])
def test_a_sent_finding_that_is_inactive_is_closed(dojo, reason, flags):
    product = make_product(url=dojo.url)
    _findings(dojo)
    _inactive(dojo, 1, **flags)
    row = _closure(product, status=Closure.SENT, reason=reason)

    _refresh(dojo, product)

    assert _now(row).status == Closure.CLOSED and row.checked is not None
    assert "Ob dein Kommentar dort steht" in row.message
    assert "GET /api/v2/findings/1/" in dojo.requests and not _posts(dojo)


@pytest.mark.django_db
@pytest.mark.parametrize("reason", ["False Positive", "Out of Scope"])
def test_a_sent_finding_closed_for_another_reason_is_failed(dojo, reason):
    product = make_product(url=dojo.url)
    _findings(dojo)
    _inactive(dojo, 1)
    row = _closure(product, status=Closure.SENT, reason=reason)

    _refresh(dojo, product)

    assert _now(row).status == Closure.FAILED
    assert "geschlossen, aber nicht als %s" % reason in row.message


@pytest.mark.django_db
@pytest.mark.parametrize("age", [10, 11, 3000, -600])
def test_a_sent_finding_that_is_still_active_after_ten_minutes_is_failed(client, dojo, age):
    product = make_product(url=dojo.url)
    _findings(dojo, 1)
    report = _stored_report(product, [_finding(1)])
    Report.objects.update(created=timezone.now() - timedelta(days=30))
    row = _closure(product, status=Closure.SENT, age=age)
    assert "disabled" in _boxes(client.get("/findings/").content.decode())["1"]

    assert _refresh(dojo, product) == 0

    assert _now(row).status == Closure.FAILED
    assert NOT_EFFECTIVE in row.message and "Kommentar kann trotzdem" in row.message
    assert "DefectDojo nach, bevor du es erneut versuchst" in row.message
    box = _boxes(client.get("/findings/?bericht=%d" % report.pk).content.decode())["1"]
    assert "disabled" not in box


@pytest.mark.django_db
def test_a_young_sent_finding_that_is_active_stays_and_says_from_when(client, dojo):
    product = make_product(url=dojo.url)
    _findings(dojo, 1)
    row = _closure(product, status=Closure.SENT, age=9, message="Stand unklar: so war es.")
    when = timezone.localtime(_now(row).created + timedelta(minutes=10))

    _refresh(dojo, product)

    assert (_now(row).status, row.message) == (Closure.SENT, "Stand unklar: so war es.")
    assert row.checked is not None
    page = _text(client)
    assert "Ergebnis unbekannt" in page and "ab %s" % when.strftime("%H:%M") in page


@pytest.mark.django_db
def test_a_sent_finding_that_cannot_be_read_stays_with_the_reason(client, dojo):
    product = make_product(url=dojo.url)
    _findings(dojo, 1, 2)
    row = _closure(product, status=Closure.SENT, age=60)
    other = _closure(product, 2)
    dojo.status["finding"] = 500

    assert _refresh(dojo, product) == 1  # the other one was still asked about

    assert _now(row).status == Closure.SENT and row.checked is not None
    assert "ließ sich nicht lesen" in row.message and "500" in row.message
    assert _now(other).status == Closure.REOPENED
    assert "HTTP 500" in _text(client)


@pytest.mark.django_db
def test_a_refused_token_stops_the_refresh(dojo):
    product = make_product(url=dojo.url)
    _findings(dojo, 1, 2)
    rows = [_closure(product, n, status=Closure.SENT, age=60) for n in (1, 2)]
    dojo.status["finding"] = 401

    with pytest.raises(DojoError):
        _refresh(dojo, product)

    assert [r for r in dojo.requests if re.search(r"/findings/\d+/", r)] == [
        "GET /api/v2/findings/1/"]
    assert [_now(r).status for r in rows] == [Closure.SENT, Closure.SENT]


@pytest.mark.django_db
def test_only_closures_of_the_product_are_asked_about(dojo):
    product = make_product(url=dojo.url)
    other = make_product(url=dojo.url, dojo_id=2, name="zweite", chosen=False)
    _findings(dojo)
    row = _closure(other, status=Closure.REOPENED)

    _refresh(dojo, product)

    assert (_now(row).status, row.checked) == (Closure.REOPENED, None)


# --- with a report ------------------------------------------------------------------

def test_a_report_refreshes_before_it_filters_by_tag(job_db, client, kubectl, dojo):
    product, target = _setup(dojo)
    dojo.findings = {1: fake_finding(1, tags=["dev"]), 2: fake_finding(2, tags=["prod"])}
    rows = [_closure(product, n) for n in (1, 2)]

    _report(client, _valid_run(client, target))

    assert [_now(r).status for r in rows] == [Closure.REOPENED, Closure.REOPENED]
    report = Report.objects.get()
    assert [f["finding_id"] for f in report.data["findings"]] == ["1"]
    assert set(_boxes(client.get("/findings/").content.decode())) == {"1"}  # it is back
    assert Job.objects.get(kind="bericht").message == ""


def test_a_report_is_made_although_the_refresh_fails(job_db, client, kubectl, dojo, cluster):
    product, target = _setup(dojo)
    cluster.pods = [FakePod("web-1", labels={"app": "web"})]
    dojo.findings = {1: fake_finding(1, tags=["dev"])}
    row = _closure(product, status=Closure.SENT, age=60)
    run = _valid_run(client, target)
    dojo.status["finding"] = 401

    _report(client, run)

    job = Job.objects.get(kind="bericht")
    assert job.status == Job.DONE and Report.objects.count() == 1 and job.message == ""
    assert services.REFRESH_FAILED in job.refresh_note and "HTTP 401" in job.refresh_note
    assert _now(row).status == Closure.SENT
    _env(product, "prod")  # added later: nothing about the check is missing
    for path in (PAGE, "/laeufe/", "/findings/"):
        page = client.get(path).content.decode()
        assert "nicht fertig" not in page
        assert ("Stand der geschlossenen Findings" in page) == (path != "/findings/")


def test_an_unexpected_failure_of_the_refresh_keeps_the_report(job_db, client, kubectl, dojo,
                                                               monkeypatch, capsys):
    product, target = _setup(dojo)
    dojo.findings = {1: fake_finding(1, tags=["dev"])}
    run = _valid_run(client, target)

    def broken(*args):
        raise RuntimeError("interna")

    monkeypatch.setattr(services, "refresh_closures", broken)
    _report(client, run)

    job = Job.objects.get(kind="bericht")
    assert job.status == Job.DONE and Report.objects.count() == 1
    assert jobs.UNEXPECTED in job.refresh_note and "interna" not in job.refresh_note
    assert "interna" in capsys.readouterr().err


def _break_the_report(monkeypatch):
    def broken(*args):
        raise ValueError("Bewertung kaputt")

    monkeypatch.setattr(services, "report_of", broken)


def test_a_failed_refresh_stays_visible_when_the_report_fails_later(job_db, client, kubectl,
                                                                    dojo, monkeypatch):
    product, target = _setup(dojo)
    _closure(product, status=Closure.SENT, age=60)
    run = _valid_run(client, target)
    dojo.status["finding"] = 401
    _break_the_report(monkeypatch)

    _report(client, run)

    assert Job.objects.get(kind="bericht").status == Job.FAILED
    for path in (PAGE, "/laeufe/"):
        page = client.get(path).content.decode()
        assert services.REFRESH_FAILED in page and "HTTP 401" in page
    assert "Bewertung kaputt" in client.get("/laeufe/").content.decode()


def test_a_later_refresh_ends_the_notice_also_if_its_report_fails(job_db, client, kubectl,
                                                                  dojo, monkeypatch):
    product, target = _setup(dojo)
    _closure(product)
    run = _valid_run(client, target)
    _job(product, "verlauf", Job.FAILED, refresh_note=services.REFRESH_FAILED + ": alt")
    assert "alt" in _text(client)
    _break_the_report(monkeypatch)

    _report(client, run)

    assert Job.objects.get(kind="bericht").status == Job.FAILED
    assert services.REFRESH_FAILED not in _text(client)


def test_a_report_that_fails_before_the_refresh_keeps_the_notice(job_db, client, kubectl, dojo):
    product, target = _setup(dojo)
    run = _valid_run(client, target)
    _job(product, "verlauf", Job.FAILED, refresh_note=services.REFRESH_FAILED + ": alt")
    dojo.status["findings"] = 500

    _report(client, run)

    assert "alt" in _text(client)


@pytest.mark.django_db
@pytest.mark.parametrize("kind", ["bericht", "verlauf"])
def test_a_refresh_that_is_still_running_is_not_called_interrupted(client, kind):
    product = make_product()
    _closure(product)
    _job(product, kind, Job.RUNNING,
         refresh_note=services.REFRESH_FAILED + ": Der Vorgang wurde unterbrochen.")

    for path in (PAGE, "/laeufe/", "/findings/"):
        response = client.get(path)
        assert response.status_code == 200
        assert services.REFRESH_FAILED not in response.content.decode()


@pytest.mark.parametrize("status", [Closure.SENT, Closure.REOPENED])
def test_no_answer_to_the_only_single_read_is_in_the_note(job_db, client, dojo, status):
    product = make_product(url=dojo.url)
    _elsewhere(dojo, 1)
    row = _closure(product, status=status, age=60)
    dojo.wire["finding"] = b""

    _press(client, product)

    job = Job.objects.get()
    assert job.status == Job.FAILED and services.REFRESH_FAILED in job.refresh_note
    assert "abgebrochen" in job.refresh_note and "nachgefragt" not in job.refresh_note
    assert _now(row).status == status and "ließ sich nicht lesen" in row.message
    assert services.REFRESH_FAILED in _text(client)


@pytest.mark.django_db
@pytest.mark.parametrize("status", [Job.FAILED, Job.ABORTED])
def test_the_runs_page_keeps_the_note_after_a_job_that_did_not_end_well(client, status):
    product = make_product()
    _closure(product)
    _job(product, "bericht", status,
         refresh_note=services.REFRESH_FAILED + ": Der Vorgang wurde unterbrochen.")

    page = client.get("/laeufe/").content.decode()

    assert services.REFRESH_FAILED in page


def test_http_504_on_a_single_read_is_in_the_note(job_db, client, dojo):
    product = make_product(url=dojo.url)
    _elsewhere(dojo, 1, 2)
    rows = [_closure(product, n, status=Closure.SENT, age=60) for n in (1, 2)]
    dojo.status["finding"] = 504

    _press(client, product)

    job = Job.objects.get()
    assert job.status == Job.FAILED and services.REFRESH_FAILED in job.refresh_note
    assert "HTTP 504" in job.refresh_note
    assert "1 Finding wurde nicht nachgefragt" in job.refresh_note
    assert "HTTP 504" in _now(rows[0]).message and _now(rows[1]).message == ""
    assert "HTTP 504" in _text(client)


# --- the button ---------------------------------------------------------------------

def _press(client, product):
    response = client.post(REFRESH, {"product": product.pk})
    jobs.wait_idle(10)
    return response


def test_the_button_starts_a_job_that_refreshes(job_db, client, dojo):
    product = make_product(url=dojo.url)
    _findings(dojo, 1)
    row = _closure(product)
    assert "Stand aktualisieren" in _text(client)

    assert _press(client, product)["Location"] == PAGE

    job = Job.objects.get()
    assert (job.kind, job.status, job.message) == ("verlauf", Job.DONE, "")
    assert _now(row).status == Closure.REOPENED and not _posts(dojo)


def test_a_failed_refresh_is_on_the_page(job_db, client, dojo):
    product = make_product(url=dojo.url)
    _closure(product)
    dojo.status["findings"] = 401

    _press(client, product)

    page = _text(client)
    assert services.REFRESH_FAILED in page and "HTTP 401" in page


@pytest.mark.django_db
def test_the_button_is_not_offered_without_anything_to_ask(client, dojo):
    product = make_product(url=dojo.url)
    _closure(product, status=Closure.SKIPPED)

    assert "Stand aktualisieren" not in _text(client)
    assert client.post(REFRESH, {"product": product.pk}).status_code == 302
    assert not Job.objects.exists()


def test_the_button_of_another_product_does_nothing(job_db, client, dojo):
    old = make_product(url=dojo.url, dojo_id=2, name="alt")
    product = make_product(url=dojo.url)
    _closure(product)

    response = _press(client, old)

    assert "Produkt wurde inzwischen gewechselt" in response.content.decode()
    assert not Job.objects.exists()


def test_the_button_is_refused_while_a_job_runs(client, busy):
    product = make_product()
    _closure(product)

    assert "Es läuft schon ein Vorgang." in client.post(
        REFRESH, {"product": product.pk}).content.decode()


@pytest.mark.django_db
def test_the_button_needs_a_post(client):
    assert client.get(REFRESH).status_code == 405


# --- the page -----------------------------------------------------------------------

@pytest.mark.django_db
def test_the_page_shows_the_orders_of_the_product_newest_first(client, dojo):
    product = make_product(url=dojo.url)
    other = make_product(url=dojo.url, dojo_id=2, name="zweite", chosen=False)
    first, second = _job(product), _job(product)
    _closure(product, 1, job=first, comment="Erster Auftrag.", age=60)
    _closure(product, 2, job=first, comment="Erster Auftrag.", age=60)
    _closure(product, 3, job=second, comment="Zeile eins\nZeile zwei",
             reason="Out of Scope", evidence=dict(EVIDENCE, required=False))
    _closure(other, 4, comment="Fremd.")

    page = _text(client)

    assert page.index("CVE-BEISPIEL-3") < page.index("CVE-BEISPIEL-1") \
        < page.index("CVE-BEISPIEL-2")
    assert "CVE-BEISPIEL-4" not in page and "Fremd." not in page
    assert page.count("Erster Auftrag.") == 1
    assert "Zeile eins\nZeile zwei" in page
    created = timezone.localtime(Closure.objects.get(finding_id="1").created)
    for text in (created.strftime("%d.%m.%Y %H:%M"), "python313", "3.13.16", "Behoben",
                 "Out of Scope", "geschlossen", "<details", "neuer, installiert war 3.13.18-1.1",
                 "nicht installiert", "beispiel-modul", "keine Umgebung",
                 "Für diesen Grund nicht nötig"):
        assert text in page
    assert page.count("Für diesen Grund nicht nötig") == 1
    link = '<a href="%s/finding/1" target="_blank" rel="noopener noreferrer">' % dojo.url
    assert link in page
    assert not dojo.requests


@pytest.mark.django_db
def test_rows_without_job_or_evidence_are_shown(client):
    product = make_product()
    job = _job(product)
    _closure(product, 1, job=job, status=Closure.SKIPPED, evidence={}, message="übergangen")
    _closure(product, 2, job=job, status=Closure.FAILED, evidence={}, package="", version="")
    job.delete()  # the rows stay, without a job

    page = _text(client)

    assert "CVE-BEISPIEL-1" in page and "CVE-BEISPIEL-2" in page
    assert "übersprungen" in page and "fehlgeschlagen" in page and "ohne Paketangabe" in page
    assert "Kein Prüfergebnis" in page
    assert re.search(r'<li class="entry muted"', page)


@pytest.mark.django_db
def test_foreign_texts_are_text(client):
    product = make_product()
    mark = "<b>x</b>"
    evidence = {"required": True, "version": mark, "tags": [mark], "plain_tags": [mark],
                "environments": {mark: {"state": "noch_da", "versions": [mark], "detail": mark,
                                        "unreadable": [mark], "checked": None}}}
    _closure(product, 1, vuln_id=mark, package=mark, version=mark, comment=mark, reason=mark,
             message=mark, evidence=evidence, status=Closure.REOPENED)

    response = client.get(PAGE)

    assert mark not in response.content.decode()
    assert "&lt;b&gt;x&lt;/b&gt;" in response.content.decode()


@pytest.mark.django_db
def test_an_empty_history(client):
    assert "Wähle zuerst" in _text(client)
    make_product()
    assert "Noch nichts geschlossen" in _text(client)


@pytest.mark.django_db
def test_fifty_orders_per_page_with_a_constant_number_of_queries(client):
    product = make_product()

    def queries():
        with CaptureQueriesContext(connection) as captured:
            assert client.get(PAGE).status_code == 200
        return len(captured)

    _closure(product, 1, job=_job(product))
    few = queries()
    for number in range(2, 56):
        job = _job(product) if number % 2 else None
        _closure(product, number, job=job)
        if job:
            _closure(product, number + 100, job=job)

    assert queries() == few
    first, second = _text(client), _text(client, "?seite=2")
    assert first.count('<section class="card order pad">') == 50
    assert second.count('<section class="card order pad">') == 5
    assert "?seite=2" in first and "?seite=1" in second
    assert "CVE-BEISPIEL-155" in first and "CVE-BEISPIEL-1<" in second
    assert _text(client, "?seite=quatsch").count('<section class="card order pad">') == 50
