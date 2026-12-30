"""Closing findings: what reaches DefectDojo, what is stored, what the page says."""
import html
import re
from datetime import timedelta
from pathlib import Path

import pytest
from django.db import OperationalError, connection
from django.test import Client
from django.utils import timezone

from conftest import TOKEN, make_product
from fake_dojo import fake_finding
from fakes import FakeContainer, FakePod
from libscanner.ui import jobs, services
from libscanner.ui.models import Closure, EnvCheck, Job, PlainTag
from test_findings_seite import _boxes, _check, _env, _finding, _report

CLOSE = "/findings/schliessen/"
NEW = {"python313": ["3.13.18-1.1"]}
OLD = {"python313": ["3.13.15-1.1"]}
NEWER = FakeContainer(rpm=[{"name": "python313", "version": "3.13.20", "release": "1.1"}])
CHANGED = ("Die Prüfung ergibt inzwischen etwas anderes (%s). Sieh dir den Kommentar noch "
           "einmal an.")
COMMENT = "Im Image ist eine neuere Version."
TITLE = "CVE-BEISPIEL-%s | app | rpm/python313:3.13.16"
STAYS = "Bleibt auch bei neuen Scans geschlossen."
HINT = ("Status und Kommentar gehen an DefectDojo. Verknüpfte Jira-Tickets können sich "
        "mitändern.")


def _setup(dojo, tags=(["dev"],)):
    """A product and its report, with the same findings 1, 2, ... in DefectDojo."""
    product = make_product(url=dojo.url)
    dojo.findings = {n: fake_finding(n, TITLE % n, tags=list(t)) for n, t in enumerate(tags, 1)}
    report = _report(product, [_finding(n, tags=t) for n, t in enumerate(tags, 1)])
    return product, report


def _shown(client, report):
    """The hidden fields that say what the page shows of the checks, by finding."""
    page = client.get("/findings/?bericht=%d" % report.pk).content.decode()
    return dict(re.findall(r'<input type="hidden" name="(stand-[^"]*)" value="([^"]*)"', page))


def _post(client, report, ids, reason="Behoben", comment=COMMENT, query="", shown=None, **more):
    """``shown``: the hidden fields of an older page; by default those of the page as it is."""
    data = {"product": report.run.product_id, "bericht": report.pk, "finding": ids,
            "grund": reason, "kommentar": comment}
    data.update(_shown(client, report) if shown is None else shown)
    data.update(more)
    response = client.post(CLOSE + query, data)
    jobs.wait_idle(10)
    return response


def _close(client, report, ids, *args, **kwargs):
    response = _post(client, report, ids, *args, **kwargs)
    assert response.status_code == 302, _text(response)
    return Job.objects.filter(kind="schliessen").latest("pk")


def _text(response):
    return html.unescape(response.content.decode())


def _page(client, query=""):
    return _text(client.get("/findings/" + query))


def _rows():
    return {c.finding_id: (c.status, c.message) for c in Closure.objects.order_by("pk")}


def _posts(dojo):
    return [r for r in dojo.requests if r.startswith("POST")]


@pytest.fixture
def broken_table(job_db):
    """``broken_table("INSERT", "2")``: the database refuses that for finding 2."""
    table = Closure._meta.db_table

    def refuse(action, finding_id):
        with connection.cursor() as cursor:
            cursor.execute("CREATE TRIGGER kaputt BEFORE %s ON %s WHEN NEW.finding_id = '%s' "
                           "BEGIN SELECT RAISE(ABORT, 'Platte voll'); END"
                           % (action, table, finding_id))

    yield refuse
    jobs.wait_idle(10)
    with connection.cursor() as cursor:
        cursor.execute("DROP TRIGGER IF EXISTS kaputt")


# --- the decision ----------------------------------------------------------------

def test_fixed_everywhere_is_closed_with_comment_and_evidence(job_db, client, dojo, cluster):
    product, report = _setup(dojo, [["dev", "prod"]])
    dev = _check(_env(product, "dev"), rpm=NEW)
    _check(_env(product, "prod"), rpm={})
    job = _close(client, report, ["1"])

    assert (job.status, job.message) == (Job.DONE, "")
    assert dojo.notes == {1: [COMMENT]}
    assert dojo.closes == [{"is_mitigated": True, "false_p": False, "out_of_scope": False,
                            "note": COMMENT}]
    row = Closure.objects.get()
    assert (row.status, row.finding_id, row.vuln_id, row.package, row.version) == (
        Closure.CLOSED, "1", "CVE-BEISPIEL-1", "python313", "3.13.16")
    assert (row.product, row.job, row.reason, row.comment) == (product, job, "Behoben", COMMENT)
    assert row.evidence["required"] is True
    assert row.evidence["environments"] == {
        "dev": {"state": "neuer", "versions": ["3.13.18-1.1"], "detail": "", "unreadable": [],
                "checked": dev.created.isoformat()},
        "prod": {"state": "weg", "versions": [], "detail": "", "unreadable": [],
                 "checked": product.environments.get(tag="prod").checks.get()
                 .created.isoformat()}}
    assert not cluster.calls  # fresh enough


def test_an_old_version_in_prod_locks_on_the_server(job_db, client, dojo):
    product, report = _setup(dojo, [["dev", "prod"]])
    _check(_env(product, "dev"), rpm=NEW)
    _check(_env(product, "prod"), rpm=OLD)
    _close(client, report, ["1"])

    assert _rows() == {"1": (Closure.SKIPPED, "läuft noch in prod")}
    assert Closure.objects.get().evidence["environments"]["prod"]["versions"] == ["3.13.15-1.1"]
    assert not _posts(dojo)
    assert set(_boxes(client.get("/findings/").content.decode())) == {"1"}


@pytest.mark.parametrize("reason,flag", [("False Positive", "false_p"),
                                         ("Out of Scope", "out_of_scope")])
def test_the_other_reasons_need_no_check(job_db, client, dojo, cluster, reason, flag):
    product, report = _setup(dojo, [["dev", "unbekannt"]])
    _check(_env(product, "dev"), rpm=OLD, age=300)
    _close(client, report, ["1"], reason)

    assert dojo.findings[1][flag] and not dojo.findings[1]["active"]
    row = Closure.objects.get()
    assert row.status == Closure.CLOSED
    assert row.evidence["required"] is False
    assert (row.evidence["tags"], row.evidence["plain_tags"]) == (["dev", "unbekannt"], [])
    assert row.evidence["environments"]["dev"]["state"] == "noch_da"
    assert not cluster.calls


@pytest.mark.parametrize("pods,status", [
    (FakeContainer(rpm=[{"name": "python313", "version": "3.13.15", "release": "1.1"}]),
     Closure.SKIPPED),
    (FakeContainer(), Closure.CLOSED)])
def test_an_old_check_is_repeated_and_the_new_one_counts(job_db, client, dojo, cluster, pods,
                                                         status):
    product, report = _setup(dojo)
    _check(_env(product, "dev"), rpm=NEW, age=61)
    cluster.pods = [FakePod("web-1", [pods])]
    _close(client, report, ["1"])

    assert cluster.calls
    assert Closure.objects.get().status == status
    assert len(dojo.closes) == (status == Closure.CLOSED)


def test_a_check_of_59_minutes_is_not_repeated(job_db, client, dojo, cluster):
    product, report = _setup(dojo)
    _check(_env(product, "dev"), rpm=NEW, age=59)
    _close(client, report, ["1"])

    assert not cluster.calls and Closure.objects.get().status == Closure.CLOSED


@pytest.mark.parametrize("before", ["missing", "failed", "void"])
def test_a_check_that_does_not_count_is_made_once_for_all(job_db, client, dojo, cluster, before):
    """The page showed no result, so what the check finds now must be looked at first."""
    product, report = _setup(dojo, [["dev"], ["dev"], ["dev", "prod"]])
    dev, prod = _env(product, "dev"), _env(product, "prod")
    _env(product, "preprod")  # of no finding
    _check(prod, rpm=NEW)
    if before != "missing":
        _check(dev, rpm=NEW, error="kein Zugriff" if before == "failed" else "")
    if before == "void":  # a namespace added after the report
        dev.targets.create(context="kontext", namespace="zweiter")
    cluster.pods = [FakePod("web-1"), FakePod("web-2", namespace="zweiter")]
    _close(client, report, ["1", "2", "3"])

    assert _rows()["1"] == (Closure.SKIPPED,
                            CHANGED % "dev: neuer, installiert ist 3.13.18-1.1")
    assert {c.status for c in Closure.objects.all()} == {Closure.SKIPPED}
    listings = [c for c in cluster.calls if "pods" in c]
    assert len(listings) == (2 if before == "void" else 1)

    calls = len(cluster.calls)
    _close(client, report, ["1", "2", "3"])
    assert {s for s, _ in _rows().values()} == {Closure.CLOSED} and len(cluster.calls) == calls


def test_an_added_namespace_with_the_old_version_locks(job_db, client, dojo, cluster):
    product, report = _setup(dojo)
    dev = _env(product, "dev")
    _check(dev, rpm=NEW)
    dev.targets.create(context="kontext", namespace="zweiter")
    cluster.pods = [FakePod("web-1"), FakePod("web-2", [FakeContainer(
        digest="sha256:bbb",
        rpm=[{"name": "python313", "version": "3.13.16", "release": "1"}])], "zweiter")]
    _close(client, report, ["1"])

    assert Closure.objects.get().status == Closure.SKIPPED and not _posts(dojo)


def test_a_failed_repetition_is_the_reason_at_the_finding(job_db, client, dojo, cluster):
    product, report = _setup(dojo)
    _check(_env(product, "dev"), rpm=NEW, age=61)
    cluster.get_error = "Unable to connect <weg>"
    job = _close(client, report, ["1"])

    status, message = _rows()["1"]
    assert status == Closure.SKIPPED and "Unable to connect <weg>" in message
    assert job.status == Job.DONE and not _posts(dojo)
    assert "Unable to connect &lt;weg&gt;" in client.get("/findings/").content.decode()


@pytest.mark.parametrize("raises", [True, False])
def test_a_repetition_that_was_not_stored_does_not_count(job_db, client, dojo, cluster, capsys,
                                                         monkeypatch, raises):
    """The old check says "neuer"; it must not pass for the new one."""
    product, report = _setup(dojo)
    _check(_env(product, "dev"), rpm=NEW, age=61)
    cluster.pods = [FakePod("web-1")]

    def store(*args):
        # as if it had become fresh, but from before the repetition
        EnvCheck.objects.update(created=timezone.now() - timedelta(minutes=5))
        if raises:
            raise OperationalError("database is locked")

    monkeypatch.setattr(services, "_store_check", store)
    _close(client, report, ["1"])

    status, message = _rows()["1"]
    assert status == Closure.SKIPPED and not _posts(dojo)
    assert "in dev nicht prüfbar" in message
    assert ("database is locked" in message) == raises
    assert ("OperationalError" in capsys.readouterr().err) == raises


def test_a_check_that_gets_too_old_meanwhile_locks(job_db, client, dojo, cluster):
    product, report = _setup(dojo, [["dev"], ["dev"]])
    _check(_env(product, "dev"), rpm=NEW, age=59)

    def before(kind, finding_id):
        if kind == "close":
            EnvCheck.objects.update(created=timezone.now() - timedelta(minutes=61))
            connection.close()

    dojo.before = before
    _close(client, report, ["1", "2"])

    assert _rows()["1"][0] == Closure.CLOSED
    assert _rows()["2"][0] == Closure.SKIPPED
    assert "Die Prüfung ist inzwischen älter als 60 Minuten" in _rows()["2"][1]
    assert dojo.notes == {1: [COMMENT]} and not cluster.calls


def test_a_check_from_the_future_is_repeated(job_db, client, dojo, cluster):
    product, report = _setup(dojo)
    _check(_env(product, "dev"), rpm=NEW, age=-600)
    cluster.pods = [FakePod("web-1", [FakeContainer(
        rpm=[{"name": "python313", "version": "3.13.15", "release": "1.1"}])])]
    assert "Zeitpunkt in der Zukunft" in _page(client)
    _close(client, report, ["1"])

    assert cluster.calls and not _posts(dojo)
    assert _rows() == {"1": (Closure.SKIPPED, "läuft noch in dev")}


def test_a_check_from_the_future_locks_if_the_new_one_was_not_stored(job_db, client, dojo,
                                                                     cluster, monkeypatch):
    product, report = _setup(dojo)
    _check(_env(product, "dev"), rpm=NEW, age=-600)
    monkeypatch.setattr(services, "_store_check", lambda *args: None)
    _close(client, report, ["1"])

    assert _rows()["1"][0] == Closure.SKIPPED and "Zukunft" in _rows()["1"][1]
    assert not _posts(dojo)


def test_a_tag_that_is_not_classified_locks(job_db, client, dojo):
    product, report = _setup(dojo, [["dev", "beispiel-modul"], ["dev", "neu"]])
    _check(_env(product, "dev"), rpm=NEW)
    PlainTag.objects.create(product=product, tag="beispiel-modul")
    _close(client, report, ["1", "2"])

    assert _rows()["1"][0] == Closure.CLOSED
    assert _rows()["2"] == (Closure.SKIPPED, "Tag neu ist nicht eingeordnet")
    evidence = Closure.objects.get(finding_id="1").evidence
    assert evidence["tags"] == ["dev", "beispiel-modul"]
    assert evidence["plain_tags"] == ["beispiel-modul"]
    assert evidence["version"] == "3.13.16"


# --- the check has changed since the page was shown ----------------------------------

def _suggested(client, report):
    page = client.get("/findings/?bericht=%d" % report.pk).content.decode()
    return html.unescape(re.search(r'value="1"[^>]*data-suggestion="([^"]*)"', page).group(1))


def _replace_check(environment, **kwargs):
    environment.checks.all().delete()
    return _check(environment, **kwargs)


def test_a_repeat_with_another_version_does_not_close_with_the_old_text(job_db, client, dojo,
                                                                        cluster):
    product, report = _setup(dojo)
    _check(_env(product, "dev"), rpm=NEW, age=61)
    cluster.pods = [FakePod("web-1", [NEWER])]
    comment = _suggested(client, report)
    assert "installiert ist 3.13.18-1.1 (dev)" in comment
    _close(client, report, ["1"], comment=comment)

    message = CHANGED % "dev: neuer, installiert ist 3.13.20-1.1"
    assert _rows() == {"1": (Closure.SKIPPED, message)} and not _posts(dojo)
    assert Closure.objects.get().evidence["environments"]["dev"]["versions"] == ["3.13.20-1.1"]
    assert message in _page(client)

    # the page now shows the new result, and with its text the finding can be closed
    comment = _suggested(client, report)
    assert "installiert ist 3.13.20-1.1 (dev)" in comment
    _close(client, report, ["1"], comment=comment)
    assert dojo.notes == {1: [comment]}


@pytest.mark.parametrize("comment", [None, "Selbst geschrieben."])
def test_a_check_from_a_second_tab_does_not_close_with_the_old_text(job_db, client, dojo, cluster,
                                                                    comment):
    product, report = _setup(dojo)
    _check(_env(product, "dev"), rpm=NEW)
    shown, suggested = _shown(client, report), _suggested(client, report)
    cluster.pods = [FakePod("web-1", [FakeContainer(
        rpm=[{"name": "bash", "version": "5.2", "release": "1"}])])]
    client.post("/findings/pruefen/", {"product": product.pk})
    jobs.wait_idle(10)
    _close(client, report, ["1"], comment=comment or suggested, shown=shown)

    assert _rows() == {"1": (Closure.SKIPPED, CHANGED % "dev: nicht installiert")}
    assert not _posts(dojo)


def test_a_repeat_with_the_same_result_closes(job_db, client, dojo, cluster):
    product, report = _setup(dojo, [["dev", "prod"]])
    _check(_env(product, "dev"), rpm=NEW, age=61)
    _check(_env(product, "prod"), rpm=NEW)
    cluster.pods = [FakePod("web-7")]  # another pod, the same version
    _close(client, report, ["1"])

    assert cluster.calls and dojo.notes == {1: [COMMENT]}


@pytest.mark.parametrize("now,text", [
    ({}, "dev: neuer, installiert ist 3.13.18-1.1; prod: nicht installiert"),
    ({"python313": ["3.13.18-1.1", "3.13.20-1.1"]},
     "dev: neuer, installiert ist 3.13.18-1.1; prod: neuer, installiert ist 3.13.18-1.1, "
     "3.13.20-1.1")])
def test_one_changed_environment_of_several_is_enough(job_db, client, dojo, now, text):
    product, report = _setup(dojo, [["dev", "prod"], ["dev"]])
    _check(_env(product, "dev"), rpm=NEW)
    prod = _env(product, "prod")
    _check(prod, rpm=NEW)
    shown = _shown(client, report)
    _replace_check(prod, rpm=now)
    _close(client, report, ["1", "2"], shown=shown)

    assert _rows()["1"] == (Closure.SKIPPED, CHANGED % text)
    assert dojo.notes == {2: [COMMENT]}  # not in prod


@pytest.mark.parametrize("value", [None, "", "x", "0" * 64, "ä\x00\ud7ff", "of another finding"])
def test_a_missing_or_forged_value_does_not_close(job_db, client, dojo, value):
    product, report = _setup(dojo, [["dev"], ["dev", "prod"]])
    _check(_env(product, "dev"), rpm=NEW)
    _check(_env(product, "prod"), rpm=NEW)
    shown = _shown(client, report)
    if value is None:
        del shown["stand-1"]
    else:
        shown["stand-1"] = shown["stand-2"] if value == "of another finding" else value
    _close(client, report, ["1", "2"], shown=shown)

    assert _rows()["1"] == (Closure.SKIPPED,
                            CHANGED % "dev: neuer, installiert ist 3.13.18-1.1")
    assert dojo.notes == {2: [COMMENT]}


def test_a_lock_is_named_before_a_change(job_db, client, dojo):
    product, report = _setup(dojo)
    dev = _env(product, "dev")
    _check(dev, rpm=NEW)
    shown = _shown(client, report)
    _replace_check(dev, rpm=OLD)
    _close(client, report, ["1"], shown=shown)

    assert _rows() == {"1": (Closure.SKIPPED, "läuft noch in dev")}


@pytest.mark.parametrize("reason", ["False Positive", "Out of Scope"])
def test_the_other_reasons_do_not_ask_what_the_page_showed(job_db, client, dojo, reason):
    product, report = _setup(dojo)
    _check(_env(product, "dev"), rpm=NEW)
    _close(client, report, ["1"], reason, shown={})

    assert dojo.notes == {1: [COMMENT]}


def test_an_environment_added_in_defectdojo_was_not_on_the_page(job_db, client, dojo):
    """A new look at the page would not show it either: that takes a new report."""
    product, report = _setup(dojo)
    _check(_env(product, "dev"), rpm=NEW)
    _check(_env(product, "prod"), rpm=NEW)
    dojo.findings[1]["tags"] = ["dev", "prod"]
    _close(client, report, ["1"])

    status, message = _rows()["1"]
    assert status == Closure.SKIPPED and not _posts(dojo)
    assert message.startswith(CHANGED % (
        "dev: neuer, installiert ist 3.13.18-1.1; prod: neuer, installiert ist 3.13.18-1.1"))
    assert "seit dem Bericht" in message and "neuen Bericht" in message


def test_an_environment_removed_in_defectdojo_changes_nothing(job_db, client, dojo):
    product, report = _setup(dojo, [["dev", "prod"]])
    _check(_env(product, "dev"), rpm=NEW)
    _check(_env(product, "prod"), rpm=NEW)
    dojo.findings[1]["tags"] = ["dev"]
    _close(client, report, ["1"])

    assert dojo.notes == {1: [COMMENT]}


def test_a_refused_form_keeps_comment_and_value_while_the_check_is_the_same(busy, client, dojo):
    product, report = _setup(dojo)
    _check(_env(product, "dev"), rpm=NEW)
    shown = _shown(client, report)
    page = client.post(CLOSE, {"product": product.pk, "bericht": report.pk, "finding": ["1"],
                               "grund": "Behoben", "kommentar": "Mein Text", **shown})
    page = page.content.decode()

    assert shown and 'name="stand-1" value="%s"' % shown["stand-1"] in page
    assert ">Mein Text</textarea>" in page and "etwas anderes" not in page


@pytest.mark.parametrize("reason,replaced", [
    ("Behoben", True), ("", True), ("False Positive", False), ("Out of Scope", False)])
def test_a_refused_form_with_a_new_check_shows_the_new_suggestion(busy, client, dojo, reason,
                                                                  replaced):
    """Its page carries the value of the new check: the old text must not go with it."""
    product, report = _setup(dojo, [["dev"], ["dev"]])
    dev = _env(product, "dev")
    _check(dev, rpm=NEW)
    shown = _shown(client, report)
    _replace_check(dev, rpm={"python313": ["3.13.20-1.1"]})
    page = client.post(CLOSE, {"product": product.pk, "bericht": report.pk, "finding": ["1", "2"],
                               "grund": reason, "kommentar": "Mein <b>Text", **shown})
    page = page.content.decode()

    current = _shown(client, report)
    assert current != shown and 'name="stand-1" value="%s"' % current["stand-1"] in page
    comment = html.unescape(re.search(r"<textarea[^>]*>(.*?)</textarea>", page, re.S).group(1))
    if replaced:
        assert comment == "python313: Finding nennt 3.13.16, installiert ist 3.13.20-1.1 (dev)."
        assert "etwas anderes" in page and "„Mein &lt;b&gt;Text“" in page  # nothing is lost
    else:
        assert comment == "Mein <b>Text" and "etwas anderes" not in page


def test_a_refused_form_with_a_new_check_does_not_repeat_the_token(db, client, dojo):
    product, report = _setup(dojo)
    _check(_env(product, "dev"), rpm=NEW)
    response = _post(client, report, ["1"], comment="siehe " + TOKEN, shown={})

    assert "etwas anderes" in _text(response) and TOKEN not in _text(response)


def test_six_hundred_findings_with_a_changed_package(job_db, client, dojo, cluster):
    product = make_product(url=dojo.url)
    names = {n: "python313" if n % 3 else "libz1" for n in range(1, 601)}
    dojo.findings = {n: fake_finding(n, "CVE-BEISPIEL-%d | app | rpm/%s:1.0" % (n, name),
                                     tags=["dev", "prod"]) for n, name in names.items()}
    report = _report(product, [_finding(n, name=name, version="1.0", tags=["dev", "prod"])
                               for n, name in names.items()])
    installed = {"python313": ["3.13.18-1.1"], "libz1": ["1.3-1"]}
    _check(_env(product, "dev"), rpm=installed, age=61)
    _check(_env(product, "prod"), rpm=installed)
    cluster.pods = [FakePod("web-1", [FakeContainer(rpm=[
        {"name": "python313", "version": "3.13.18", "release": "1.1"},
        {"name": "libz1", "version": "1.4", "release": "1"}])])]
    shown = _shown(client, report)
    assert len(shown) == 600
    response = client.post(CLOSE, {
        "product": product.pk, "bericht": report.pk, "finding": [str(n) for n in names],
        "grund": "Behoben", "kommentar": COMMENT, **shown})
    assert response.status_code == 302
    jobs.wait_idle(60)

    rows = _rows()
    for n, name in names.items():
        assert rows[str(n)][0] == (Closure.CLOSED if name == "python313" else Closure.SKIPPED)
    assert set(dojo.notes) == {n for n, name in names.items() if name == "python313"}
    assert "400 geschlossen" in _page(client) and "200 übersprungen" in _page(client)


# --- the finding has changed -------------------------------------------------------

@pytest.mark.parametrize("change,text", [
    ({"active": False}, "nicht mehr aktiv"),
    ({"title": "CVE-BEISPIEL-1 | app | rpm/libcurl4:3.13.16"}, "rpm/libcurl4 3.13.16"),
    ({"title": "CVE-BEISPIEL-1 | app | rpm/python313:3.13.17"}, "rpm/python313 3.13.17"),
    ({"title": "CVE-BEISPIEL-1 | app | rpm/python313:1:3.13.16"}, "rpm/python313 1:3.13.16"),
    ({"title": "Ohne Paket"}, "ohne Paketangabe"),
    ({"title": "CVE-BEISPIEL-1 | app | pypi/python313:3.13.16"}, "pypi/python313 3.13.16")])
@pytest.mark.parametrize("reason", ["Behoben", "False Positive"])
def test_a_finding_that_changed_is_skipped(job_db, client, dojo, change, text, reason):
    product, report = _setup(dojo)
    _check(_env(product, "dev"), rpm=NEW)
    dojo.findings[1].update(change)
    _close(client, report, ["1"], reason)

    status, message = _rows()["1"]
    assert status == Closure.SKIPPED and text in message
    assert not _posts(dojo)


def test_the_same_package_written_differently_is_not_a_change(job_db, client, dojo):
    product = make_product(url=dojo.url)
    dojo.findings = {1: fake_finding(1, "X | app | pypi/Beispiel_Paket:1.0", tags=["dev"])}
    report = _report(product, [_finding(1, kind="pypi", name="beispiel-paket", version="1.0")])
    _check(_env(product, "dev"), pypi={"beispiel-paket": ["1.1"]})
    _close(client, report, ["1"])

    assert Closure.objects.get().status == Closure.CLOSED


def test_a_tag_added_since_the_report_counts(job_db, client, dojo):
    product, report = _setup(dojo)
    _check(_env(product, "dev"), rpm=NEW)
    _check(_env(product, "prod"), rpm=OLD)
    dojo.findings[1]["tags"] = ["dev", "prod"]
    _close(client, report, ["1"])

    assert _rows() == {"1": (Closure.SKIPPED, "läuft noch in prod")} and not _posts(dojo)


def test_tags_changed_between_the_two_readings_count(job_db, client, dojo):
    product, report = _setup(dojo)
    _check(_env(product, "dev"), rpm=NEW)
    _check(_env(product, "prod"), rpm=OLD)
    readings = []

    def before(kind, finding_id):
        readings.append(kind)
        if len(readings) == 2:
            dojo.findings[1]["tags"] = ["dev", "prod"]

    dojo.before = before
    _close(client, report, ["1"])

    assert readings == ["finding", "finding"]
    assert _rows() == {"1": (Closure.SKIPPED, "läuft noch in prod")}


def test_a_finding_defectdojo_no_longer_has_does_not_stop_the_others(job_db, client, dojo):
    product, report = _setup(dojo, [["dev"], ["dev"]])
    _check(_env(product, "dev"), rpm=NEW)
    del dojo.findings[1]
    job = _close(client, report, ["1", "2"])

    assert job.status == Job.DONE
    assert _rows()["1"][0] == Closure.FAILED and "HTTP 404" in _rows()["1"][1]
    assert _rows()["2"][0] == Closure.CLOSED


# --- sending -------------------------------------------------------------------------

def test_the_row_is_there_as_sent_when_the_post_arrives(job_db, client, dojo):
    product, report = _setup(dojo)
    _check(_env(product, "dev"), rpm=NEW)
    seen = []

    def before(kind, finding_id):
        if kind == "close":
            seen.extend(Closure.objects.values_list("finding_id", "status", "comment"))
            connection.close()

    dojo.before = before
    _close(client, report, ["1"])

    assert seen == [("1", Closure.SENT, COMMENT)]
    assert Closure.objects.get().status == Closure.CLOSED


def test_without_the_row_nothing_is_sent(broken_table, client, dojo, capsys):
    product, report = _setup(dojo, [["dev"]] * 3)
    _check(_env(product, "dev"), rpm=NEW)
    broken_table("INSERT", "2")
    job = _close(client, report, ["1", "2", "3"])

    assert dojo.notes == {1: [COMMENT]} and len(_posts(dojo)) == 1
    assert set(_rows()) == {"1"}
    assert job.status == Job.FAILED
    assert "CVE-BEISPIEL-2" in job.message and "Platte voll" in job.message
    assert "2 Findings wurden nicht versucht." in job.message
    page = _page(client)
    assert job.message in page and "1 geschlossen" in page
    assert "Platte voll" in capsys.readouterr().err


def test_a_result_that_cannot_be_stored_stays_sent_and_is_named(broken_table, client, dojo,
                                                                capsys):
    product, report = _setup(dojo, [["dev"]] * 3)
    _check(_env(product, "dev"), rpm=NEW)
    broken_table("UPDATE", "2")
    job = _close(client, report, ["1", "2", "3"])

    assert dojo.notes == {1: [COMMENT], 2: [COMMENT]}
    assert {i: s for i, (s, _) in _rows().items()} == {"1": Closure.CLOSED, "2": Closure.SENT}
    assert job.status == Job.FAILED
    assert "CVE-BEISPIEL-2" in job.message and "Geschlossen als Behoben." in job.message
    assert "1 Finding wurde nicht versucht." in job.message
    assert "in DefectDojo nachsehen" in _page(client)
    capsys.readouterr()


def test_one_that_fails_does_not_stop_the_others(job_db, client, dojo):
    product, report = _setup(dojo, [["dev"]] * 3)
    _check(_env(product, "dev"), rpm=NEW)

    def before(kind, finding_id):
        dojo.status = {"close": 500} if finding_id == 2 else {}

    dojo.before = before
    job = _close(client, report, ["1", "2", "3"])

    assert job.status == Job.DONE and dojo.notes == {1: [COMMENT], 3: [COMMENT]}
    # it may have been carried out all the same
    assert [s for s, _ in _rows().values()] == [Closure.CLOSED, Closure.SENT, Closure.CLOSED]
    assert "HTTP 500" in _rows()["2"][1]
    assert len(_posts(dojo)) == 3  # nothing twice
    page = client.get("/findings/").content.decode()
    assert set(_boxes(page)) == {"2"} and " disabled" in _boxes(page)["2"]
    assert "2 geschlossen" in page and "1 unklar, in DefectDojo nachsehen" in page


def test_a_refused_one_stays_in_the_list_to_be_tried_again(job_db, client, dojo):
    product, report = _setup(dojo, [["dev"], ["dev"]])
    _check(_env(product, "dev"), rpm=NEW)
    dojo.before = lambda kind, i: dojo.status.update(close=403 if i == 1 else 400)
    _close(client, report, ["1", "2"])

    assert {s for s, _ in _rows().values()} == {Closure.FAILED}
    page = client.get("/findings/").content.decode()
    assert set(_boxes(page)) == {"1", "2"} and "2 fehlgeschlagen" in page
    assert " disabled" not in "".join(_boxes(page).values())
    assert "Zuletzt nicht geschlossen" in page and "Schreibrecht" in page


def test_an_unclear_result_stays_sent(job_db, client, dojo):
    product, report = _setup(dojo, [["dev"], ["dev"]])
    _check(_env(product, "dev"), rpm=NEW)

    def before(kind, finding_id):
        # only the reading after the close request of the first finding
        dojo.status = {"finding": 500} if kind == "finding" and len(dojo.closes) == 1 \
            and finding_id == 1 else {}

    dojo.before = before
    job = _close(client, report, ["1", "2"])

    assert job.status == Job.DONE
    assert _rows()["1"][0] == Closure.SENT and "Stand unklar" in _rows()["1"][1]
    assert _rows()["2"][0] == Closure.CLOSED
    page = _page(client)
    assert "1 unklar, in DefectDojo nachsehen" in page and "Stand unklar" in page


@pytest.mark.parametrize("days", [-2, 0, 2])  # whatever the clock said
def test_an_unclear_one_is_shown_but_never_sent_again(job_db, client, dojo, days):
    product, report = _setup(dojo, [["dev"], ["dev"]])
    _check(_env(product, "dev"), rpm=NEW)
    other = make_product(url=dojo.url, dojo_id=2, name="zweite", chosen=False)
    Closure.objects.create(product=other, finding_id="2", status=Closure.SENT)
    Closure.objects.create(product=product, finding_id="1", status=Closure.SENT,
                           message="Stand <unklar>")
    Closure.objects.update(created=timezone.now() + timedelta(days=days))
    page = client.get("/findings/").content.decode()

    boxes = _boxes(page)
    assert set(boxes) == {"1", "2"}
    assert " disabled" in boxes["1"] and " disabled" not in boxes["2"]
    detail = page[page.index(boxes["1"]):page.index(boxes["2"])]
    assert "Ergebnis unbekannt" in detail and "Stand &lt;unklar&gt;" in detail
    assert detail.count('href="%s/finding/1"' % dojo.url) == 2 and 'href="/verlauf/"' in detail
    assert "ausgeblendet" not in page

    _close(client, report, ["1", "2"])  # from a tab that is older than the row
    assert dojo.notes == {2: [COMMENT]}
    row = Closure.objects.filter(finding_id="1").latest("pk")
    assert row.status == Closure.SKIPPED and "Ergebnis unbekannt" in row.message


def test_a_refused_form_does_not_tick_an_unclear_one(job_db, client, dojo):
    product, report = _setup(dojo, [["dev"], ["dev"]])
    Closure.objects.create(product=product, finding_id="1", status=Closure.SENT)
    boxes = _boxes(_post(client, report, ["1", "2"], comment="").content.decode())

    assert " checked" not in boxes["1"] and " checked" in boxes["2"]


@pytest.mark.parametrize("days", [-2, 2])
def test_a_closed_one_with_a_wrong_date_is_kept_by_defectdojo(job_db, client, dojo, days):
    """With the clock changed it is in the list again; DefectDojo knows better."""
    product, report = _setup(dojo)
    dojo.findings[1]["active"] = False
    Closure.objects.create(product=product, finding_id="1", status=Closure.CLOSED)
    Closure.objects.update(created=timezone.now() + timedelta(days=days))
    assert set(_boxes(client.get("/findings/").content.decode())) == {"1"}
    _close(client, report, ["1"], "False Positive")

    assert not _posts(dojo) and "nicht mehr aktiv" in Closure.objects.latest("pk").message


def test_an_unexpected_error_before_sending_concerns_one_finding(job_db, client, dojo, capsys,
                                                                  monkeypatch):
    product, report = _setup(dojo, [["dev"]] * 2)
    _check(_env(product, "dev"), rpm=NEW)
    shown = _shown(client, report)
    real, calls = services.lock_reason, []

    def broken_once(*args):
        calls.append(args)
        if len(calls) == 1:
            raise RuntimeError("kaputt")
        return real(*args)

    monkeypatch.setattr(services, "lock_reason", broken_once)
    job = _close(client, report, ["1", "2"], shown=shown)

    assert job.status == Job.DONE and dojo.notes == {2: [COMMENT]}
    assert _rows()["1"] == (Closure.FAILED, "Nicht abgeschickt. " + jobs.UNEXPECTED)
    assert "RuntimeError" in capsys.readouterr().err


def test_an_unexpected_error_while_sending_is_unclear(job_db, client, dojo, capsys, monkeypatch):
    product, report = _setup(dojo, [["dev"]])
    from libscanner.ui.dojo import DojoClient

    def broken(self, *args):
        raise RuntimeError("kaputt")

    monkeypatch.setattr(DojoClient, "close", broken)
    _close(client, report, ["1"], "False Positive")

    assert _rows()["1"][0] == Closure.SENT and "in DefectDojo nachsehen" in _page(client)
    assert "RuntimeError" in capsys.readouterr().err


@pytest.mark.parametrize("where", ["first reading", "second reading", "close", "reading back"])
def test_a_refused_token_stops_and_counts_the_rest(job_db, client, dojo, where):
    product, report = _setup(dojo, [["dev"]] * 4)
    _check(_env(product, "dev"), rpm=NEW)
    calls = []

    def before(kind, finding_id):
        calls.append((kind, finding_id))
        n = calls.count((kind, finding_id))
        refused = finding_id == 2 and (kind, n) == {
            "first reading": ("finding", 1), "second reading": ("finding", 2),
            "close": ("close", 1), "reading back": ("finding", 3)}[where]
        # this one request only: that the next would fail too must not be what stops
        dojo.status = {kind: 401} if refused else {}

    dojo.before = before
    job = _close(client, report, ["1", "2", "3", "4"])

    statuses = {i: s for i, (s, _) in _rows().items()}
    assert statuses == {
        "first reading": {},
        "second reading": {"1": Closure.CLOSED},
        "close": {"1": Closure.CLOSED, "2": Closure.FAILED},
        "reading back": {"1": Closure.CLOSED, "2": Closure.SENT}}[where]
    assert job.status == Job.FAILED and "HTTP 401" in job.message
    assert "%d Findings wurden nicht versucht." % (4 - len(statuses)) in job.message
    assert job.message in _page(client)


def test_a_missing_token_sends_nothing(job_db, client, dojo, monkeypatch):
    product, report = _setup(dojo)
    monkeypatch.delenv("DEFECTDOJO_TOKEN")
    job = _close(client, report, ["1"], "False Positive")

    assert job.status == Job.FAILED and "DEFECTDOJO_TOKEN ist nicht gesetzt" in job.message
    assert not Closure.objects.exists() and job.message in _page(client)


def test_the_comment_arrives_unchanged(job_db, client, dojo):
    product, report = _setup(dojo)
    text = 'Größe „ok“, "quotes" & <b>\'x\'</b>\r\n\r\n  zweite Zeile \U0001f600\r\nEnde'
    _close(client, report, ["1"], "Out of Scope", "\r\n  " + text + " \r\n")

    assert dojo.notes == {1: [text.replace("\r\n", "\n")]}
    assert Closure.objects.get().comment == text.replace("\r\n", "\n")


def test_progress_names_the_finding(job_db, client, dojo, monkeypatch):
    product, report = _setup(dojo, [["dev"], ["dev"]])
    seen = []
    monkeypatch.setattr(jobs, "report_progress", lambda job, text: seen.append(text))
    _close(client, report, ["1", "2"], "False Positive")

    assert seen[-2:] == ["Finding 1 von 2", "Finding 2 von 2"]


# --- what is submitted ---------------------------------------------------------------

@pytest.mark.parametrize("change,text", [
    ({"kommentar": ""}, "Schreib einen Kommentar."),
    ({"kommentar": " \r\n\t "}, "Schreib einen Kommentar."),
    ({"grund": "Egal"}, "Wähle einen Grund."),
    ({"grund": "behoben"}, "Wähle einen Grund."),
    ({"grund": ""}, "Wähle einen Grund."),
    ({"finding": []}, "Hak mindestens ein Finding an."),
    ({"finding": ["99"]}, "steht nicht in diesem Bericht"),
    ({"finding": ["1", "99", "2"]}, "steht nicht in diesem Bericht")])
def test_a_faulty_form_starts_nothing(job_db, client, dojo, change, text):
    product, report = _setup(dojo, [["dev"], ["dev"]])
    response = _post(client, report, ["1"], **change)

    assert response.status_code == 200 and text in _text(response)
    assert not Job.objects.exists() and not dojo.requests


def test_an_error_keeps_ticks_reason_and_comment(job_db, client, dojo):
    product, report = _setup(dojo, [["dev"], ["dev"], ["dev"]])
    _report(product, [_finding(9)])  # a newer one, which is not the one shown
    comment = "</textarea><b>Mein Text</b>"
    response = _post(client, report, ["1", "3", "99"], "Out of Scope", comment)
    page = response.content.decode()

    boxes = _boxes(page)
    assert {i for i, box in boxes.items() if " checked" in box} == {"1", "3"}
    assert set(boxes) == {"1", "2", "3"}
    assert re.findall(r'name="grund" value="([^"]*)"[^>]* checked', page) == ["Out of Scope"]
    assert "&lt;/textarea&gt;&lt;b&gt;Mein Text&lt;/b&gt;</textarea>" in page


def test_a_comment_with_the_token_is_refused_and_not_repeated(job_db, client, dojo):
    product, report = _setup(dojo)
    response = _post(client, report, ["1"], "False Positive", "siehe %s." % TOKEN)

    assert "DEFECTDOJO_TOKEN" in _text(response) and TOKEN not in _text(response)
    assert not Job.objects.exists()


def test_a_report_of_another_product_is_refused(job_db, client, dojo):
    other = make_product(url=dojo.url, dojo_id=2, name="zweite", chosen=False)
    foreign = _report(other, [_finding(1)])
    product, report = _setup(dojo)
    for wanted in (foreign.pk, 999, "x", ""):
        response = _post(client, report, ["1"], "False Positive", bericht=wanted)
        assert response.status_code == 200
        assert "Diesen Bericht gibt es für das gewählte Produkt nicht." in _text(response)
    assert not Job.objects.exists() and not dojo.requests


def test_a_form_of_another_product_is_refused(job_db, client, dojo):
    old = make_product(url=dojo.url, dojo_id=2, name="zweite")
    report = _report(old, [_finding(1)])
    _setup(dojo)
    response = _post(client, report, ["1"], "False Positive", query="?bericht=%d" % report.pk)

    assert "Produkt wurde inzwischen gewechselt" in _text(response)
    assert " checked" not in "".join(_boxes(response.content.decode()).values())
    assert not Job.objects.exists()


def test_a_finding_sent_twice_in_one_form_is_closed_once(job_db, client, dojo):
    product, report = _setup(dojo)
    _close(client, report, ["1", "1"], "False Positive")

    assert dojo.notes == {1: [COMMENT]} and Closure.objects.count() == 1


def test_the_service_refuses_what_is_not_in_the_report(job_db, dojo):
    product, report = _setup(dojo)
    job = Job.objects.create(product=product, kind="schliessen", status=Job.DONE)
    for ids, reason, comment in ((["1", "99"], "Behoben", "x"), (["1"], "Egal", "x"),
                                 (["1"], "Behoben", " "), (["1"], "Behoben", TOKEN)):
        with pytest.raises(ValueError) as error:
            services.close_findings(job, report, ids, reason, comment, {})
        assert TOKEN not in str(error.value)
    assert not dojo.requests and not Closure.objects.exists()


def test_closing_needs_a_csrf_token(db):
    assert Client(enforce_csrf_checks=True).post(CLOSE).status_code == 403


def test_closing_is_not_a_get(db, client):
    assert client.get(CLOSE).status_code == 405


def test_double_submit_closes_once(job_db, client, dojo):
    product, report = _setup(dojo, [["dev"], ["dev"]])
    _check(_env(product, "dev"), rpm=NEW)
    second, shown = [], _shown(client, report)

    def before(kind, finding_id):
        if not second:  # while the first job is running
            second.append(None)
            second[0] = Client().post(CLOSE, {
                "product": product.pk, "bericht": report.pk, "finding": ["1", "2"],
                "grund": "Behoben", "kommentar": COMMENT, **shown})
            connection.close()

    dojo.before = before
    _close(client, report, ["1", "2"])
    assert "Es läuft schon ein Vorgang." in _text(second[0])
    assert "Mein" not in _text(second[0]) and COMMENT in _text(second[0])

    dojo.before = None
    _close(client, report, ["1", "2"])
    assert dojo.notes == {1: [COMMENT], 2: [COMMENT]}
    assert [c.status for c in Closure.objects.order_by("pk")] == (
        [Closure.CLOSED] * 2 + [Closure.SKIPPED] * 2)


def test_a_running_job_refuses_and_keeps_the_input(busy, client, dojo):
    product, report = _setup(dojo)
    response = client.post(CLOSE, {"product": product.pk, "bericht": report.pk,
                                   "finding": ["1"], "grund": "False Positive",
                                   "kommentar": "Mein Text"})
    page = response.content.decode()

    assert "Es läuft schon ein Vorgang." in page and "Mein Text</textarea>" in page
    assert " checked" in _boxes(page)["1"]
    assert not Closure.objects.exists() and not dojo.requests


# --- the page ----------------------------------------------------------------------------

def test_the_bar_works_without_javascript(db, client, dojo):
    product, report = _setup(dojo)
    page = client.get("/findings/?urteil=nicht_im_image").content.decode()

    form = re.search(r'<form[^>]*id="close-form".*?</form>', page, re.S).group(0)
    head = form[:form.index(">")]
    assert 'method="post"' in head
    assert 'action="/findings/schliessen/?bericht=%d&amp;urteil=nicht_im_image"' % report.pk in head
    assert set(_boxes(form)) == {"1"}
    for name, value in (("product", product.pk), ("bericht", report.pk)):
        assert 'name="%s" value="%d"' % (name, value) in form
    assert "csrfmiddlewaretoken" in form
    bar = re.search(r'<div[^>]*id="close"[^>]*>', form).group(0)
    assert "hidden" not in bar
    button = re.search(r'<button[^>]*id="close-go"[^>]*>', form).group(0)
    assert "disabled" not in button and 'type="submit"' in button
    # a package cannot be ticked without the script, and is never submitted
    package = re.search(r"<input[^>]*data-package[^>]*>", form).group(0)
    assert "name=" not in package and " disabled" in package
    assert re.findall(r'name="grund" value="([^"]*)"', form) == [
        "Behoben", "False Positive", "Out of Scope"]
    assert HINT in form and STAYS in form


def test_after_closing_the_same_view_comes_back(job_db, client, dojo):
    product, report = _setup(dojo)
    response = _post(client, report, ["1"], "False Positive",
                     query="?bericht=%d&urteil=nicht_im_image" % report.pk)

    assert response["Location"] == "/findings/?bericht=%d&urteil=nicht_im_image" % report.pk


def test_the_summary_names_all_results_until_the_next_report(job_db, client, dojo):
    product, report = _setup(dojo, [["dev"], ["dev", "neu"], ["dev", "neu"]])
    _check(_env(product, "dev"), rpm=NEW)
    _close(client, report, ["1", "2", "3"])

    page = _page(client)
    for text in ("1 geschlossen", "2 übersprungen", "Tag neu ist nicht eingeordnet",
                 "CVE-BEISPIEL-2 (python313)"):
        assert text in page
    assert "fehlgeschlagen" not in page and "unklar," not in page
    # neither a check nor a run nor a report that did not come into being hides it
    for kind in ("pruefung", "lauf", "bericht"):
        Job.objects.create(product=product, kind=kind, status=Job.FAILED)
    assert "2 übersprungen" in _page(client)
    _report(product, [_finding(2)])
    assert "2 übersprungen" not in _page(client)


def test_a_report_from_the_future_does_not_hide_the_summary(job_db, client, dojo):
    product, report = _setup(dojo)
    type(report).objects.update(created=timezone.now() + timedelta(hours=10))
    _close(client, report, ["1"], "False Positive")

    assert "1 geschlossen" in _page(client)


def test_more_than_a_thousand_ticks_arrive(db, client, dojo, monkeypatch):
    ids = [str(n) for n in range(1100)]
    product = make_product(url=dojo.url)
    report = _report(product, [_finding(n) for n in ids])
    started = []
    monkeypatch.setattr(services, "start_closing", lambda *args: started.append(args))
    response = client.post(CLOSE, {"product": product.pk, "bericht": report.pk, "finding": ids,
                                   "grund": "False Positive", "kommentar": COMMENT})

    assert response.status_code == 302 and started == [
        (report, ids, "False Positive", COMMENT, dict.fromkeys(ids, ""))]


def test_the_summary_is_the_one_of_the_last_closing(job_db, client, dojo):
    product, report = _setup(dojo, [["dev"], ["dev"]])
    _check(_env(product, "dev"), rpm=OLD)
    _close(client, report, ["1", "2"])
    assert "2 übersprungen" in _page(client)
    _close(client, report, ["1"], "False Positive")

    page = _page(client)
    assert "1 geschlossen" in page and "übersprungen" not in page


def test_a_closing_that_was_cut_off_shows_what_is_known(db, client):
    product = make_product()
    _report(product, [_finding(1), _finding(2)])
    job = Job.objects.create(product=product, kind="schliessen", status=Job.ABORTED,
                             progress="Finding 1 von 2", message="Die Oberfläche <wurde> beendet.")
    Closure.objects.create(product=product, job=job, finding_id="1", vuln_id="CVE-<b>",
                           package="<i>p", status=Closure.SENT)
    page = client.get("/findings/").content.decode()

    assert "1 unklar, in DefectDojo nachsehen" in page and "Finding 1 von 2" in page
    assert "Die Oberfläche &lt;wurde&gt; beendet." in page
    assert "CVE-&lt;b&gt;" in page and "&lt;i&gt;p" in page


def test_the_token_is_nowhere(job_db, client, dojo, cluster, capsys, caplog):
    product, report = _setup(dojo, [["dev"]] * 3)
    dojo.findings[3]["tags"] = ["dev", TOKEN]
    _check(_env(product, "dev"), rpm=NEW, age=61)
    cluster.pods = [FakePod("web-1")]
    dojo.error_body = '{"detail": "%s"}' % TOKEN

    def before(kind, finding_id):
        dojo.status = {"close": 400} if finding_id == 2 else {}

    dojo.before = before
    answers = [_post(client, report, ["1", "2", "3"]),
               _post(client, report, ["1"], comment=TOKEN)]
    cluster.get_error = "Forbidden: %s" % TOKEN
    EnvCheck.objects.update(created=timezone.now() - timedelta(minutes=61))
    answers.append(_post(client, report, ["2"]))
    job = Job.objects.latest("pk")
    answers += [client.get(p) for p in ("/findings/", "/laeufe/", "/verlauf/",
                                        "/vorgang/%d.json" % job.pk)]

    assert [c.status for c in Closure.objects.order_by("pk")] == [
        Closure.CLOSED, Closure.FAILED, Closure.SKIPPED, Closure.SKIPPED]
    needle = TOKEN.encode()
    for answer in answers:
        assert needle not in answer.content and TOKEN not in str(answer.headers)
    name = Path(connection.settings_dict["NAME"])
    files = list(name.parent.glob(name.name + "*"))
    assert files and any(b"python313" in f.read_bytes() for f in files)
    assert not any(needle in f.read_bytes() for f in files)
    out = capsys.readouterr()
    assert TOKEN not in out.out + out.err + caplog.text
