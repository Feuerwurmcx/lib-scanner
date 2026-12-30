"""The page "Findings". Reports and checks are written to the database directly."""
import html
import re
from datetime import timedelta

import pytest
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from conftest import DOJO_URL, make_product
from libscanner.ui import services
from libscanner.ui.cluster import PackageSet
from libscanner.ui.models import Closure, EnvCheck, Environment, Report, Run
from libscanner.verdict import VERDICTS

pytestmark = pytest.mark.django_db
PAGE = "/findings/"


def _env(product, tag):
    environment = Environment.objects.create(product=product, tag=tag)
    environment.targets.create(context="kontext", namespace="NAMESPACE")
    return environment


def _check(environment, rpm=None, pypi=None, unreadable=(), error="", age=0):
    sets = [PackageSet("web-1/django", dict(rpm or {}), dict(pypi or {}), {},
                       list(unreadable)).to_dict()]
    check = EnvCheck.objects.create(environment=environment, signature=environment.signature(),
                                    sets=None if error else sets, error=error)
    if age:
        EnvCheck.objects.filter(pk=check.pk).update(
            created=timezone.now() - timedelta(minutes=age))
    return check


def _finding(number, name="python313", version="3.13.16", tags=("dev",),
             verdict="nicht_im_image", kind="rpm", severity="High", **more):
    entry = {"urteil": verdict, "severity": severity, "finding_id": str(number),
             "vuln_id": "CVE-BEISPIEL-%s" % number, "type": kind, "name": name,
             "version": version, "epss": None, "beleg_guete": "sicher", "beleg": [],
             "hinweis": "", "tags": list(tags), "title": "Titel %s" % number}
    entry.update(more)
    return entry


def _report(product, findings, **kopf):
    head = {"image_digest": "sha256:aaa", "coverage": 90.0, "coverage_schwelle": 80.0,
            "coverage_warnung": False, "luecken": ["Eine bekannte Lücke."]}
    head.update(kopf)
    summary = {v: sum(f["urteil"] == v for f in findings) for v in VERDICTS}
    run = Run.objects.create(product=product, environment_tag="dev", status=Run.VALID)
    return Report.objects.create(run=run, tag="dev", coverage="90", data={
        "schema": 1, "kopf": head, "zusammenfassung": summary, "findings": findings,
        "kandidaten": []})


def _page(client, query=""):
    response = client.get(PAGE + query)
    assert response.status_code == 200
    return response.content.decode()


def _boxes(page):
    """finding id -> the attributes of its checkbox."""
    return {m.group(1): m.group(0) for m in
            re.finditer(r'<input[^>]*name="finding" value="([^"]*)"[^>]*>', page)}


def _attr(tag, name):
    return html.unescape(re.search(r'%s="([^"]*)"' % name, tag).group(1))


def _package_rows(page):
    return re.findall(r'<tr class="pk".*?</tr>', page, re.S)


def test_one_row_per_package_version_and_verdict(client):
    product = make_product()
    _report(product, [_finding(1), _finding(2), _finding(3, version="3.13.15"),
                      _finding(4, verdict="geladen")])
    page = _page(client)

    rows = _package_rows(page)
    assert len(rows) == 2
    assert "2 Findings" in rows[0] and "3.13.16" in rows[0]
    assert "1 Finding" in rows[1] and "3.13.15" in rows[1]
    assert set(_boxes(page)) == {"1", "2", "3"}
    assert set(_boxes(_page(client, "?urteil=geladen"))) == {"4"}


def test_five_verdicts_as_filter_without_what_was_closed_since(client):
    product = make_product()
    _report(product, [_finding(n) for n in (1, 2, 3, 4, 5)] + [_finding(6, verdict="geladen")])
    for finding_id, status in (("1", Closure.CLOSED), ("2", Closure.SENT),
                               ("3", Closure.FAILED), ("4", Closure.REOPENED)):
        Closure.objects.create(product=product, finding_id=finding_id, status=status)
    other = make_product(dojo_id=2, name="zweite", chosen=False)
    Closure.objects.create(product=other, finding_id="5", status=Closure.CLOSED)
    page = _page(client)

    tabs = re.search(r'<nav class="tabs".*?</nav>', page, re.S).group(0)
    assert re.findall(r'class="v-(\w+)', tabs) == list(reversed(VERDICTS))
    assert re.findall(r"<b>(\d+)</b>", tabs) == ["4", "0", "0", "0", "1"]
    assert "<h1>5 offene Findings</h1>" in page
    assert set(_boxes(page)) == {"2", "3", "4", "5"}
    assert "1 Finding wurde seit diesem Bericht geschlossen und ist hier ausgeblendet" in page
    assert "1 Ergebnis unbekannt" in _package_rows(page)[0]  # also while it is folded


def test_a_closure_from_before_the_report_leaves_the_finding(client):
    product = make_product()
    Closure.objects.create(product=product, finding_id="1", status=Closure.CLOSED)
    _report(product, [_finding(1)])

    assert set(_boxes(_page(client))) == {"1"}


@pytest.mark.parametrize("query", ["", "?urteil=quatsch"])
def test_the_first_verdict_with_findings_is_preselected(client, query):
    product = make_product()
    _report(product, [_finding(1, verdict="geladen"), _finding(2, verdict="nie_angefasst")])

    assert set(_boxes(_page(client, query))) == {"2"}


def test_columns_follow_the_environments_and_a_dash_marks_a_missing_tag(client):
    product = make_product()
    dev, prod = _env(product, "dev"), _env(product, "prod")
    _check(dev, rpm={"python313": ["3.13.18-1.1"]})
    _check(prod, rpm={"python313": ["3.13.16-1.1"]})
    _report(product, [_finding(1, tags=["dev"])])
    page = _page(client)

    head = re.search(r"<thead>.*?</thead>", page, re.S).group(0)
    assert re.findall(r'<th scope="col"[^>]*>([^<]+)</th>', head) == [
        "Paket", "Schwere", "Im Finding", "dev", "prod"]
    cells = re.findall(r'<td class="env">(.*?)</td>', _package_rows(page)[0], re.S)
    assert "✓ neuer" in cells[0] and "3.13.18-1.1" in cells[0]
    assert "–" in cells[1] and "Kein Tag für diese Umgebung" in cells[1]


def test_each_finding_is_locked_by_its_own_tags(client):
    product = make_product()
    dev, prod = _env(product, "dev"), _env(product, "prod")
    _check(dev, rpm={"python313": ["3.13.18-1.1"]})
    _check(prod, rpm={"python313": ["3.13.15-1.1"]})
    _report(product, [_finding(1, tags=["dev"]), _finding(2, tags=["dev", "prod"])])
    page = _page(client)

    boxes = _boxes(page)
    assert _attr(boxes["1"], "data-lock") == ""
    assert _attr(boxes["2"], "data-lock") == "läuft noch in prod"
    # the suggestion speaks of the environments of this finding only
    assert _attr(boxes["1"], "data-suggestion") == (
        "python313: Finding nennt 3.13.16, installiert ist 3.13.18-1.1 (dev).")
    assert _attr(boxes["2"], "data-suggestion") == ""
    row = _package_rows(page)[0]
    assert "✓ neuer" in row and "✗ noch" in row  # the row shows both


def test_without_a_check_it_says_so_and_offers_one(client):
    product = make_product()
    _env(product, "dev")
    _report(product, [_finding(1)])
    page = _page(client)

    assert "noch nicht geprüft" in page and "Umgebungen prüfen</button>" in page
    assert "noch nicht geprüft" in _attr(_boxes(page)["1"], "data-lock")


def test_without_environments_it_links_to_the_settings(client):
    product = make_product()
    _report(product, [_finding(1)])
    page = _page(client)

    assert "Noch keine Umgebung angelegt" in page and 'href="/einstellungen/"' in page
    assert "Umgebungen prüfen</button>" not in page
    assert _attr(_boxes(page)["1"], "data-lock")


def test_a_failed_check_locks_and_names_the_reason(client):
    product = make_product()
    _check(_env(product, "dev"), error="kein Zugriff")
    _report(product, [_finding(1)])
    page = _page(client)

    assert "kein Zugriff" in _attr(_boxes(page)["1"], "data-lock")
    assert "Prüfung fehlgeschlagen" in page


def test_an_old_check_counts_and_is_named(client):
    product = make_product()
    environment = _env(product, "dev")
    check = _check(environment, age=61)
    _report(product, [_finding(1)])
    page = _page(client)

    assert "wird vor dem Schließen wiederholt" in page
    assert _attr(_boxes(page)["1"], "data-lock") == ""
    check.refresh_from_db()
    assert timezone.localtime(check.created).strftime("%d.%m.%Y %H:%M") in page


def test_a_fresh_check_is_not_called_old(client):
    product = make_product()
    _check(_env(product, "dev"), age=59)
    _report(product, [_finding(1)])

    assert "wird vor dem Schließen wiederholt" not in _page(client)


def test_findings_without_a_package_get_their_own_locked_rows(client):
    product = make_product()
    _check(_env(product, "dev"))
    _report(product, [
        _finding(1, kind=None, name=None, version=None, verdict="nicht_zuordenbar",
                 title="Erstes ohne Paket"),
        _finding(2, kind=None, name=None, version=None, verdict="nicht_zuordenbar",
                 title="Zweites ohne Paket"),
        _finding(3, kind="rpm", name=None, verdict="nicht_zuordenbar", title="Ohne Name")])
    page = _page(client)

    rows = _package_rows(page)
    assert len(rows) == 3 and "Erstes ohne Paket" in rows[0] and "Ohne Name" in rows[2]
    assert all(_attr(box, "data-lock") for box in _boxes(page).values())


def test_unreadable_directories_stand_next_to_pypi_results(client):
    product = make_product()
    _check(_env(product, "dev"), unreadable=["/root", "/srv/<geheim>"])
    _report(product, [_finding(1, kind="pypi", name="sqlparse", version="0.5.3")])
    row = _package_rows(_page(client))[0]

    assert re.search(r"<details.*<summary>.*/root und 1 weitere.*</summary>", row, re.S)
    assert "<li>/srv/&lt;geheim&gt;</li>" in row


def test_coverage_warning_and_gaps_are_on_the_page(client):
    product = make_product()
    _report(product, [_finding(1)], coverage=50.0, coverage_warnung=True)
    page = html.unescape(_page(client))

    for text in ("Testabdeckung 50 %", "Schwelle von 80 %", "Eine bekannte Lücke.",
                 "Workloads, die gerade nicht laufen (CronJobs), sieht die Prüfung nicht.",
                 "auf null skaliert", "erst beim Start eines Containers",
                 "Fertige Init-Container werden nicht gelesen: Steckt die alte Version noch in "
                 "einem davon, läuft sie beim nächsten Start des Pods wieder.",
                 "Neuer heißt nicht, dass die Lücke behoben ist: Betrifft das CVE auch die "
                 "neue Version, meldet der Scanner dafür ein eigenes Finding."):
        assert text in page


@pytest.mark.django_db
def test_the_gaps_of_the_report_carry_no_markdown(client):
    _report(make_product(), [_finding(1)], luecken=["`kubectl exec`-Sitzungen fehlen."])

    page = _page(client)

    assert "kubectl exec-Sitzungen fehlen." in page and "`" not in page


def test_a_finding_links_to_defectdojo_and_shows_its_evidence(client):
    product = make_product()
    _report(product, [_finding(17, beleg=["/usr/lib/beispiel.so"], hinweis="Ein Hinweis")])
    page = _page(client)

    link = re.search(r'<a href="%s/finding/17"[^>]*>' % DOJO_URL, page).group(0)
    assert 'rel="noopener noreferrer"' in link
    assert "/usr/lib/beispiel.so" in page and "Ein Hinweis" in page


def test_foreign_text_is_escaped(client):
    product = make_product()
    _check(_env(product, "dev"), error="<i>Fehler</i>")
    _report(product, [
        _finding(1, name="<b>x", title="<script>alert(1)</script>",
                 vuln_id="<b>cve", beleg=["<b>pfad"], hinweis="<b>note",
                 severity="<b>sev"),
        _finding(2, kind=None, name=None, version=None, title='"><script>alert(2)</script>')])
    for query in ("", "?urteil=nicht_im_image"):
        page = _page(client, query)
        for raw in ("<script>alert", "<b>x", "<b>cve", "<b>pfad", "<b>note", "<b>sev",
                    "<i>Fehler"):
            assert raw not in page
        assert "&lt;b&gt;x" in page and "&lt;i&gt;Fehler" in page


def test_the_newest_report_unless_another_is_chosen(client):
    product = make_product()
    old = _report(product, [_finding(1)])
    _report(product, [_finding(2)])

    assert set(_boxes(_page(client))) == {"2"}
    assert set(_boxes(_page(client, "?bericht=%d" % old.pk))) == {"1"}
    assert "?bericht=%d" % old.pk in _page(client)


def test_a_report_of_another_product_is_not_found(client):
    other = make_product(dojo_id=2, name="zweite", chosen=False)
    foreign = _report(other, [_finding(1)])
    make_product()

    for query in ("?bericht=%d" % foreign.pk, "?bericht=999", "?bericht=x", "?bericht=",
                  "?bericht=" + "9" * 40):
        assert client.get(PAGE + query).status_code == 404


def test_without_report_or_product(client):
    assert "Wähle zuerst" in _page(client)
    make_product()
    assert "Noch kein Bericht" in _page(client)


def test_get_asks_neither_defectdojo_nor_kubectl(client, monkeypatch):
    from libscanner.ui import clients

    def never(*args, **kwargs):
        raise AssertionError("asked")

    monkeypatch.setattr(clients, "dojo_client", never)
    monkeypatch.setattr(clients, "cluster_reader", never)
    product = make_product()
    _check(_env(product, "dev"))
    _report(product, [_finding(1)])
    _page(client)


def test_the_number_of_queries_does_not_grow_with_the_findings(client, monkeypatch):
    product = make_product()
    environments = [_env(product, "env%d" % n) for n in range(5)]
    packages = {"paket%d" % n: ["2.0-1"] for n in range(200)}
    for environment in environments:
        _check(environment, rpm=packages)
    tags = [e.tag for e in environments]
    parsed = []
    real = PackageSet.from_dict.__func__
    monkeypatch.setattr(PackageSet, "from_dict",
                        classmethod(lambda cls, data: parsed.append(1) or real(cls, data)))

    def queries(findings):
        report = _report(product, findings)
        parsed.clear()
        with CaptureQueriesContext(connection) as captured:
            _page(client, "?bericht=%d" % report.pk)
        assert len(parsed) == len(environments)
        return len(captured)

    one = queries([_finding(1, name="paket1", version="1.0", tags=tags)])
    many = queries([_finding(n, name="paket%d" % (n % 200), version="1.0", tags=tags)
                    for n in range(500)])
    assert one == many


def test_package_rows(client):
    product = make_product()
    _check(_env(product, "dev"), rpm={"python313": ["3.13.18-1.1"]})
    report = _report(product, [_finding(1), _finding(2)])

    row, = services.findings_of(report).rows
    assert (row.kind, row.name, row.version, row.verdict) == (
        "rpm", "python313", "3.13.16", "nicht_im_image")
    assert [f.id for f in row.findings] == ["1", "2"]
    assert row.results["dev"].state == "neuer"
    assert row.findings[0].url == DOJO_URL + "/finding/1" and not row.findings[0].lock


@pytest.mark.parametrize("tags,text", [
    ([["dev"], ["dev"]], ""),
    ([["dev", "prod"], ["dev", "prod"]], "gesperrt"),
    ([["dev"], ["dev"], ["dev", "prod"]], "1 von 3 gesperrt"),
])
def test_a_folded_row_names_its_locked_findings(client, tags, text):
    """"prod" is no environment here, so the cells alone would look all clear."""
    product = make_product()
    _check(_env(product, "dev"), rpm={"python313": ["3.13.18-1.1"]})
    _report(product, [_finding(n, tags=t) for n, t in enumerate(tags)])
    row = _package_rows(_page(client))[0]

    found = re.search(r'<div class="locked">([^<]*)</div>', row)
    assert (found.group(1) if found else "") == text
