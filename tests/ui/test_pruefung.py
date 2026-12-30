"""The check of the environments: what gets stored and when it counts."""
from datetime import timedelta

import pytest
from django.db import OperationalError
from django.utils import timezone

from conftest import TOKEN, make_product
from fakes import FakeContainer, FakePod
from libscanner.ui import jobs, services
from libscanner.ui.models import EnvCheck, Environment, Job, Report, Run
from libscanner.ui.rules import evaluate
from libscanner.verdict import VERDICTS
from test_laeufe import (_findings, _report, _setup, _start, _valid_run,  # noqa: F401
                         data_dir, kubectl)


def _env(product, tag="dev", namespaces=("NAMESPACE",)):
    environment = Environment.objects.create(product=product, tag=tag)
    for namespace in namespaces:
        environment.targets.create(context="kontext", namespace=namespace)
    return environment


def _check(product, *environments):
    job = Job.objects.create(product=product, kind="pruefung", status=Job.DONE)
    services.check_environments(job, environments)


def _sets(environment):
    return services.environment_state(environment).sets


@pytest.mark.django_db
def test_all_targets_of_an_environment_are_in_one_check(cluster):
    product = make_product()
    environment = _env(product, namespaces=("NAMESPACE", "zweiter"))
    cluster.pods = [FakePod("web-1"), FakePod("web-1", namespace="zweiter")]
    _check(product, environment)

    assert EnvCheck.objects.count() == 1
    state = services.environment_state(environment)
    sets = state.sets
    assert state.checked and [s.label for s in sets] == ["NAMESPACE/web-1/django",
                                                   "zweiter/web-1/django"]
    assert evaluate("rpm", "python313", "3.13.16", sets).state == "neuer"


@pytest.mark.django_db
def test_with_one_target_the_label_has_no_namespace(cluster):
    product = make_product()
    environment = _env(product)
    cluster.pods = [FakePod("web-1")]
    _check(product, environment)

    assert [s.label for s in _sets(environment)] == ["web-1/django"]


@pytest.mark.django_db
@pytest.mark.parametrize("kind,name,version", [("rpm", "weg", "1.0"), ("pypi", "weg", "1.0")])
def test_a_target_without_containers_locks(cluster, kind, name, version):
    """The package is gone in the other target; the empty one must not vanish."""
    product = make_product()
    environment = _env(product, namespaces=("NAMESPACE", "leer"))
    cluster.pods = [FakePod("web-1")]
    _check(product, environment)

    result = evaluate(kind, name, version, _sets(environment))
    assert result.state == "unklar"
    assert "leer" in result.detail and "keine laufenden Pods" in result.detail


@pytest.mark.django_db
def test_a_target_of_ignored_containers_only_locks(cluster):
    product = make_product()
    environment = _env(product)
    cluster.pods = [FakePod("web-1", [FakeContainer("istio-proxy")])]
    _check(product, environment)

    assert evaluate("rpm", "weg", "1.0", _sets(environment)).state == "unklar"


@pytest.mark.django_db
def test_a_failing_target_voids_its_environment_only(cluster, monkeypatch):
    product = make_product()
    broken = _env(product, "dev", namespaces=("NAMESPACE", "kaputt"))
    fine = _env(product, "prod")
    cluster.pods = [FakePod("web-1")]
    real = cluster.__call__

    def run(argv, **kwargs):
        if "kaputt" in argv:
            cluster.get_error = "Forbidden <%s>" % TOKEN
        try:
            return real(argv, **kwargs)
        finally:
            cluster.get_error = ""

    from libscanner.ui import clients
    from libscanner.ui.cluster import ClusterReader
    monkeypatch.setattr(clients, "cluster_reader", lambda: ClusterReader("kubectl", run))
    monkeypatch.setenv("DEFECTDOJO_TOKEN", TOKEN)
    _check(product, broken, fine)

    check = broken.checks.get()
    assert check.sets is None
    assert "kaputt" in check.error and "Forbidden <***>" in check.error
    state = services.environment_state(broken)
    assert state.sets is None and state.checked == check.created
    assert _sets(fine)


@pytest.mark.django_db
def test_an_unexpected_error_is_recorded_not_an_old_check_kept(cluster, monkeypatch, capsys):
    product = make_product()
    environment = _env(product)
    cluster.pods = [FakePod("web-1")]
    _check(product, environment)

    from libscanner.ui.cluster import ClusterReader

    def broken(self, target, ignored, progress):
        raise KeyError("name")

    monkeypatch.setattr(ClusterReader, "read_target", broken)
    _check(product, environment)

    assert _sets(environment) is None
    assert jobs.UNEXPECTED in environment.checks.get().error
    assert "KeyError" in capsys.readouterr().err


@pytest.mark.django_db
def test_only_the_newest_check_of_an_environment_is_kept(cluster):
    product = make_product()
    one, two = _env(product, "dev"), _env(product, "prod")
    cluster.pods = [FakePod("web-1")]
    _check(product, one, two)
    first = one.checks.get().pk
    _check(product, one)

    assert one.checks.get().pk != first and two.checks.count() == 1


@pytest.mark.django_db
def test_changed_target_voids_the_check(cluster, client):
    product = make_product()
    environment = _env(product)
    cluster.pods = [FakePod("web-1")]
    _check(product, environment)
    environment.targets.update(namespace="anders")

    state = services.environment_state(environment)
    assert (state.sets, state.checked) == (None, None)
    assert "noch nicht geprüft" in client.get("/findings/").content.decode()


@pytest.mark.django_db
def test_settings_changed_during_the_check_void_it(cluster, monkeypatch):
    product = make_product()
    environment = _env(product)
    cluster.pods = [FakePod("web-1")]
    from libscanner.ui.cluster import ClusterReader
    real = ClusterReader.read_target

    def changing(self, target, ignored, progress):
        environment.targets.update(namespace="anders")
        return real(self, target, ignored, progress)

    monkeypatch.setattr(ClusterReader, "read_target", changing)
    _check(product, environment)

    assert EnvCheck.objects.count() == 1
    state = services.environment_state(environment)
    assert (state.sets, state.checked) == (None, None)


def test_a_check_started_by_hand_runs_as_a_job(job_db, client, cluster):
    product = make_product()
    environment = _env(product)
    cluster.pods = [FakePod("web-1")]
    response = client.post("/findings/pruefen/?urteil=geladen", {"product": product.pk})
    jobs.wait_idle(10)

    assert (response.status_code, response["Location"]) == (302, "/findings/?urteil=geladen")
    assert Job.objects.get().status == Job.DONE and _sets(environment)


@pytest.mark.django_db
def test_the_progress_names_the_pod_that_is_read(cluster, monkeypatch):
    product = make_product()
    cluster.pods = [FakePod("web-1"), FakePod("web-2"), FakePod("job-1", namespace="zweiter")]
    seen = []
    monkeypatch.setattr(jobs, "report_progress", lambda job, text: seen.append(text))
    _check(product, _env(product), _env(product, "prod", ("zweiter",)))

    assert seen == ["Prüfe Umgebung 1 von 2: dev",
                    "Prüfe Umgebung 1 von 2: dev, Pod 1 von 2: web-1",
                    "Prüfe Umgebung 1 von 2: dev, Pod 2 von 2: web-2",
                    "Prüfe Umgebung 2 von 2: prod",
                    "Prüfe Umgebung 2 von 2: prod, Pod 1 von 1: job-1"]


def test_a_busy_job_refuses_the_check(busy, client, cluster):
    product = make_product()
    _env(product)
    response = client.post("/findings/pruefen/", {"product": product.pk})

    assert "Es läuft schon ein Vorgang." in response.content.decode()
    assert not EnvCheck.objects.exists() and not cluster.calls


@pytest.mark.django_db
def test_a_check_form_of_another_product_does_nothing(client, cluster):
    product = make_product()
    _env(product)
    response = client.post("/findings/pruefen/", {"product": product.pk + 1})

    assert "Produkt wurde inzwischen gewechselt" in response.content.decode()
    assert not Job.objects.exists()


def test_after_a_report_the_environments_are_checked_in_the_same_job(job_db, client, kubectl,
                                                                     dojo, cluster):
    product, target = _setup(dojo)
    _findings(dojo)
    cluster.pods = [FakePod("web-1", labels={"app": "web"})]
    _report(client, _valid_run(client, target))

    job = Job.objects.get(kind="bericht")
    assert job.status == Job.DONE and Report.objects.count() == 1
    assert Job.objects.filter(kind="pruefung").count() == 0
    assert _sets(target.environment)


def test_a_failing_check_keeps_the_report_and_is_shown(job_db, client, kubectl, dojo, cluster):
    product, target = _setup(dojo)
    _findings(dojo)
    cluster.get_error = "Unable to connect <weg>"
    _report(client, _valid_run(client, target))

    job = Job.objects.get(kind="bericht")
    assert job.status == Job.DONE and Report.objects.count() == 1
    page = client.get("/findings/").content.decode()
    assert "Unable to connect &lt;weg&gt;" in page


def test_a_check_that_breaks_as_a_whole_keeps_the_report_too(job_db, client, kubectl, dojo,
                                                             cluster, monkeypatch, capsys):
    product, target = _setup(dojo)
    _findings(dojo)
    cluster.pods = [FakePod("web-1", labels={"app": "web"})]
    run = _valid_run(client, target)

    def broken(job, environments):
        raise RuntimeError("kaputt")

    monkeypatch.setattr(services, "check_environments", broken)
    _report(client, run)

    assert Job.objects.get(kind="bericht").status == Job.DONE and Report.objects.count() == 1
    assert jobs.UNEXPECTED in client.get("/findings/").content.decode()
    assert "RuntimeError" in capsys.readouterr().err


# --- a report whose check did not finish -------------------------------------------

DONE_BUT = "Der Bericht ist da, die Umgebungsprüfung danach wurde nicht fertig."
NO_REPORT = "Der letzte Bericht ist nicht entstanden."


def _older_check(product, minutes=30):
    environment = _env(product)
    _check(product, environment)
    EnvCheck.objects.update(created=timezone.now() - timedelta(minutes=minutes))
    return environment, timezone.localtime(EnvCheck.objects.get().created)


def _aborted(product, kind="bericht"):
    return Job.objects.create(product=product, kind=kind, status=Job.ABORTED,
                              message="Die Oberfläche wurde <beendet>.")


def _a_report(product):
    run = Run.objects.create(product=product, environment_tag="dev", status=Run.VALID)
    data = {"kopf": {"luecken": []}, "findings": [],
            "zusammenfassung": {v: 0 for v in VERDICTS}}
    return Report.objects.create(run=run, tag="dev", data=data)


def _pages(client):
    return client.get("/laeufe/").content.decode(), client.get("/findings/").content.decode()


@pytest.mark.django_db
def test_an_aborted_job_with_a_stored_report_says_what_is_missing(client, cluster):
    product = make_product()
    cluster.pods = [FakePod("web-1")]
    _, checked = _older_check(product)
    _aborted(product)
    _a_report(product)
    runs, findings = _pages(client)

    for page in (runs, findings):
        assert DONE_BUT in page and NO_REPORT not in page
        assert "Die Oberfläche wurde &lt;beendet&gt;." in page
    assert "es zählt weiter die Prüfung vom %s" % checked.strftime("%d.%m.%Y %H:%M") in findings


@pytest.mark.django_db
def test_a_report_that_is_really_missing_is_still_called_missing(client, cluster):
    product = make_product()
    cluster.pods = [FakePod("web-1")]
    _older_check(product)
    _a_report(product)  # from before the job
    _aborted(product)
    runs, findings = _pages(client)

    assert NO_REPORT in runs and DONE_BUT not in runs
    assert DONE_BUT not in findings


@pytest.mark.django_db
@pytest.mark.parametrize("kind", ["bericht", "pruefung"])
@pytest.mark.parametrize("later", ["bericht", "pruefung"])
def test_the_notice_goes_once_every_environment_has_a_newer_check(client, cluster, kind, later):
    product = make_product()
    cluster.pods = [FakePod("web-1")]
    one, two = _env(product, "dev"), _env(product, "prod")
    _aborted(product, kind)
    _a_report(product)
    notice = DONE_BUT if kind == "bericht" else "Umgebungsprüfung ist nicht fertig geworden"
    assert notice in client.get("/findings/").content.decode()

    # a later job that was cut off after the first environment
    services.check_environments(_aborted(product, later), [one])
    assert "prod: noch nicht geprüft" in client.get("/findings/").content.decode()
    job = Job.objects.create(product=product, kind=later, status=Job.DONE)
    if later == "bericht":
        _a_report(product)
    services.check_environments(job, [one, two])
    for page in _pages(client):
        assert notice not in page


@pytest.mark.django_db
def test_a_check_from_the_future_does_not_hide_the_notice(client, cluster):
    product = make_product()
    cluster.pods = [FakePod("web-1")]
    _older_check(product, minutes=-600)
    _aborted(product, "pruefung")

    for page in _pages(client):
        assert "Umgebungsprüfung ist nicht fertig geworden" in page


FUTURE = "Prüfung mit einer Zeit in der Zukunft, zählt nicht"


@pytest.mark.django_db
def test_a_future_check_behind_a_job_is_called_that_and_not_the_one_that_counts(client, cluster):
    product = make_product()
    cluster.pods = [FakePod("web-1")]
    _older_check(product, minutes=-600)
    _aborted(product, "pruefung")

    for page in _pages(client):
        assert "dev: %s" % FUTURE in page and "es zählt weiter" not in page


@pytest.mark.django_db
@pytest.mark.parametrize("kind", ["bericht", "pruefung"])
def test_a_clock_set_back_after_a_good_check_is_no_unfinished_one(client, cluster, kind):
    product = make_product()
    cluster.pods = [FakePod("web-1")]
    _older_check(product, minutes=-600)
    Job.objects.create(product=product, kind=kind, status=Job.DONE)

    runs, findings = _pages(client)
    for page in (runs, findings):
        assert "nicht fertig" not in page and "es zählt weiter" not in page
    assert "Zeitpunkt in der Zukunft, zählt nicht" in findings


@pytest.mark.django_db
def test_a_report_from_the_future_is_not_the_one_of_a_failed_job(client, cluster):
    product = make_product()
    _a_report(product)
    Report.objects.update(created=timezone.now() + timedelta(hours=10))
    _aborted(product)

    assert NO_REPORT in client.get("/laeufe/").content.decode()


@pytest.mark.django_db
def test_a_report_without_one_does_not_hide_a_failed_check(client, cluster):
    product = make_product()
    cluster.pods = [FakePod("web-1")]
    _older_check(product)
    _a_report(product)
    _aborted(product, "pruefung")
    _aborted(product)  # its report was never stored

    assert "Umgebungsprüfung ist nicht fertig geworden" in client.get(
        "/findings/").content.decode()


@pytest.mark.parametrize("older", [True, False])
def test_a_result_that_cannot_be_stored_leaves_the_job_and_is_shown(
        job_db, client, kubectl, dojo, cluster, monkeypatch, capsys, older):
    product, target = _setup(dojo)
    _findings(dojo)
    cluster.pods = [FakePod("web-1", labels={"app": "web"})]
    run = _valid_run(client, target)
    if older:
        _check(product, target.environment)
    real = services._store_check

    def locked(*args):
        raise OperationalError("database is <locked>")

    monkeypatch.setattr(services, "_store_check", locked)
    _report(client, run)

    assert Job.objects.get(kind="bericht").status == Job.DONE and Report.objects.count() == 1
    assert "database is <locked>" in capsys.readouterr().err
    _start(client, target)  # a run after it must not push the notice away
    for page in _pages(client):
        assert DONE_BUT in page and NO_REPORT not in page
        assert "database is &lt;locked&gt;" in page

    monkeypatch.setattr(services, "_store_check", real)
    _check(product, target.environment)
    for page in _pages(client):
        assert DONE_BUT not in page


def test_an_environment_added_after_a_good_report_is_not_called_unfinished(
        job_db, client, kubectl, dojo, cluster):
    product, target = _setup(dojo)
    _findings(dojo)
    cluster.pods = [FakePod("web-1", labels={"app": "web"})]
    _report(client, _valid_run(client, target))
    _env(product, "prod")

    for page in _pages(client):
        assert DONE_BUT not in page
    assert Job.objects.get(kind="bericht").message == ""


@pytest.mark.django_db
def test_the_age_of_a_check_counts_from_before_the_pods_are_listed(cluster, monkeypatch):
    product = make_product()
    environment = _env(product)
    cluster.pods = [FakePod("web-1")]
    from libscanner.ui.cluster import ClusterReader
    real = ClusterReader.read_target
    listed = []

    def slow(self, target, ignored, progress):
        listed.append(timezone.now())
        return real(self, target, ignored, progress)

    monkeypatch.setattr(ClusterReader, "read_target", slow)
    _check(product, environment)

    assert environment.checks.get().created <= listed[0]


@pytest.mark.django_db
def test_a_check_form_with_the_report_of_the_old_product_says_so(client, cluster):
    old = make_product(dojo_id=2, name="alt")
    report = _a_report(old)
    make_product()
    response = client.post("/findings/pruefen/?bericht=%d" % report.pk, {"product": old.pk})

    assert response.status_code == 200
    page = response.content.decode()
    assert "Produkt wurde inzwischen gewechselt" in page
    assert "bericht=%d" % report.pk not in page
