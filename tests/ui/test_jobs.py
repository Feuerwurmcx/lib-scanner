import threading

import pytest
from django.db import IntegrityError, transaction

from conftest import make_product
from libscanner.kubectl import CollectError
from libscanner.rundir import InvalidRun
from libscanner.ui import jobs
from libscanner.ui.dojo import DojoError
from libscanner.ui.models import Closure, Job, Run


def _job(pk):
    return Job.objects.get(pk=pk)


def _run_to_end(product, work, kind="test"):
    job = jobs.start(product, kind, work)
    jobs.wait_idle(10)
    return _job(job.pk)


def test_a_job_that_returns_is_done(job_db):
    product = make_product()

    def work(job):
        jobs.report_progress(job, "Pod 1 von 2")

    job = _run_to_end(product, work)
    assert (job.product, job.kind, job.status) == (product, "test", "fertig")
    assert (job.progress, job.message) == ("Pod 1 von 2", "")
    assert job.started <= job.finished


def test_a_second_job_is_refused_while_one_runs(job_db):
    product = make_product()
    release = threading.Event()
    job = jobs.start(product, "test", lambda job: release.wait(10))
    try:
        with pytest.raises(jobs.Busy):
            jobs.start(product, "test", lambda job: None)
        assert Job.objects.count() == 1
        assert _job(job.pk).status == "laeuft"
    finally:
        release.set()
    jobs.wait_idle(10)
    assert _run_to_end(product, lambda job: None).status == "fertig"


def test_the_database_allows_only_one_running_job(db):
    product = make_product()
    Job.objects.create(product=product, kind="a")
    Job.objects.create(product=product, kind="b", status="fertig")
    with pytest.raises(IntegrityError), transaction.atomic():
        Job.objects.create(product=product, kind="c")


def test_wait_idle_says_when_a_job_does_not_end(job_db):
    release = threading.Event()
    jobs.start(make_product(), "test", lambda job: release.wait(10))
    try:
        with pytest.raises(TimeoutError):
            jobs.wait_idle(0.05)
    finally:
        release.set()


def _raiser(exc):
    def work(job):
        raise exc

    return work


@pytest.mark.parametrize("kind", [CollectError, DojoError, InvalidRun, OSError, ValueError])
def test_a_known_error_shows_its_text(job_db, kind, capsys):
    text = "kubectl sagt nein"
    error = kind([text] if kind is InvalidRun else text)  # InvalidRun takes a list
    job = _run_to_end(make_product(), _raiser(error))
    assert (job.status, job.message) == ("fehler", "kubectl sagt nein")
    assert job.finished is not None
    assert "Traceback" not in capsys.readouterr().err


@pytest.mark.parametrize("exc", [RuntimeError("intern"), KeyError("intern"), SystemExit(3),
                                 KeyboardInterrupt()])
def test_anything_else_ends_the_job_and_goes_to_the_terminal(job_db, exc, capsys):
    job = _run_to_end(make_product(), _raiser(exc))
    assert (job.status, job.message) == (
        "fehler", "Unerwarteter Fehler, Einzelheiten im Terminal")
    err = capsys.readouterr().err
    assert "Traceback" in err and type(exc).__name__ in err


@pytest.mark.parametrize("kind", [RuntimeError, ValueError])
def test_the_token_is_in_no_message_and_no_traceback(job_db, token, kind, capsys):
    product = make_product()

    def work(job):
        jobs.report_progress(job, "lese mit " + token)
        raise kind("Header: Token " + token)

    job = _run_to_end(product, work)
    assert token not in job.message + job.progress
    assert token not in capsys.readouterr().err


def test_text_that_cannot_be_stored_does_not_keep_the_job_running(job_db):
    product = make_product()

    def work(job):
        jobs.report_progress(job, "Datei \udcff")
        raise OSError("Datei \udcff fehlt")

    job = _run_to_end(product, work)
    assert (job.status, job.progress, job.message) == ("fehler", "Datei ?", "Datei ? fehlt")


def test_an_error_whose_text_fails_ends_the_job_too(job_db, capsys):
    class Broken(ValueError):
        def __str__(self):
            raise RuntimeError("no text")

    job = _run_to_end(make_product(), _raiser(Broken()))
    assert (job.status, job.message) == (
        "fehler", "Unerwarteter Fehler, Einzelheiten im Terminal")
    assert "Traceback" in capsys.readouterr().err


def test_the_end_of_a_job_is_saved_on_a_second_attempt(job_db, monkeypatch, capsys):
    real, failures = jobs.timezone.now, [OSError("database is locked")]

    def now():
        if failures and threading.current_thread() is not threading.main_thread():
            raise failures.pop()
        return real()

    def work(job):
        monkeypatch.setattr(jobs.timezone, "now", now)

    monkeypatch.setattr(jobs.time, "sleep", lambda seconds: None)
    job = _run_to_end(make_product(), work)
    assert (job.status, failures) == ("fertig", [])
    assert "database is locked" in capsys.readouterr().err


def test_a_job_that_ended_meanwhile_does_not_break_the_start(job_db, monkeypatch):
    product, real, calls = make_product(), Job.objects.create, []

    def create(**fields):
        calls.append(1)
        if len(calls) == 1:  # the other job ends right after refusing us
            raise IntegrityError("one_running_job")
        return real(**fields)

    monkeypatch.setattr(Job.objects, "create", create)
    assert _run_to_end(product, lambda job: None).status == "fertig"


def _refuse_every_insert(monkeypatch):
    def create(**fields):
        raise IntegrityError("refused")

    monkeypatch.setattr(Job.objects, "create", create)


def test_a_second_refusal_means_busy_while_a_job_runs(busy, monkeypatch):
    _refuse_every_insert(monkeypatch)
    with pytest.raises(jobs.Busy):
        jobs.start(make_product(), "test", lambda job: None)


def test_another_refusal_is_not_taken_for_busy(job_db, monkeypatch):
    _refuse_every_insert(monkeypatch)
    with pytest.raises(IntegrityError, match="refused"):
        jobs.start(make_product(), "test", lambda job: None)


def test_a_job_whose_end_could_not_be_saved_is_ended_by_the_next_start(job_db, monkeypatch):
    product, real = make_product(), jobs.timezone.now

    def now():
        if threading.current_thread() is not threading.main_thread():
            raise OSError("database or disk is full")
        return real()

    monkeypatch.setattr(jobs.time, "sleep", lambda seconds: None)
    other = Run.objects.create(product=product, environment_tag="dev")  # of no job

    def work(job):
        for status in ("laeuft", "gueltig"):
            Run.objects.create(product=product, job=job, environment_tag="dev", status=status)
        monkeypatch.setattr(jobs.timezone, "now", now)

    stuck = _run_to_end(product, work)
    assert stuck.status == "laeuft"
    monkeypatch.setattr(jobs.timezone, "now", real)
    assert _run_to_end(product, lambda job: None).status == "fertig"
    stuck = _job(stuck.pk)
    assert stuck.status == "fehler" and stuck.finished is not None
    assert "ließ sich nicht speichern" in stuck.message
    assert sorted(r.status for r in stuck.runs.all()) == ["fehler", "gueltig"]
    assert Run.objects.get(pk=other.pk).status == "laeuft"


def test_a_terminal_that_cannot_be_written_does_not_stop_the_saving(job_db, monkeypatch):
    real, failures = jobs.timezone.now, [OSError("database is locked")]

    class Closed:
        def write(self, text):
            raise OSError("closed")

        def flush(self):
            raise OSError("closed")

    def now():
        if failures and threading.current_thread() is not threading.main_thread():
            raise failures.pop()
        return real()

    def work(job):
        monkeypatch.setattr(jobs.timezone, "now", now)
        monkeypatch.setattr(jobs.sys, "stderr", Closed())

    monkeypatch.setattr(jobs.time, "sleep", lambda seconds: None)
    assert _run_to_end(make_product(), work).status == "fertig"


def test_leftovers_of_an_earlier_start_are_aborted(db):
    product = make_product()
    running = Job.objects.create(product=product, kind="lauf")
    done = Job.objects.create(product=product, kind="lauf", status="fertig")
    run = Run.objects.create(product=product, job=running, environment_tag="dev")
    valid = Run.objects.create(product=product, job=done, environment_tag="dev",
                               status="gueltig")
    sent = Closure.objects.create(product=product, job=running, finding_id="7", status="gesendet")
    assert jobs.abort_leftovers() == 1
    sent.refresh_from_db()
    assert sent.status == "gesendet"  # whether DefectDojo got it is not known
    running, run = _job(running.pk), Run.objects.get(pk=run.pk)
    assert (running.status, run.status) == ("abgebrochen", "abgebrochen")
    assert running.finished is not None
    assert (_job(done.pk).status, Run.objects.get(pk=valid.pk).status) == ("fertig", "gueltig")
    assert jobs.abort_leftovers() == 0


def test_deleting_runs_and_jobs_keeps_the_closures(db):
    product = make_product()
    job = Job.objects.create(product=product, kind="schliessen", status="fertig")
    Run.objects.create(product=product, job=job, environment_tag="dev")
    closure = Closure.objects.create(product=product, job=job, finding_id="7",
                                     status="geschlossen")
    Run.objects.all().delete()
    job.delete()
    closure.refresh_from_db()
    assert (closure.job, closure.finding_id) == (None, "7")
    with pytest.raises(Exception) as refused, transaction.atomic():
        product.delete()
    assert "ProtectedError" in type(refused.value).__name__
    assert Closure.objects.count() == 1


def test_the_state_of_a_job_as_json(client, db):
    job = Job.objects.create(product=make_product(), kind="tags", progress="3 Findings")
    response = client.get("/vorgang/%d.json" % job.pk)
    assert response.json() == {"status": "laeuft", "progress": "3 Findings", "message": ""}
    assert client.post("/vorgang/%d.json" % job.pk).status_code == 405
    assert client.get("/vorgang/999.json").status_code == 404


@pytest.mark.parametrize("model,fields", [
    (Run, {"environment_tag": "dev"}),
    (Closure, {"finding_id": "7"}),
])
def test_the_database_refuses_an_unknown_status(db, model, fields):
    product = make_product()
    for status in ("", "vielleicht"):
        with pytest.raises(IntegrityError), transaction.atomic():
            model.objects.create(product=product, status=status, **fields)
    for status, _ in model.STATUSES:
        model.objects.create(product=product, status=status, **fields)


def test_the_status_values():
    assert (Run.RUNNING, Run.VALID, Run.INVALID, Run.FAILED, Run.ABORTED) == (
        "laeuft", "gueltig", "ungueltig", "fehler", "abgebrochen")
    assert (Closure.SENT, Closure.CLOSED, Closure.FAILED, Closure.SKIPPED, Closure.REOPENED) == (
        "gesendet", "geschlossen", "fehlgeschlagen", "uebersprungen", "wieder_offen")
