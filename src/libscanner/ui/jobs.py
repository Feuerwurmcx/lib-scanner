"""Long work in one background thread; its state is a Job row.

Only one job runs at a time, and the database decides that (constraint
``one_running_job``), so two requests at once cannot both start one.
"""
import sys
import threading
import time
import traceback
from typing import Callable, Optional

from django.db import IntegrityError, connection, transaction
from django.utils import timezone

from libscanner.kubectl import CollectError
from libscanner.rundir import InvalidRun
from libscanner.ui import clients
from libscanner.ui.dojo import DojoError
from libscanner.ui.models import Job, Run

# errors whose text says enough to be shown on the page
KNOWN_ERRORS = (CollectError, DojoError, InvalidRun, OSError, ValueError)
UNEXPECTED = "Unerwarteter Fehler, Einzelheiten im Terminal"
_FINISH_ATTEMPTS = 3
_NOT_SAVED = "Der Vorgang ist beendet, sein Ergebnis ließ sich nicht speichern."

_threads = []  # type: list
# held while a job row and its thread come into being, so that no other request
# takes a row without a thread for a leftover
_starting = threading.Lock()


class Busy(Exception):
    """A job is running already."""


def start(product, kind: str, work: Callable[[Job], None],
          prepare: Optional[Callable[[Job], None]] = None) -> Job:
    """Run ``work(job)`` in the background; raises Busy if a job is running.

    ``prepare(job)`` runs at once, in the transaction that creates the job: what
    it writes exists exactly when the job does.

    What ``work`` leaves in ``job.message`` is saved with the end of a job that
    succeeds: something it could not do, but that did not make it fail.

    Not to be called inside a transaction: the thread would not see the job.
    """
    with _starting:
        job = _create(product, kind, prepare)
        thread = threading.Thread(target=_run, args=(job.pk, work), daemon=True,
                                  name="job-%d" % job.pk)
        try:
            thread.start()
        except BaseException:
            _finish(job.pk, Job.FAILED, UNEXPECTED)
            raise
        _threads[:] = [t for t in _threads if t.is_alive()] + [thread]
    return job


def _create(product, kind: str, prepare: Optional[Callable[[Job], None]]) -> Job:
    """The row of a new job; a second attempt, then Busy."""
    for attempt in (1, 2):
        try:
            with transaction.atomic():
                job = Job.objects.create(product=product, kind=kind)
                if prepare:
                    prepare(job)
                return job
        except IntegrityError:
            if attempt == 1:
                if not any(t.is_alive() for t in _threads):
                    _fail_stuck_jobs()
            elif not Job.objects.filter(status=Job.RUNNING).exists():
                raise  # something else is wrong with the row
    raise Busy()


def _fail_stuck_jobs() -> None:
    """A running job without a thread: its end could not be saved."""
    with transaction.atomic():
        stuck = list(Job.objects.filter(status=Job.RUNNING).values_list("pk", flat=True))
        Run.objects.filter(job__in=stuck, status=Run.RUNNING).update(status=Run.FAILED)
        Job.objects.filter(pk__in=stuck).update(
            status=Job.FAILED, message=_NOT_SAVED, finished=timezone.now())


def _run(job_id: int, work: Callable[[Job], None]) -> None:
    # what stays if even the handling below fails: the job must not stay running
    status, message = Job.FAILED, UNEXPECTED
    try:
        try:
            job = Job.objects.get(pk=job_id)
            work(job)
            status, message = Job.DONE, job.message
        except KNOWN_ERRORS as exc:
            message = clients.scrub(str(exc)) or type(exc).__name__
    except BaseException:  # also SystemExit: the thread ends either way
        print_traceback()
    finally:
        try:
            _finish(job_id, status, message)
        finally:
            connection.close()


def print_traceback() -> None:
    try:
        sys.stderr.write(clients.scrub(traceback.format_exc()))
        sys.stderr.flush()
    except Exception:
        pass  # no terminal to tell; saving the end of the job matters more


def _finish(job_id: int, status: str, message: str) -> None:
    for attempt in range(1, _FINISH_ATTEMPTS + 1):
        try:
            with transaction.atomic():
                # a run must not stay running once its job is over
                Run.objects.filter(job=job_id, status=Run.RUNNING).update(status=Run.FAILED)
                Job.objects.filter(pk=job_id, status=Job.RUNNING).update(
                    status=status, message=message, finished=timezone.now())
            return
        except Exception:
            print_traceback()  # the database is locked or broken
            connection.close()
            if attempt < _FINISH_ATTEMPTS:
                time.sleep(attempt)


def report_progress(job: Job, text: str) -> None:
    job.progress = clients.scrub(text)
    Job.objects.filter(pk=job.pk).update(progress=job.progress)


def abort_leftovers() -> int:
    """At start: what still counts as running was cut off. Returns the number of jobs."""
    with transaction.atomic():
        count = Job.objects.filter(status=Job.RUNNING).update(
            status=Job.ABORTED, finished=timezone.now(),
            message="Die Oberfläche wurde während des Vorgangs beendet.")
        Run.objects.filter(status=Run.RUNNING).update(status=Run.ABORTED)
    return count


def wait_idle(timeout: float) -> None:
    """For tests: wait until the threads of all jobs have ended."""
    deadline = time.monotonic() + timeout
    for thread in list(_threads):
        thread.join(max(0.0, deadline - time.monotonic()))
        if thread.is_alive():
            raise TimeoutError("job %s is still running" % thread.name)
