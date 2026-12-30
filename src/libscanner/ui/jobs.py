"""Long work in one background thread; its state is a Job row.

Only one job runs at a time, and the database decides that (constraint
``one_running_job``), so two requests at once cannot both start one.
"""
import sys
import threading
import time
import traceback
from typing import Callable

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

_threads = []  # type: list


class Busy(Exception):
    """A job is running already."""


def start(product, kind: str, work: Callable[[Job], None]) -> Job:
    """Run ``work(job)`` in the background; raises Busy if a job is running.

    Not to be called inside a transaction: the thread would not see the job.
    """
    try:
        with transaction.atomic():
            job = Job.objects.create(product=product, kind=kind)
    except IntegrityError:
        if not Job.objects.filter(status=Job.RUNNING).exists():
            raise
        raise Busy()
    thread = threading.Thread(target=_run, args=(job.pk, work), daemon=True,
                              name="job-%d" % job.pk)
    try:
        thread.start()
    except BaseException:
        _finish(job.pk, Job.FAILED, UNEXPECTED)
        raise
    _threads[:] = [t for t in _threads if t.is_alive()] + [thread]
    return job


def _run(job_id: int, work: Callable[[Job], None]) -> None:
    # what stays if even the handling below fails: the job must not stay running
    status, message = Job.FAILED, UNEXPECTED
    try:
        try:
            work(Job.objects.get(pk=job_id))
            status, message = Job.DONE, ""
        except KNOWN_ERRORS as exc:
            message = clients.scrub(str(exc)) or type(exc).__name__
    except BaseException:  # also SystemExit: the thread ends either way
        _print_traceback()
    finally:
        try:
            _finish(job_id, status, message)
        finally:
            connection.close()


def _print_traceback() -> None:
    sys.stderr.write(clients.scrub(traceback.format_exc()))
    sys.stderr.flush()


def _finish(job_id: int, status: str, message: str) -> None:
    for attempt in range(1, _FINISH_ATTEMPTS + 1):
        try:
            Job.objects.filter(pk=job_id, status=Job.RUNNING).update(
                status=status, message=message, finished=timezone.now())
            return
        except Exception:
            _print_traceback()  # the database is locked or broken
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
        Run.objects.filter(status="laeuft").update(status=Job.ABORTED)
    return count


def wait_idle(timeout: float) -> None:
    """For tests: wait until the threads of all jobs have ended."""
    deadline = time.monotonic() + timeout
    for thread in list(_threads):
        thread.join(max(0.0, deadline - time.monotonic()))
        if thread.is_alive():
            raise TimeoutError("job %s is still running" % thread.name)
