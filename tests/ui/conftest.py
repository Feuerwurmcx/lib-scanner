"""The web interface is an optional extra: without Django there is nothing to test here.

Fixtures for all tests of the web interface. No test sees the real token or runs
a real kubectl: ``no_outside_world`` sees to that.

Background jobs run in a thread of their own, which only sees what is committed.
Tests that start one use ``job_db`` (a real, committing database; the file that
``ui_settings`` names) and wait with ``jobs.wait_idle``, never by sleeping.
Tests without jobs use ``django_db`` as usual.
"""
import importlib.util
import threading

import pytest

if importlib.util.find_spec("django") is None:
    collect_ignore_glob = ["test_*.py"]

TOKEN = "geheim-4711-token"
DOJO_URL = "https://dojo.example"


@pytest.fixture(autouse=True)
def no_outside_world(request, monkeypatch):
    """Returns the FakeCluster that ``clients.cluster_reader`` talks to."""
    monkeypatch.delenv("DEFECTDOJO_TOKEN", raising=False)
    if importlib.util.find_spec("django") is None:
        return None
    from fakes import FakeCluster
    from libscanner.ui import clients, services
    from libscanner.ui.cluster import ClusterReader

    def no_kubectl(argv, **kwargs):
        raise AssertionError("a test would run kubectl: %s" % " ".join(argv))

    fake = FakeCluster()
    monkeypatch.setattr(clients, "kubectl_runner", lambda: no_kubectl, raising=False)
    monkeypatch.setattr(clients, "cluster_reader", lambda: ClusterReader("kubectl", fake))
    services.forget_lists()  # products and contexts are kept for a while
    return fake


@pytest.fixture
def cluster(no_outside_world):
    return no_outside_world


@pytest.fixture
def token(monkeypatch):
    monkeypatch.setenv("DEFECTDOJO_TOKEN", TOKEN)
    return TOKEN


@pytest.fixture
def dojo(token):
    """A running FakeDojo with the products "zweite" (2) and "app" (1)."""
    from fake_dojo import FakeDojo

    with FakeDojo(products=[(2, "zweite"), (1, "app")], token=token) as fake:
        yield fake


@pytest.fixture
def job_db(transactional_db):
    """Database for tests with background jobs; waits for them before it is emptied."""
    from libscanner.ui import jobs

    yield
    jobs.wait_idle(10)


@pytest.fixture
def busy(job_db):
    """A job that runs for as long as the test does (of a product of its own)."""
    from libscanner.ui import jobs

    release = threading.Event()
    product = make_product(dojo_id=999, name="andere", chosen=False)
    yield jobs.start(product, "lauf", lambda job: release.wait(30))
    release.set()


def make_product(url=DOJO_URL, dojo_id=1, name="app", chosen=True, **fields):
    """A Product, by default the chosen one of the Config."""
    from libscanner.ui.models import Config, Product

    product = Product.objects.create(dojo_url=url, dojo_id=dojo_id, name=name, **fields)
    if chosen:
        config = Config.load()
        config.dojo_url, config.product = url, product
        config.save()
    return product
