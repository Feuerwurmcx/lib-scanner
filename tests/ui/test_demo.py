"""The demo program, run as a process of its own and used over HTTP like a browser."""
import http.cookiejar
import os
import queue
import re
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path

import pytest

import demo as demo_module
from libscanner.ui import start as start_module

DEMO = Path(__file__).with_name("demo.py")
REAL_TOKEN = "0123456789abcdef0123456789abcdef01234567"

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the demo starts its kubectl with sh")


class Demo:
    """``demo.py`` as a process, in an environment that looks like a working day."""

    def __init__(self, tmp_path, *options, **extra_env):
        self.tmp, self.home = tmp_path / "tmp", tmp_path / "home"
        self.marker = tmp_path / "real-kubectl-was-run"
        trap = tmp_path / "bin"
        for directory in (self.tmp, self.home, trap):
            directory.mkdir()
        (trap / "kubectl").write_text("#!/bin/sh\ntouch '%s'\nexit 1\n" % self.marker)
        (trap / "kubectl").chmod(0o755)
        (tmp_path / "kubeconfig").write_text("not to be read\n")
        env = dict(os.environ, DEFECTDOJO_TOKEN=REAL_TOKEN, TMPDIR=str(self.tmp),
                   KUBECONFIG=str(tmp_path / "kubeconfig"), HOME=str(self.home),
                   PATH="%s%s%s" % (trap, os.pathsep, os.environ["PATH"]),
                   http_proxy="http://127.0.0.1:1", LIB_SCANNER_DEMO_DELAY="0")
        for name in ("LIB_SCANNER_UI_DATA", "LIB_SCANNER_UI_KUBECTL", "DJANGO_SETTINGS_MODULE"):
            env.pop(name, None)
        env.update(extra_env)
        self.errors = open(tmp_path / "stderr", "w+")
        self.process = subprocess.Popen(
            [sys.executable, str(DEMO), *options], env=env, stdout=subprocess.PIPE,
            stderr=self.errors, text=True, encoding="utf-8")
        self.output = []
        self.url = ""
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.pages = []
        self.token = ""

    def wait_for_address(self, seconds=90):
        lines = queue.Queue()

        def read():
            for line in self.process.stdout:
                self.output.append(line)
                lines.put(line)
            lines.put(None)

        self.reader = threading.Thread(target=read, daemon=True)
        self.reader.start()
        deadline = time.monotonic() + seconds
        while True:
            try:
                line = lines.get(timeout=max(0.1, deadline - time.monotonic()))
            except queue.Empty:
                raise self._failed("the demo named no address within %d s" % seconds) from None
            if line is None:
                raise self._failed("the demo ended")
            found = re.search(r"läuft auf (http://127\.0\.0\.1:\d+)/", line)
            if found:
                self.url = found.group(1)
                return self

    def _failed(self, what):
        # opened again: seeking in self.errors would move the place the process writes to
        with open(self.errors.name) as errors:
            return AssertionError("%s:\n%s%s" % (what, "".join(self.output), errors.read()))

    def get(self, path):
        with self.opener.open(self.url + path, timeout=30) as response:
            page = response.read().decode("utf-8")
        found = re.search(r'name="csrfmiddlewaretoken" value="([^"]+)"', page)
        if found:
            self.token = found.group(1)
        self.pages.append(page)
        return page

    def post(self, path, fields, wait=True):
        data = urllib.parse.urlencode(
            dict(fields, csrfmiddlewaretoken=self.token), doseq=True).encode("utf-8")
        with self.opener.open(self.url + path, data, timeout=30) as response:
            page = response.read().decode("utf-8")
        self.pages.append(page)
        if wait:
            self.idle()
        return page

    def idle(self):
        """Until no job is running."""
        deadline = time.monotonic() + 60
        while "data-job-url" in self.get("/einstellungen/"):
            assert time.monotonic() < deadline, "a job does not end"
            time.sleep(0.1)

    def stop(self):
        """Ctrl+C: ends well and leaves nothing behind."""
        data = list(self.tmp.iterdir())
        assert len(data) == 1, "one temporary directory: %s" % data
        self.process.send_signal(signal.SIGINT)
        assert self.process.wait(20) == 0
        self.reader.join(10)
        assert "".join(self.output).count("Räume auf …") == 1
        assert not list(self.tmp.iterdir())
        assert not list(self.home.iterdir()), "nothing below the home directory"
        assert not self.marker.exists(), "the kubectl of the PATH was run"
        assert not any(REAL_TOKEN in page for page in self.pages)
        self.errors.seek(0)
        errors = self.errors.read()
        assert "Traceback" not in errors and REAL_TOKEN not in errors

    def kill(self):
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait(10)
        self.errors.close()


@pytest.fixture
def start(tmp_path):
    started = []

    def make(*options, **extra_env):
        started.append(Demo(tmp_path, *options, **extra_env))  # ended also if it hangs
        return started[-1].wait_for_address()

    yield make
    for demo in started:
        demo.kill()


def _boxes(page):
    """``{vuln_id and package: attributes}`` of the tickable findings on a page."""
    boxes = {}
    for attributes in re.findall(r'<input type="checkbox" name="finding"([^>]*)>', page):
        found = dict(re.findall(r'([a-z-]+)="([^"]*)"', attributes))
        found["disabled"] = " disabled" in attributes
        boxes[found["data-label"]] = found
    return boxes


def _value(page, pattern):
    return re.search(pattern, page, re.S).group(1)


def test_demo_flow(start):
    demo = start("--leer")
    said = "".join(demo.output)
    assert "Beispieldaten" in said
    dojo_url = re.search(r"DefectDojo-Adresse: (http://127\.0\.0\.1:\d+)", said).group(1)

    page = demo.get("/einstellungen/")
    assert "DEFECTDOJO_TOKEN ist gesetzt" in page
    demo.post("/einstellungen/adresse/", {"dojo_url": dojo_url})
    demo.post("/einstellungen/produkt/", {"adresse": dojo_url, "dojo_id": "1"})
    page = demo.get("/einstellungen/")
    product = _value(page, r'name="product" value="(\d+)"')
    assert 'value="beispiel-cluster"' in page
    for tag in ("dev", "preprod", "prod"):
        demo.post("/einstellungen/umgebung/", {
            "product": product, "neu-tag": tag, "neu-ignored": "istio-proxy",
            "neu-ziel-TOTAL_FORMS": "1", "neu-ziel-INITIAL_FORMS": "0",
            "neu-ziel-0-context": "beispiel-cluster", "neu-ziel-0-namespace": "beispiel-" + tag,
            "neu-ziel-0-selector": "app=beispiel"})
    demo.post("/einstellungen/tag/", {"product": product, "tag": "beispiel-modul"})

    page = demo.get("/laeufe/")
    target = _value(page, r'<option value="(\d+)"[^>]*>dev:')
    demo.post("/laeufe/neu/", {"target": target, "selector": "app=beispiel", "container": "app"})
    page = demo.get("/laeufe/")
    assert "✓ gültig" in page
    run = _value(page, r'<select name="run"[^>]*>\s*<option value="(\d+)"')
    demo.post("/laeufe/neu/", {"target": target, "selector": "app=beispiel-worker",
                               "container": "app"})
    page = demo.get("/laeufe/")
    assert "✗ ungültig" in page and "lost_tail" in page
    demo.post("/laeufe/bericht/", {"run": run, "tag": "dev", "coverage": "90",
                                   "image_digest": ""})

    page = demo.get("/findings/?urteil=nicht_im_image")
    boxes = _boxes(page)
    python = {label: box for label, box in boxes.items() if label.endswith("(python313)")}
    curl = [box for label, box in boxes.items() if label.endswith("(libcurl4)")]
    assert len(python) == 2 and all(box["data-lock"] == "" for box in python.values())
    assert curl and all(box["data-lock"] == "läuft noch in prod" for box in curl)

    report = _value(page, r'name="bericht" value="(\d+)"')
    comment = python["CVE-BEISPIEL-1 (python313)"]["data-suggestion"]
    assert comment.startswith("python313: Finding nennt 3.13.16")
    demo.post("/findings/schliessen/?bericht=%s" % report, {
        "product": product, "bericht": report, "grund": "Behoben", "kommentar": comment,
        "finding": [box["value"] for box in python.values()],
        **dict(re.findall(r'name="(stand-[^"]*)" value="([^"]*)"', page))})

    page = demo.get("/verlauf/")
    assert page.count("✓ geschlossen") == 2 and "python313" in page
    left = _boxes(demo.get("/findings/?urteil=nicht_im_image"))
    assert not any(label.endswith("(python313)") for label in left) and left
    demo.stop()


def test_the_demo_starts_with_a_filled_example(start):
    demo = start()

    page = demo.get("/laeufe/")
    assert "✓ gültig" in page and "✗ ungültig" in page and "lost_tail" in page
    assert page.count('class="report"') == 1
    assert "ließ sich nicht aktualisieren" not in page

    boxes = {}
    for verdict in ("nicht_im_image", "nie_angefasst", "geladen", "nicht_zuordenbar",
                    "nur_gelesen"):
        found = _boxes(demo.get("/findings/?urteil=" + verdict))
        assert found, verdict
        boxes.update(found)
    assert boxes["CVE-BEISPIEL-1 (python313)"]["data-lock"] == ""
    assert boxes["CVE-BEISPIEL-6 (libcurl4)"]["data-lock"] == "läuft noch in prod"
    assert not boxes["CVE-BEISPIEL-19 (mariadb-client)"]["disabled"]
    assert any(box["disabled"] for box in boxes.values()), "one with an unknown result"

    page = demo.get("/verlauf/")
    for state in ("✓ geschlossen", "↻ wieder geöffnet", "? Ergebnis unbekannt",
                  "✗ fehlgeschlagen", "– übersprungen", "Gilt nicht mehr",
                  "Der Stand ließ sich nicht lesen", "nicht wirksam geworden",
                  "gilt das Schließen ab", "keine Umgebung“ behandelt", "nicht lesbar: /root",
                  "Kein Prüfergebnis", "Für diesen Grund nicht nötig", "noch da (",
                  "nicht prüfbar", "ohne Paketangabe",
                  "Der Scan sieht vermutlich noch ein altes Image"):
        assert state in page, state
    assert "Seite 1 von" not in page
    reopened = page.count("↻ wieder geöffnet")

    product = _value(page, r'name="product" value="(\d+)"')
    demo.post("/verlauf/aktualisieren/", {"product": product})
    assert demo.get("/verlauf/").count("↻ wieder geöffnet") == reopened + 1
    demo.stop()


def test_the_demo_switches_add_pages_and_a_refused_token(start):
    demo = start("--viele", "--stoerung")

    assert "Seite 1 von 2" in demo.get("/verlauf/")
    for path in ("/laeufe/", "/verlauf/"):
        page = demo.get(path)
        assert "ließ sich nicht aktualisieren" in page and "HTTP 401" in page
    assert 'class="report"' in demo.get("/laeufe/")
    demo.stop()


def _refused(tmp_path, *options, **extra_env):
    """A demo that ends at once: ``(exit code, output, errors)``; nothing is left."""
    demo = Demo(tmp_path, *options, **extra_env)
    try:
        code = demo.process.wait(60)
        output = demo.process.stdout.read()
        demo.errors.seek(0)
        errors = demo.errors.read()
        assert "Traceback" not in errors, errors
        assert "Baue die Beispieldaten" not in output
        assert not list(demo.tmp.iterdir())
        return code, output, errors
    finally:
        demo.kill()


@pytest.mark.parametrize("port", ["70000", "-1", "x"])
def test_an_impossible_port_is_a_usage_error(tmp_path, port):
    code, _, errors = _refused(tmp_path, "--port=" + port)

    assert code == 2 and "--port" in errors


def test_a_taken_port_is_reported_before_the_sample_data_is_built(tmp_path):
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen()
        port = taken.getsockname()[1]

        code, _, errors = _refused(tmp_path, "--port", str(port))

    assert code == 1 and "Port %d ist schon belegt" % port in errors


def test_without_the_extra_ui_it_names_the_install_command(tmp_path):
    missing = tmp_path / "without-django"
    missing.mkdir()
    (missing / "django.py").write_text("raise ImportError('not installed')\n")

    code, _, errors = _refused(tmp_path, PYTHONPATH=str(missing))

    assert code == 1 and start_module.INSTALL_HINT in errors


def test_ctrl_c_twice_during_a_job_leaves_nothing_behind(start):
    demo = start(LIB_SCANNER_DEMO_DELAY="1")
    page = demo.get("/laeufe/")
    target = _value(page, r'<option value="(\d+)"[^>]*>dev:')
    demo.post("/laeufe/neu/", {"target": target, "selector": "app=beispiel",
                               "container": "app"}, wait=False)

    demo.process.send_signal(signal.SIGINT)
    time.sleep(0.3)
    demo.stop()


def test_the_first_signal_makes_the_later_ones_count_for_nothing():
    before = {number: signal.getsignal(number) for number in demo_module.SIGNALS}
    try:
        with pytest.raises(KeyboardInterrupt):
            demo_module._interrupt(signal.SIGINT, None)
        assert all(signal.getsignal(n) == signal.SIG_IGN for n in demo_module.SIGNALS)
    finally:
        for number, handler in before.items():
            signal.signal(number, handler)


def _clean_up(tmp_path, monkeypatch, idle):
    """Runs the cleanup; the steps it took, in their order."""
    data = tmp_path / "data"
    data.mkdir()
    steps = []
    remove = demo_module.shutil.rmtree

    class Jobs:
        @staticmethod
        def wait_idle(timeout):
            steps.append("wait")
            idle(data)

    def rmtree(path, **kwargs):
        steps.append("remove")
        remove(path, **kwargs)

    monkeypatch.setitem(sys.modules, "libscanner.ui.jobs", Jobs)
    monkeypatch.setattr(demo_module.shutil, "rmtree", rmtree)
    demo_module._clean_up(str(data))
    assert not data.exists()
    return steps


def test_the_cleanup_waits_for_what_a_job_still_writes(tmp_path, monkeypatch, capsys):
    def write(data):
        assert "Räume auf …" in capsys.readouterr().out  # said before the wait
        (data / "laeufe").mkdir()  # as a run that ends late
        (data / "laeufe" / "pod.json").write_text("{}")

    assert _clean_up(tmp_path, monkeypatch, write) == ["wait", "remove"]


def test_a_job_that_does_not_end_does_not_keep_the_directory(tmp_path, monkeypatch):
    def hang(data):
        raise TimeoutError

    assert _clean_up(tmp_path, monkeypatch, hang) == ["wait", "remove"]


def test_the_cleanup_also_works_without_a_terminal(tmp_path, monkeypatch):
    """SIGHUP: the window is gone, and with it the place to write to."""
    class Gone:
        def write(self, text):
            raise OSError(5, "Input/output error")

    monkeypatch.setattr(sys, "stdout", Gone())
    assert _clean_up(tmp_path, monkeypatch, lambda data: None) == ["wait", "remove"]


@pytest.fixture
def slow(tmp_path):
    """``slow("django")``: a demo that hangs in the import of that module."""
    demos = []

    def make(module):
        shadow = tmp_path / "slow"
        shadow.mkdir()
        (shadow / (module + ".py")).write_text(
            "import time\nprint('importing', flush=True)\ntime.sleep(60)\n")
        demos.append(Demo(tmp_path, PYTHONPATH=str(shadow)))
        return demos[-1]

    yield make
    for demo in demos:
        demo.kill()


# json: before main() has begun; django: in main(), before there is anything to remove
@pytest.mark.parametrize("module", ["json", "django"])
def test_ctrl_c_right_after_the_start_gives_no_traceback(slow, module):
    demo = slow(module)
    assert demo.process.stdout.readline() == "importing\n"
    demo.process.send_signal(signal.SIGINT)

    assert demo.process.wait(20) == 0
    assert Path(demo.errors.name).read_text() == ""
    assert not list(demo.tmp.iterdir())


def test_a_demo_that_names_no_address_is_reported_with_its_output(slow):
    with pytest.raises(AssertionError, match="named no address within 2 s:\nimporting"):
        slow("django").wait_for_address(2)
