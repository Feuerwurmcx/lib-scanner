import os
import signal
import socket
import stat
import subprocess
import sys
import threading
from contextlib import contextmanager
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from libscanner.cli import main
from libscanner.ui.middleware import CONTENT_SECURITY_POLICY
from libscanner.ui.start import AlreadyRunning, acquire_lock, prepare_data_dir

SRC = str(Path(__file__).resolve().parents[2] / "src")
posix = pytest.mark.skipif(os.name == "nt", reason="POSIX permissions and signals")


def _env(home):
    """Environment of a child process; HOME is a temp dir so ~/.lib-scanner stays untouched."""
    env = {k: v for k, v in os.environ.items()
           if k != "DJANGO_SETTINGS_MODULE" and not k.startswith("LIB_SCANNER_UI_")}
    env.update(PYTHONPATH=SRC, HOME=str(home))
    return env


def _ui_argv(*args):
    return [sys.executable, "-m", "libscanner.cli", "ui", "--no-browser"] + list(args)


def _run_ui(home, *args):
    return subprocess.run(_ui_argv(*args), env=_env(home), capture_output=True, text=True, timeout=60)


@posix
def test_data_dir_is_private(tmp_path):
    d = tmp_path / "daten"
    prepare_data_dir(str(d))
    assert stat.S_IMODE(d.stat().st_mode) == 0o700
    assert stat.S_IMODE((d / "secret.key").stat().st_mode) == 0o600


@posix
def test_existing_data_dir_and_key_are_closed_again(tmp_path):
    prepare_data_dir(str(tmp_path))
    tmp_path.chmod(0o755)
    (tmp_path / "secret.key").chmod(0o644)
    prepare_data_dir(str(tmp_path))
    assert stat.S_IMODE(tmp_path.stat().st_mode) == 0o700
    assert stat.S_IMODE((tmp_path / "secret.key").stat().st_mode) == 0o600


def test_secret_key_is_kept(tmp_path):
    prepare_data_dir(str(tmp_path))
    first = (tmp_path / "secret.key").read_text()
    prepare_data_dir(str(tmp_path))
    assert (tmp_path / "secret.key").read_text() == first
    assert len(first) >= 50


def test_empty_secret_key_is_replaced(tmp_path):
    (tmp_path / "secret.key").write_text("")
    prepare_data_dir(str(tmp_path))
    assert len((tmp_path / "secret.key").read_text()) >= 50
    assert sorted(p.name for p in tmp_path.iterdir()) == ["secret.key"]


def test_second_instance_is_refused(tmp_path):
    held = acquire_lock(str(tmp_path))
    with pytest.raises(AlreadyRunning):
        acquire_lock(str(tmp_path))
    held.close()
    acquire_lock(str(tmp_path)).close()


@pytest.mark.parametrize("missing", ["django", "packaging"])
def test_cli_without_django_names_the_install_command(missing, monkeypatch, capsys, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setitem(sys.modules, missing, None)
    assert main(["ui"]) == 1
    assert "pip install 'lib-scanner[ui]'" in capsys.readouterr().err
    assert list(tmp_path.iterdir()) == []


def test_importing_the_cli_needs_neither_django_nor_the_ui(tmp_path):
    code = ("import sys; sys.modules['django'] = None; sys.modules['packaging'] = None\n"
            "import libscanner.cli\n"
            "print(sorted(m for m in sys.modules if m.startswith('libscanner.ui')))")
    r = subprocess.run([sys.executable, "-c", code], env=_env(tmp_path),
                       capture_output=True, text=True, timeout=60)
    assert (r.returncode, r.stdout.strip()) == (0, "[]"), r.stderr


@pytest.mark.parametrize("port", ["-1", "65536", "abc"])
def test_impossible_port_is_a_usage_error(port, capsys):
    assert main(["ui", "--port", port]) == 1
    assert "--port" in capsys.readouterr().err


def test_taken_port_names_the_option(tmp_path):
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen()
        r = _run_ui(tmp_path, "--port", str(taken.getsockname()[1]))
    assert r.returncode == 1
    assert "belegt" in r.stderr and "--port" in r.stderr
    assert "Traceback" not in r.stderr


def test_running_instance_is_reported(tmp_path):
    data = tmp_path / "daten"
    prepare_data_dir(str(data))
    held = acquire_lock(str(data))
    try:
        r = _run_ui(tmp_path, "--data", str(data), "--port", "0")
    finally:
        held.close()
    assert r.returncode == 1
    assert "läuft schon" in r.stderr
    assert "Traceback" not in r.stderr


def test_unusable_data_dir_is_reported(tmp_path):
    (tmp_path / "datei").write_text("x")
    r = _run_ui(tmp_path, "--data", str(tmp_path / "datei"), "--port", "0")
    assert r.returncode == 1
    assert "datei" in r.stderr and "Traceback" not in r.stderr


def _get(url, host=None):
    request = urllib.request.Request(url, headers={"Host": host} if host else {})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=30) as response:
            return response.status, response.headers, response.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers, exc.read().decode()


@contextmanager
def _killed_after(proc, seconds=60):
    """A child that stays silent is killed, so that reading from it cannot hang."""
    timer = threading.Timer(seconds, proc.kill)
    timer.start()
    try:
        yield
    finally:
        timer.cancel()


def test_a_silent_child_does_not_hang_the_test():
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(600)"],
                            stdout=subprocess.PIPE, text=True)
    with _killed_after(proc, 0.2):
        assert proc.stdout.readline() == ""
    proc.communicate(timeout=30)


def test_an_empty_data_option_is_refused(tmp_path):
    r = subprocess.run(_ui_argv("--data", "", "--port", "0"), env=_env(tmp_path), cwd=tmp_path,
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == 1
    assert "--data darf nicht leer sein" in r.stderr
    assert list(tmp_path.iterdir()) == []


def test_data_and_kubectl_reach_the_django_settings(tmp_path):
    code = ("import sys\n"
            "from libscanner.cli import main\n"
            "import libscanner.ui.server as server\n"
            "def show(host, port):\n"
            "    from django.conf import settings\n"
            "    print(settings.UI_DATA_DIR)\n"
            "    print(settings.UI_KUBECTL)\n"
            "    print(settings.DATABASES['default']['NAME'])\n"
            "    raise KeyboardInterrupt\n"
            "server.make_server = show\n"
            "sys.exit(main(['ui', '--no-browser', '--data', 'daten', '--kubectl', '/x/kc']))\n")
    r = subprocess.run([sys.executable, "-c", code], env=_env(tmp_path), cwd=tmp_path,
                       capture_output=True, text=True, timeout=60)
    data = os.path.join(os.path.realpath(str(tmp_path)), "daten")
    assert r.returncode == 0, r.stderr
    assert r.stdout.splitlines() == [data, "/x/kc", os.path.join(data, "ui.db")]


def test_a_broken_database_is_reported_without_traceback(tmp_path):
    data = tmp_path / "daten"
    prepare_data_dir(str(data))
    (data / "ui.db").write_bytes(b"this is no database" * 100)
    r = _run_ui(tmp_path, "--data", str(data), "--port", "0")
    assert r.returncode == 1
    assert "Datenbank" in r.stderr and "ui.db" in r.stderr
    assert "Traceback" not in r.stderr


def test_leftover_jobs_are_aborted_at_start(tmp_path):
    data = tmp_path / "daten"
    code = ("import sys\n"
            "from libscanner.cli import main\n"
            "import libscanner.ui.server as server\n"
            "def act(host, port):\n"
            "    from libscanner.ui.models import Job, Product\n"
            "    if sys.argv[1] == 'leave':\n"
            "        p = Product.objects.create(dojo_url='u', dojo_id=1, name='app')\n"
            "        Job.objects.create(product=p, kind='lauf')\n"
            "    print(Job.objects.get().status)\n"
            "    raise KeyboardInterrupt\n"
            "server.make_server = act\n"
            "sys.exit(main(['ui', '--no-browser', '--data', sys.argv[2]]))\n")
    for step, status in (("leave", "laeuft"), ("look", "abgebrochen")):
        r = subprocess.run([sys.executable, "-c", code, step, str(data)], env=_env(tmp_path),
                           capture_output=True, text=True, timeout=60)
        assert (r.returncode, r.stdout.strip()) == (0, status), r.stderr


@posix
def test_browser_is_opened_with_the_address(tmp_path):
    env = dict(_env(tmp_path), BROWSER="echo geoeffnet %s")
    proc = subprocess.Popen(
        [sys.executable, "-m", "libscanner.cli", "ui", "--port", "0"], env=env, text=True,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        with _killed_after(proc):
            first = proc.stdout.readline()
            second = proc.stdout.readline()
    finally:
        proc.kill()
        proc.communicate()
    assert second.startswith("geoeffnet http://127.0.0.1:"), second
    assert second.split()[1] in first


@posix
def test_server_serves_locally_and_stops_on_ctrl_c(tmp_path):
    proc = subprocess.Popen(
        _ui_argv("--port", "0"), env=_env(tmp_path), text=True,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))
    try:
        with _killed_after(proc):
            line = proc.stdout.readline()
        assert "http://127.0.0.1:" in line, line
        base = line[line.index("http://"):].split()[0].rstrip("/")
        status, _, page = _get(base + "/laeufe/?geheim=abc123")
        assert status == 200 and "Wähle zuerst" in page
        status, headers, css = _get(base + "/static/ui/ui.css")
        assert status == 200 and ".card" in css
        assert headers["Content-Security-Policy"] == CONTENT_SECURITY_POLICY
        assert headers["X-Content-Type-Options"] == "nosniff"
        status, headers, script = _get(base + "/static/ui/ui.js")
        assert status == 200 and "textContent" in script and "innerHTML" not in script
        assert headers["Content-Security-Policy"] == CONTENT_SECURITY_POLICY
        assert headers["X-Content-Type-Options"] == "nosniff"
        assert _get(base + "/static/ui/ui.css", host="angreifer.example")[0] == 400
        assert _get(base + "/laeufe/", host="angreifer.example")[0] == 400
        for path in ("../secret.key", "%2e%2e/secret.key", "ui/../../secret.key", "//etc/hosts",
                     "ui/%00", "gibt-es-nicht.css"):
            status, headers, body = _get(base + "/static/" + path)
            assert status == 404, path
            assert headers["Content-Security-Policy"] == CONTENT_SECURITY_POLICY
        proc.send_signal(signal.SIGINT)
        out, err = proc.communicate(timeout=30)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.communicate()
    assert proc.returncode == 0, err
    assert "GET /laeufe/ 200" in err
    assert "geheim" not in out + err and "abc123" not in out + err
    assert "development server" not in out + err and "Traceback" not in err
    data = tmp_path / ".lib-scanner"
    assert stat.S_IMODE(data.stat().st_mode) == 0o700
    for name in ("secret.key", "sperre.db", "ui.db"):
        assert stat.S_IMODE((data / name).stat().st_mode) == 0o600, name
