"""The command ``lib-scanner ui``: data directory, lock, server, browser.

Only the standard library is imported at module level. The command line imports
this module on every supported Python, also without the extra ``ui``.
"""
import errno
import os
import secrets
import sqlite3
import sys
import tempfile
import threading
import webbrowser

HOST = "127.0.0.1"
INSTALL_HINT = "pip install 'lib-scanner[ui]'"


class AlreadyRunning(Exception):
    """Another process holds the lock of this data directory."""


def _err(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


def prepare_data_dir(path: str) -> None:
    """Create the data directory, close it to others and keep a secret key in it."""
    os.makedirs(path, mode=0o700, exist_ok=True)
    os.chmod(path, 0o700)
    key = os.path.join(path, "secret.key")
    if os.path.exists(key) and os.path.getsize(key) > 0:
        os.chmod(key, 0o600)
        return
    # written aside and renamed, so that no half-written key is ever read
    handle, temporary = tempfile.mkstemp(dir=path, prefix=".secret-")  # mode 0600
    with os.fdopen(handle, "w", encoding="ascii") as stream:
        stream.write(secrets.token_urlsafe(50))
    os.replace(temporary, key)


def acquire_lock(data_dir: str) -> sqlite3.Connection:
    """Hold an exclusive lock until the connection is closed or the process ends."""
    lock = sqlite3.connect(os.path.join(data_dir, "sperre.db"), timeout=0, isolation_level=None)
    try:
        lock.execute("BEGIN EXCLUSIVE")
    except sqlite3.OperationalError as exc:
        lock.close()
        if "locked" in str(exc):
            raise AlreadyRunning(data_dir)
        raise
    except sqlite3.Error:
        lock.close()
        raise
    return lock


def requirements_problem() -> str:
    """Why the interface cannot run with this Python; "" if it can."""
    if sys.version_info < (3, 10):
        return "Die Oberfläche braucht Python 3.10 oder neuer und: %s" % INSTALL_HINT
    try:
        import django  # noqa: F401
        import packaging  # noqa: F401
    except ImportError:
        return "Für die Oberfläche fehlen Pakete. Installiere sie mit: %s" % INSTALL_HINT
    return ""


def port_problem(port: int, error: OSError) -> str:
    """What to say if the server cannot listen on the port."""
    if error.errno == errno.EADDRINUSE:
        return "Port %d ist schon belegt. Wähle mit --port einen anderen." % port
    return ("Port %d lässt sich nicht öffnen (%s). Wähle mit --port einen anderen."
            % (port, error.strerror or error))


def run_ui(data_dir: str, port: int, open_browser: bool, kubectl: str) -> int:
    """Serve the web interface until Ctrl+C. Returns the exit code."""
    problem = requirements_problem()
    if problem:
        _err(problem)
        return 1

    if not data_dir.strip():  # abspath would turn it into the current directory
        _err("--data darf nicht leer sein. Gib ein Verzeichnis an oder lass die Option weg.")
        return 1
    os.umask(0o077)
    data_dir = os.path.abspath(os.path.expanduser(data_dir))
    try:
        prepare_data_dir(data_dir)
        lock = acquire_lock(data_dir)
    except AlreadyRunning:
        _err("lib-scanner ui läuft schon mit dem Datenverzeichnis %s. Beende die andere "
             "Instanz oder gib mit --data ein anderes Verzeichnis an." % data_dir)
        return 1
    except (OSError, sqlite3.Error) as exc:
        _err("Das Datenverzeichnis %s lässt sich nicht verwenden: %s" % (data_dir, exc))
        return 1
    try:
        return _serve(data_dir, port, open_browser, kubectl)
    except KeyboardInterrupt:
        return 0
    finally:
        lock.close()


def _serve(data_dir: str, port: int, open_browser: bool, kubectl: str) -> int:
    os.environ["LIB_SCANNER_UI_DATA"] = data_dir
    os.environ["LIB_SCANNER_UI_KUBECTL"] = kubectl
    os.environ["DJANGO_SETTINGS_MODULE"] = "libscanner.ui.settings"

    import django
    from django.core.management import call_command

    django.setup()

    from django.db import Error as DatabaseError

    from libscanner.ui import jobs
    from libscanner.ui.server import make_server

    try:
        call_command("migrate", verbosity=0, interactive=False)
        jobs.abort_leftovers()
    except (DatabaseError, sqlite3.Error) as exc:
        _err("Die Datenbank %s lässt sich nicht verwenden: %s"
             % (os.path.join(data_dir, "ui.db"), exc))
        return 1

    try:
        server = make_server(HOST, port)
    except OSError as exc:
        _err(port_problem(port, exc))
        return 1
    url = "http://%s:%d/" % (HOST, server.server_port)
    try:
        print("lib-scanner läuft auf %s (beenden mit Strg+C)" % url, flush=True)
        if open_browser:
            # in a thread: a text browser would block until it is closed
            threading.Thread(target=webbrowser.open, args=(url,), daemon=True).start()
        server.serve_forever()
    finally:
        server.server_close()
    return 0
