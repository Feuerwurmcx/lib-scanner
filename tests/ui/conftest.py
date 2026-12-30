"""The web interface is an optional extra: without Django there is nothing to test here."""
import importlib.util

if importlib.util.find_spec("django") is None:
    collect_ignore_glob = ["test_*.py"]
