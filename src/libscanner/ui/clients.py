"""The only places where the access to DefectDojo and the cluster is built.

Call these as ``clients.dojo_client(...)``, so that tests can replace them.
"""
import os
import subprocess
from typing import Callable

from django.conf import settings

from libscanner.ui.cluster import ClusterReader
from libscanner.ui.dojo import DojoClient, DojoError

_TOKEN = "DEFECTDOJO_TOKEN"


def token_is_set() -> bool:
    return bool(os.environ.get(_TOKEN, "").strip())


def dojo_client(base_url: str, timeout: int = 60) -> DojoClient:
    """A client with the token of this moment; it is never stored."""
    if not token_is_set():
        raise DojoError("Die Umgebungsvariable %s ist nicht gesetzt." % _TOKEN)
    return DojoClient(base_url, os.environ[_TOKEN], timeout)


def cluster_reader() -> ClusterReader:
    return ClusterReader(settings.UI_KUBECTL)


def kubectl_runner() -> Callable:
    """What ``collect`` runs kubectl with."""
    return subprocess.run


def contains_token(text: str) -> bool:
    return token_is_set() and os.environ[_TOKEN].strip() in text


def scrub(text: str) -> str:
    """Text from outside, fit for the database, a page or the terminal.

    The token is taken out (DefectDojo may echo it), and so is what cannot be
    written as UTF-8.
    """
    text = text.encode("utf-8", "replace").decode("utf-8")
    token = os.environ.get(_TOKEN, "").strip()
    return text.replace(token, "***") if token else text
