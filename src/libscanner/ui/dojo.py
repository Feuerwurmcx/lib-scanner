"""DefectDojo API v2: list products, read findings, close them.

The only code that writes to a DefectDojo, which others work with too. So a
close request is sent once and never repeated, and only reading the finding
back decides whether it is closed. No redirect is followed, and no error text
contains the token.
"""
import http.client
import io
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import List, Optional, Tuple

# _next_url: the same "next" rule as for the findings, token to our host only.
from libscanner.findings import Finding, _next_url, fetch_findings, to_finding

REASONS = ("Behoben", "False Positive", "Out of Scope")
# The finding field that must be set besides "not active".
_REASON_FLAGS = {"False Positive": "false_p", "Out of Scope": "out_of_scope"}

_MAX_BODY = 50 * 1024 * 1024  # a wrong host must not fill the memory
_MAX_ERROR_BODY = 64 * 1024
_MAX_ERROR_TEXT = 300
_CHUNK = 64 * 1024

_NO_ENDPOINT = ("Diese DefectDojo-Version bietet das Schließen über die "
                "Schnittstelle nicht an.")


class DojoError(Exception):
    """DefectDojo could not be asked; the text is German and without the token."""

    status = None  # type: Optional[int]  # of the HTTP answer, if that is what failed
    no_answer = False  # no connection, or no answer in time: asking again costs the same


class _RequestFailed(DojoError):
    """``connected`` is False if nothing can have reached DefectDojo."""

    def __init__(self, message: str, status: Optional[int] = None,
                 connected: bool = True) -> None:
        super().__init__(message)
        self.status = status
        self.connected = connected
        self.no_answer = status in (None, 504)


@dataclass(frozen=True)
class DojoFinding:
    finding: Finding
    active: bool
    false_p: bool
    out_of_scope: bool

    def marked_as(self, reason: str) -> bool:
        """Is what a closing for ``reason`` sets besides "not active" set?"""
        flag = _REASON_FLAGS.get(reason)
        return not flag or getattr(self, flag)


@dataclass(frozen=True)
class CloseResult:
    """``unclear``: the request may have been carried out or still be, but the
    finding is active afterwards or could not be read. ``token_refused``: HTTP
    401, others would fail too."""

    ok: bool
    message: str
    unclear: bool = False
    token_refused: bool = False


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # urllib then raises the 3xx answer as an HTTPError


class _Noting:
    """Notes on the request, as ``connected``, that its connection was established.

    The URLError of urllib does not tell a failed connection from a failure while
    sending, after which DefectDojo may have received the request.
    """

    def do_open(self, http_class, req, **http_conn_args):
        def connection(host, **kwargs):
            made = http_class(host, **kwargs)
            connect = made.connect

            def noting() -> None:
                connect()
                req.connected = True

            made.connect = noting
            return made

        return super().do_open(connection, req, **http_conn_args)


class _HTTPHandler(_Noting, urllib.request.HTTPHandler):
    pass


class _HTTPSHandler(_Noting, urllib.request.HTTPSHandler):
    pass


class DojoClient:
    def __init__(self, base_url: str, token: str, timeout: int = 60) -> None:
        self._base = checked_base(base_url)
        self._token = _checked_token(token)
        self._timeout = timeout
        self._opener = urllib.request.build_opener(_NoRedirect, _HTTPHandler, _HTTPSHandler)

    def products(self) -> List[Tuple[int, str]]:
        """``(id, name)`` of every product the token sees, sorted by name."""
        url = self._base + "/api/v2/products/?limit=200"
        seen = set()
        products = []
        while url:
            if url in seen:
                raise DojoError("DefectDojo verweist beim Blättern im Kreis.")
            seen.add(url)
            data = self._get_json(url)
            try:
                for item in data["results"]:
                    if type(item["id"]) is not int or not isinstance(item["name"], str):
                        raise ValueError("unexpected product")
                    products.append((item["id"], item["name"]))
                url = _next_url(self._base, data["next"]) if data["next"] else ""
                continue
            except Exception:
                pass  # raised below, so that nothing is chained
            raise DojoError(
                "Die Produktliste von DefectDojo hat einen unerwarteten Aufbau "
                "oder verweist auf einen anderen Host.")
        return sorted(products, key=lambda p: (p[1].casefold(), p[0]))

    def active_findings(self, product_id: int) -> List[Finding]:
        try:
            return fetch_findings(self._base, self._token, product_id, self._open)
        except DojoError:
            raise
        except Exception:
            pass  # raised below, so that nothing is chained
        raise DojoError(
            "Die Findings ließen sich nicht lesen: kein gültiges JSON, ein "
            "unerwarteter Aufbau oder eine nächste Seite auf einem anderen Host.")

    def finding(self, finding_id: str) -> DojoFinding:
        _check_id(finding_id)
        data = self._get_json("%s/api/v2/findings/%s/" % (self._base, finding_id))
        try:
            flags = [data[key] for key in ("active", "false_p", "out_of_scope")]
            if (all(type(flag) is bool for flag in flags)
                    and int(data["id"]) == int(finding_id)):
                return DojoFinding(to_finding(data), *flags)
        except Exception:
            pass  # raised below, so that nothing is chained
        raise DojoError("DefectDojo hat das Finding in einem unerwarteten Aufbau geschickt.")

    def close(self, finding_id: str, reason: str, note: str) -> CloseResult:
        """Send one close request and report what the finding says afterwards."""
        _check_id(finding_id)
        if reason not in REASONS:
            raise DojoError("Unbekannter Grund: %s" % self._clean(str(reason)))
        flag = _REASON_FLAGS.get(reason)
        body = {"is_mitigated": True, "false_p": flag == "false_p",
                "out_of_scope": flag == "out_of_scope", "note": note}
        failure = None
        try:
            self._send(self._request(
                "%s/api/v2/findings/%s/close/" % (self._base, finding_id),
                json.dumps(body).encode("utf-8")))
        except _RequestFailed as exc:
            failure = exc
        if failure and (not failure.connected
                        or failure.status and 400 <= failure.status < 500):
            return CloseResult(False, self._refusal(finding_id, failure),
                               token_refused=failure.status == 401)
        return self._read_back(finding_id, reason, failure)

    def _read_back(self, finding_id: str, reason: str,
                   failure: Optional[_RequestFailed]) -> CloseResult:
        sent = " Beim Senden: %s" % failure if failure else ""
        try:
            state = self.finding(finding_id)
        except DojoError as exc:
            return CloseResult(False, (
                "Stand unklar: Ob das Finding geschlossen ist, ließ sich nicht "
                "prüfen. %s%s Sieh in DefectDojo nach, bevor du es erneut "
                "versuchst." % (exc, sent)), unclear=True, token_refused=exc.status == 401)
        if state.active:
            message = "Das Finding ist noch aktiv." + sent
            if failure and failure.status and 300 <= failure.status < 400:
                return CloseResult(False, "Nicht geschlossen: " + message)
            # DefectDojo saves the note before the finding, and a proxy may
            # give up (502, 504) while the backend is still working.
            return CloseResult(False, (
                "Stand unklar: %s Der Kommentar kann trotzdem schon gespeichert sein und "
                "das Schließen noch wirksam werden. Sieh in DefectDojo "
                "nach, bevor du es erneut versuchst." % message), unclear=True)
        if not state.marked_as(reason):
            return CloseResult(False, (
                "Das Finding ist nicht mehr aktiv, aber nicht als %s markiert. "
                "Prüfe es in DefectDojo.%s" % (reason, sent)))
        message = "Geschlossen als %s." % reason
        if failure:
            message += sent + " Prüfe in DefectDojo, ob der Kommentar dort steht."
        return CloseResult(True, message)

    def _refusal(self, finding_id: str, failure: _RequestFailed) -> str:
        """Why a close request answered with 4xx, or never sent, was not carried out."""
        if failure.status != 404:
            return "Nicht geschlossen. %s" % failure
        try:
            self.finding(finding_id)
        except _RequestFailed as exc:
            if exc.status in (403, 404):
                return ("Nicht geschlossen: Das Finding gibt es nicht mehr oder "
                        "der Token darf es nicht sehen.")
            return "Nicht geschlossen. %s Beim Nachlesen: %s" % (failure, exc)
        except DojoError as exc:
            return "Nicht geschlossen. %s Beim Nachlesen: %s" % (failure, exc)
        return _NO_ENDPOINT

    # --- transport -----------------------------------------------------------

    def _request(self, url: str, data: Optional[bytes] = None) -> urllib.request.Request:
        request = urllib.request.Request(url, data=data)
        request.add_unredirected_header("Authorization", "Token " + self._token)
        request.add_header("Accept", "application/json")
        if data is not None:
            request.add_header("Content-Type", "application/json")
        return request

    def _get_json(self, url: str) -> dict:
        body = self._send(self._request(url))
        try:
            data = json.loads(body.decode("utf-8"))
        except (ValueError, RecursionError):
            data = None
        if not isinstance(data, dict):
            raise DojoError(
                "Die Antwort von DefectDojo ist nicht das erwartete JSON. "
                "Stimmt die Adresse?")
        return data

    def _open(self, request: urllib.request.Request, timeout: float) -> io.BytesIO:
        """The opener for ``fetch_findings``: our timeout, limits and errors."""
        return io.BytesIO(self._send(request))

    def _send(self, request: urllib.request.Request) -> bytes:
        post = request.data is not None
        # The socket timeout limits one operation; a trickling answer needs this.
        deadline = time.monotonic() + self._timeout
        try:
            with self._opener.open(request, timeout=self._timeout) as response:
                body = _read(response, _MAX_BODY + 1, deadline)
            if len(body) <= _MAX_BODY:
                return body
            failure = _RequestFailed("Die Antwort von DefectDojo ist zu groß.", 200)
        except urllib.error.HTTPError as exc:
            failure = _RequestFailed(self._http_message(exc, post, deadline), exc.code)
            exc.close()
        except Exception as exc:
            connected = getattr(request, "connected", False)
            failure = _RequestFailed(self._connection_message(exc, connected),
                                     connected=connected)
        raise failure  # outside the except blocks, so that nothing is chained

    def _http_message(self, error: urllib.error.HTTPError, post: bool,
                      deadline: float) -> str:
        code = error.code
        if 300 <= code < 400:
            return (
                "DefectDojo hat%s umgeleitet (HTTP %d); der Umleitung wird nicht "
                "gefolgt. Oft ist das eine Anmeldeseite, oder die Adresse beginnt "
                "mit http statt https." % (self._target(error), code))
        if code == 403 and post:
            return ("Dem Token fehlt das Schreibrecht für dieses Finding "
                    "(HTTP 403).")
        if code in (401, 403):
            return ("DefectDojo lehnt den Token ab (HTTP %d). Prüfe DEFECTDOJO_TOKEN "
                    "und ob er Lese- und Schreibrecht hat." % code)
        if code == 400:
            try:
                text = _read(error, _MAX_ERROR_BODY, deadline).decode("utf-8", "replace")
            except Exception:
                text = ""
            # Token out first: cutting could otherwise leave a part of it.
            text = " ".join(self._clean(text).split())[:_MAX_ERROR_TEXT]
            return "DefectDojo lehnt die Anfrage ab (HTTP 400): %s" % text
        return "DefectDojo antwortet mit HTTP %d." % code

    def _target(self, error: urllib.error.HTTPError) -> str:
        """Where a redirect points, without query, fragment or user name."""
        try:
            url = urllib.parse.urlsplit(error.headers.get("Location") or "")
            host = url.netloc.rpartition("@")[2]
            target = urllib.parse.urlunsplit((url.scheme, host, url.path, "", ""))
        except ValueError:
            return ""
        return " auf %s" % self._clean(target)[:_MAX_ERROR_TEXT] if target else ""

    def _connection_message(self, error: Exception, connected: bool) -> str:
        reason = getattr(error, "reason", error)
        if isinstance(reason, TimeoutError):
            return "DefectDojo hat nicht rechtzeitig geantwortet."
        what = ("Die Verbindung zu DefectDojo ist abgebrochen" if connected
                else "Keine Verbindung zu DefectDojo")
        text = self._clean(str(reason))[:_MAX_ERROR_TEXT] or type(reason).__name__
        return "%s: %s%s" % (what, text, "" if text.endswith((".", "!", "?")) else ".")

    def _clean(self, text: str) -> str:
        return text.replace(self._token, "***")


def _read(response, limit: int, deadline: float) -> bytes:
    """Up to ``limit`` bytes, piece by piece so that ``deadline`` can be kept."""
    chunks = []
    size = 0
    while size < limit:
        if time.monotonic() > deadline:
            raise TimeoutError()
        chunk = response.read1(min(_CHUNK, limit - size))
        if not chunk:
            # read1 does not complain about a body shorter than announced
            missing = getattr(response, "length", None)
            if missing:
                raise http.client.IncompleteRead(b"", missing)
            break
        chunks.append(chunk)
        size += len(chunk)
    return b"".join(chunks)


def checked_base(base_url: str) -> str:
    """``base_url`` with scheme and host in lower case and without trailing slash;
    raises DojoError if it cannot be used."""
    try:
        url = urllib.parse.urlsplit(base_url)
        url.port  # raises for a port that is no number
        usable = (url.scheme in ("http", "https") and bool(url.hostname)
                  and "@" not in url.netloc
                  # also an empty query or fragment, which urlsplit does not report
                  and "?" not in base_url and "#" not in base_url
                  and all(33 <= ord(c) != 127 for c in base_url))
    except ValueError:
        usable = False
    if not usable:
        raise DojoError(
            "Die DefectDojo-Adresse ist unbrauchbar. Erwartet wird etwas wie "
            "https://dojo.example, ohne Anmeldedaten und ohne „?“.")
    # urlsplit already lowers the scheme; the netloc holds no user name here
    return urllib.parse.urlunsplit(url._replace(netloc=url.netloc.lower())).rstrip("/")


def _checked_token(token: str) -> str:
    # http.client quotes a header it refuses, so a bad token must not get there.
    token = token.strip()
    if not token or not all(33 <= ord(c) <= 126 for c in token):
        raise DojoError(
            "DEFECTDOJO_TOKEN ist leer oder enthält Zeichen, die in einem Token "
            "nicht vorkommen (Leerzeichen, Zeilenumbruch, Sonderzeichen).")
    return token


def _check_id(finding_id: str) -> None:
    if not isinstance(finding_id, str) or not re.fullmatch(r"[0-9]+", finding_id):
        raise DojoError("Ungültige Finding-Nummer: nur Ziffern sind erlaubt.")
