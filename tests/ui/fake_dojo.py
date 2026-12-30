"""A small DefectDojo on 127.0.0.1 for tests and the demo program."""
import json
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

_PRIVATE = ("product",)  # kept with a finding, not part of the API answer


def fake_finding(finding_id, title="CVE-2026-0001 | app | pypi/sqlparse:0.5.3",
                 product=1, **fields):
    """A finding as the API returns it (plus ``product``, used for filtering)."""
    finding = {
        "id": finding_id, "title": title, "severity": "High", "product": product,
        "vulnerability_ids": [{"vulnerability_id": title.split(" ")[0]}],
        "tags": [], "component_name": None, "component_version": None,
        "epss_score": None, "active": True, "false_p": False,
        "out_of_scope": False, "is_mitigated": False,
    }
    finding.update(fields)
    return finding


class FakeDojo:
    """Products, findings and closing over real HTTP; use as a context manager.

    ``products`` is a list of ``(id, name)``, ``findings`` a list of dicts from
    :func:`fake_finding`. Every API request needs ``Authorization: Token
    <token>`` (else 401). ``url`` is the base address, including ``prefix``.

    What happened: ``notes`` (finding id to list of notes), ``closes`` (the
    JSON bodies of the close requests), ``requests`` (``"GET /path?query"``)
    and ``findings`` (id to current state).

    Failure switches, plain attributes that may be changed at any time. A
    "kind" is ``products``, ``findings`` (list), ``finding`` (one) or ``close``.

    * ``status[kind] = 403``: answer with this status and ``error_body``,
      without doing anything.
    * ``redirect``: set of kinds answered with 302 to ``/login``, a page that
      answers 200 without a token (as a sign-on proxy would).
    * ``raw[kind] = b"..."``: answer 200 with these bytes.
    * ``stall = "before"`` / ``"after"``: a close request gets no answer until
      the fake is stopped; the finding stays open / is closed with its note.
    * ``status_after_close = 500``: every ``finding`` request that follows a
      close request fails with this status.
    * ``close_ignored``: close answers 200 and changes nothing.
    * ``flags_ignored``: close deactivates but sets neither ``false_p`` nor
      ``out_of_scope``.
    * ``next_base = "http://other.example"``: ``next`` links point there.
    * ``wire[kind] = b"..."``: these bytes, as they are, are the whole HTTP
      answer (status line included); then the connection is closed.
    * ``trickle``: set of kinds whose body is sent one byte every 0.1 s. A
      close request takes effect first.
    * ``before``: called as ``before(kind, finding id or None)`` in the thread
      of the request, before anything above is looked at; may change it all.
    """

    def __init__(self, products=((1, "app"),), findings=(), token="test-token",
                 page_size=200, prefix=""):
        self.products = list(products)
        self.findings = {f["id"]: dict(f) for f in findings}
        self.token = token
        self.page_size = page_size
        self.prefix = prefix
        self.notes = {}
        self.closes = []
        self.requests = []
        self.status = {}
        self.redirect = set()
        self.raw = {}
        self.wire = {}
        self.trickle = set()
        self.error_body = '{"detail": "fake error"}'
        self.stall = None
        self.status_after_close = None
        self.close_ignored = False
        self.flags_ignored = False
        self.next_base = None
        self.before = None
        self.url = ""
        self._released = threading.Event()
        self._server = None

    def __enter__(self):
        self._released.clear()
        self._server = _Server(("127.0.0.1", 0), _Handler)
        self._server.fake = self
        self.url = "http://127.0.0.1:%d%s" % (self._server.server_port, self.prefix)
        threading.Thread(target=self._server.serve_forever, args=(0.02,),
                         daemon=True).start()
        return self

    def __exit__(self, *exc_info):
        self._released.set()
        self._server.shutdown()
        self._server.server_close()

    def close_finding(self, finding_id, body):
        finding = self.findings[finding_id]
        finding.update(active=False, is_mitigated=bool(body.get("is_mitigated", True)))
        if not self.flags_ignored:
            finding.update(false_p=bool(body.get("false_p")),
                           out_of_scope=bool(body.get("out_of_scope")))
        if body.get("note"):
            self.notes.setdefault(finding_id, []).append(body["note"])


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass  # the client gave up waiting; that is what "stall" is for


class _Handler(BaseHTTPRequestHandler):
    kind = None

    def log_message(self, *args):
        pass

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def _send(self, status, body, content_type="application/json", location=None):
        if not isinstance(body, bytes):
            body = (body if isinstance(body, str) else json.dumps(body)).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if location:
            self.send_header("Location", location)
        self.end_headers()
        fake = self.server.fake
        if self.kind not in fake.trickle:
            self.wfile.write(body)
            return
        for i in range(len(body)):
            if fake._released.wait(0.1):
                return
            self.wfile.write(body[i:i + 1])
            self.wfile.flush()

    def _handle(self, method):
        fake = self.server.fake
        fake.requests.append("%s %s" % (method, self.path))
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        url = urllib.parse.urlsplit(self.path)
        if url.path == "/login":
            return self._send(200, "<html>Please sign in</html>", "text/html")
        if self.headers.get("Authorization") != "Token " + fake.token:
            return self._send(401, {"detail": "Invalid token."})
        kind, finding_id = self._route(method, url.path[len(fake.prefix):])
        self.kind = kind
        if kind is None or not url.path.startswith(fake.prefix):
            return self._send(404, {"detail": "Not found."})
        if fake.before:
            fake.before(kind, finding_id)
        if kind in fake.wire:
            self.close_connection = True
            return self.wfile.write(fake.wire[kind])
        if kind in fake.redirect:
            return self._send(302, "", location="/login?next=%s&session=abc" % url.path)
        if kind in fake.status:
            return self._send(fake.status[kind], fake.error_body)
        if kind in fake.raw:
            return self._send(200, fake.raw[kind])
        if kind == "finding" and fake.closes and fake.status_after_close:
            return self._send(fake.status_after_close, fake.error_body)

        query = dict(urllib.parse.parse_qsl(url.query))
        if kind == "products":
            items = [{"id": i, "name": name} for i, name in fake.products]
            return self._send_page(items, url.path, query)
        if kind == "findings":
            product = int(query.get("test__engagement__product", 0))
            items = [_public(f) for f in fake.findings.values()
                     if f["active"] and f["product"] == product]
            return self._send_page(items, url.path, query)
        if finding_id not in fake.findings:
            return self._send(404, {"detail": "No Finding matches the given query."})
        if kind == "finding":
            return self._send(200, _public(fake.findings[finding_id]))

        body = json.loads(data.decode("utf-8"))
        fake.closes.append(body)
        if fake.stall == "before":
            fake._released.wait()
            self.close_connection = True
            return None
        if not fake.close_ignored:
            fake.close_finding(finding_id, body)
        if fake.stall == "after":
            fake._released.wait()
            self.close_connection = True
            return None
        return self._send(200, body)

    def _send_page(self, items, path, query):
        fake = self.server.fake
        offset = int(query.get("offset", 0))
        limit = min(int(query.get("limit", fake.page_size)), fake.page_size)
        following = None
        if offset + limit < len(items):
            base = fake.next_base or "http://%s" % self.headers["Host"]
            query = dict(query, offset=offset + limit, limit=limit)
            following = "%s%s?%s" % (base, path, urllib.parse.urlencode(query))
        self._send(200, {"count": len(items), "next": following,
                         "results": items[offset:offset + limit]})

    @staticmethod
    def _route(method, path):
        parts = path.strip("/").split("/")
        if parts[:2] != ["api", "v2"]:
            return None, None
        rest = parts[2:]
        if method == "GET" and rest == ["products"]:
            return "products", None
        if method == "GET" and rest == ["findings"]:
            return "findings", None
        if len(rest) >= 2 and rest[0] == "findings" and rest[1].isdigit():
            if method == "GET" and len(rest) == 2:
                return "finding", int(rest[1])
            if method == "POST" and rest[2:] == ["close"]:
                return "close", int(rest[1])
        return None, None


def _public(finding):
    return {k: v for k, v in finding.items() if k not in _PRIVATE}
