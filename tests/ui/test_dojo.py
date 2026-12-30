import http.client
import http.client
import socket
import time
import traceback

import pytest

from libscanner.ui import dojo
from libscanner.ui.dojo import REASONS, DojoClient, DojoError
from ui.fake_dojo import FakeDojo, fake_finding

TOKEN = "s3cr3t-t0ken-value"
NOTE = "Geprüft in allen Umgebungen.\nStand: heute."


@pytest.fixture(autouse=True)
def no_proxy(monkeypatch):
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")


@pytest.fixture
def fake():
    with FakeDojo(findings=[fake_finding(7)], token=TOKEN) as server:
        yield server


def client(server, timeout=5):
    return DojoClient(server.url, TOKEN, timeout=timeout)


def posts(server):
    return [r for r in server.requests if r.startswith("POST")]


# --- reading -----------------------------------------------------------------

def test_products_all_pages_sorted_by_name():
    products = [(3, "gamma"), (1, "Beta"), (2, "alpha")]
    with FakeDojo(products=products, token=TOKEN, page_size=2) as server:
        assert client(server).products() == [(2, "alpha"), (1, "Beta"), (3, "gamma")]
        assert len(server.requests) == 2


@pytest.mark.parametrize("suffix", ["", "/"])
def test_base_url_with_path_and_optional_slash(suffix):
    with FakeDojo(findings=[fake_finding(7)], token=TOKEN, prefix="/dojo",
                  page_size=1) as server:
        api = DojoClient(server.url + suffix, TOKEN)
        assert api.products() == [(1, "app")]
        assert api.finding("7").active is True
        assert api.close("7", "Behoben", NOTE).ok is True


def test_active_findings_all_pages_of_one_product():
    findings = [fake_finding(1), fake_finding(2), fake_finding(3, product=2),
                fake_finding(4, active=False)]
    with FakeDojo(findings=findings, token=TOKEN, page_size=1) as server:
        found = client(server).active_findings(1)
    assert [f.id for f in found] == ["1", "2"]
    assert (found[0].type, found[0].name, found[0].version) == ("pypi", "sqlparse", "0.5.3")


def test_finding(fake):
    fake.findings[7]["tags"] = ["prod"]
    fake.findings[7]["false_p"] = True
    got = client(fake).finding("7")
    assert (got.active, got.false_p, got.out_of_scope) == (True, True, False)
    assert (got.finding.id, got.finding.tags) == ("7", ("prod",))


@pytest.mark.parametrize("kind", ["products", "findings"])
def test_next_page_on_other_host_is_refused(kind):
    data = {"products": [(1, "a"), (2, "b")],
            "findings": [fake_finding(1), fake_finding(2)]}
    with FakeDojo(token=TOKEN, page_size=1, **data) as other, \
            FakeDojo(token=TOKEN, page_size=1, **data) as server:
        # a host that really answers, under another name than the configured one
        server.next_base = other.url.replace("127.0.0.1", "localhost")
        api = client(server)
        with pytest.raises(DojoError) as error:
            api.products() if kind == "products" else api.active_findings(1)
        assert "anderen Host" in str(error.value)
        assert other.requests == []
        assert len(server.requests) == 1


@pytest.mark.parametrize("kind", ["products", "findings", "finding"])
def test_redirect_on_reading_is_an_error_and_not_followed(fake, kind):
    fake.redirect = {kind}
    api = client(fake)
    calls = {"products": api.products, "findings": lambda: api.active_findings(1),
             "finding": lambda: api.finding("7")}
    with pytest.raises(DojoError) as error:
        calls[kind]()
    assert "umgeleitet" in str(error.value)
    assert "/login" in str(error.value)
    assert "session" not in str(error.value)
    assert not any("/login" in r for r in fake.requests)


@pytest.mark.parametrize("kind,raw", [
    ("products", b"<html>"),
    ("products", b"[]"),
    ("products", b'{"next": null, "results": [{"id": 1}]}'),
    ("products", b'{"next": null, "results": [{"id": "1", "name": "a"}]}'),
    ("products", b'{"next": 5, "results": []}'),
    ("findings", b"<html>"),
    ("findings", b'{"next": null, "results": [{"id": 1}]}'),
    ("findings", b'{"next": null, "results": [{"id": 1, "title": "t", "tags": 5}]}'),
    ("finding", b"<html>"),
    ("finding", b'{"id": 7, "title": "t"}'),
    ("finding", b'{"id": 7, "title": "t", "active": "false", "false_p": false, "out_of_scope": false}'),
    ("finding", b'{"id": 8, "title": "t", "active": false, "false_p": false, "out_of_scope": false}'),
])
def test_unexpected_answers(fake, kind, raw):
    fake.raw[kind] = raw
    api = client(fake)
    calls = {"products": api.products, "findings": lambda: api.active_findings(1),
             "finding": lambda: api.finding("7")}
    with pytest.raises(DojoError):
        calls[kind]()


@pytest.mark.parametrize("kind", ["products", "findings", "finding"])
def test_too_large_answer_is_refused(fake, monkeypatch, kind):
    monkeypatch.setattr(dojo, "_MAX_BODY", 10)
    api = client(fake)
    calls = {"products": api.products, "findings": lambda: api.active_findings(1),
             "finding": lambda: api.finding("7")}
    with pytest.raises(DojoError) as error:
        calls[kind]()
    assert "zu groß" in str(error.value)


@pytest.mark.parametrize("finding_id", ["", "7/", "7/close", "../7", "7?x=1", "-7", " 7", "7\n", "²", 7])
def test_finding_id_must_be_digits(fake, finding_id):
    api = client(fake)
    with pytest.raises(DojoError):
        api.finding(finding_id)
    with pytest.raises(DojoError):
        api.close(finding_id, "Behoben", NOTE)
    assert fake.requests == []


@pytest.mark.parametrize("url", ["", "dojo.example", "file:///etc/passwd",
                                 "https://user:pw@dojo.example", "https://dojo.example/?a=1",
                                 "https://[dojo.example"])
def test_unusable_base_url(url):
    with pytest.raises(DojoError):
        DojoClient(url, TOKEN)


# --- closing -----------------------------------------------------------------

@pytest.mark.parametrize("reason,false_p,out_of_scope", [
    ("Behoben", False, False),
    ("False Positive", True, False),
    ("Out of Scope", False, True),
])
def test_close_sends_reason(fake, reason, false_p, out_of_scope):
    result = client(fake).close("7", reason, NOTE)
    assert result.ok is True, result.message
    assert reason in result.message
    assert fake.closes == [{"is_mitigated": True, "false_p": false_p,
                            "out_of_scope": out_of_scope, "note": NOTE}]
    assert fake.notes == {7: [NOTE]}
    assert fake.requests == ["POST /api/v2/findings/7/close/", "GET /api/v2/findings/7/"]


def test_reasons_are_verbatim():
    assert REASONS == ("Behoben", "False Positive", "Out of Scope")


def test_unknown_reason(fake):
    with pytest.raises(DojoError):
        client(fake).close("7", "Erledigt", NOTE)
    assert fake.requests == []


def test_close_is_confirmed_by_reading_back(fake):
    fake.close_ignored = True
    result = client(fake).close("7", "Behoben", NOTE)
    assert result.ok is False
    assert "noch aktiv" in result.message


@pytest.mark.parametrize("reason", ["False Positive", "Out of Scope"])
def test_finding_with_wrong_reason_flag(fake, reason):
    fake.flags_ignored = True
    result = client(fake).close("7", reason, NOTE)
    assert result.ok is False
    assert reason in result.message


def test_redirect_to_login_page_is_not_success(fake):
    fake.redirect = {"close"}
    result = client(fake).close("7", "Behoben", NOTE)
    assert result.ok is False
    assert "umgeleitet" in result.message and "noch aktiv" in result.message
    assert not any("/login" in r for r in fake.requests)
    assert len(posts(fake)) == 1


def test_everything_redirected_is_unclear(fake):
    fake.redirect = {"close", "finding"}
    result = client(fake).close("7", "Behoben", NOTE)
    assert result.ok is False and result.unclear is True
    assert "unklar" in result.message and "umgeleitet" in result.message
    assert not any("/login" in r for r in fake.requests)


def test_timeout_after_close_counts_as_closed(fake):
    fake.stall = "after"
    result = client(fake, timeout=0.3).close("7", "Behoben", NOTE)
    assert result.ok is True, result.message
    assert fake.notes == {7: [NOTE]}
    assert len(posts(fake)) == 1


def test_timeout_before_close_is_not_success(fake):
    fake.stall = "before"
    result = client(fake, timeout=0.3).close("7", "Behoben", NOTE)
    assert (result.ok, result.unclear) == (False, True)
    assert "noch aktiv" in result.message and "nicht rechtzeitig" in result.message
    assert fake.notes == {}
    assert len(posts(fake)) == 1


def test_timeout_and_no_answer_afterwards(fake):
    fake.stall = "after"
    fake.status_after_close = 500
    result = client(fake, timeout=0.3).close("7", "Behoben", NOTE)
    assert (result.ok, result.unclear, result.token_refused) == (False, True, False)
    assert "unklar" in result.message
    assert len(posts(fake)) == 1


@pytest.mark.parametrize("refused,unclear", [(("close", "finding"), False), (("finding",), True)])
def test_a_refused_token_is_told_apart(fake, refused, unclear):
    fake.status = {kind: 401 for kind in refused}
    api = client(fake)
    result = api.close("7", "Behoben", NOTE)
    assert (result.ok, result.unclear, result.token_refused) == (False, unclear, True)
    with pytest.raises(DojoError) as error:
        api.finding("7")
    assert error.value.status == 401


@pytest.mark.parametrize("status", [400, 403])
def test_a_refused_request_is_neither_unclear_nor_about_the_token(fake, status):
    fake.status["close"] = status
    result = client(fake).close("7", "Behoben", NOTE)
    assert (result.ok, result.unclear, result.token_refused) == (False, False, False)


MAY_STILL_HAPPEN = (
    " Der Kommentar kann trotzdem schon gespeichert sein und das Schließen noch "
    "wirksam werden. Sieh in DefectDojo nach, bevor du es erneut versuchst.")


@pytest.mark.parametrize("status", [500, 502, 504])
def test_server_error_on_close_is_read_back(fake, status):
    fake.status["close"] = status
    result = client(fake).close("7", "Behoben", NOTE)
    assert (result.ok, result.unclear) == (False, True)
    assert result.message == (
        "Stand unklar: Das Finding ist noch aktiv. Beim Senden: DefectDojo "
        "antwortet mit HTTP %d." % status) + MAY_STILL_HAPPEN
    assert fake.requests == ["POST /api/v2/findings/7/close/", "GET /api/v2/findings/7/"]


def test_success_answer_but_still_active_warns(fake):
    fake.close_ignored = True
    result = client(fake).close("7", "Behoben", NOTE)
    assert result.unclear is True
    assert result.message == (
        "Stand unklar: Das Finding ist noch aktiv." + MAY_STILL_HAPPEN)


def test_redirect_does_not_suggest_a_stored_comment(fake):
    fake.redirect = {"close"}
    result = client(fake).close("7", "Behoben", NOTE)
    assert "Kommentar" not in result.message and result.unclear is False


def test_close_that_trickles_is_given_up(fake):
    fake.trickle = {"close"}  # about 12 s for the whole answer
    started = time.monotonic()
    result = client(fake, timeout=0.5).close("7", "Behoben", NOTE)
    assert time.monotonic() - started < 3
    assert result.ok is True, result.message
    assert "nicht rechtzeitig" in result.message
    assert len(posts(fake)) == 1


@pytest.mark.parametrize("kind", ["products", "findings", "finding"])
@pytest.mark.parametrize("status", [None, 400])
def test_trickled_answer_is_given_up(fake, kind, status):
    fake.trickle = {kind}
    if status:
        fake.status[kind] = status
        fake.error_body = "x" * 200
    api = client(fake, timeout=0.3)
    calls = {"products": api.products, "findings": lambda: api.active_findings(1),
             "finding": lambda: api.finding("7")}
    started = time.monotonic()
    with pytest.raises(DojoError):
        calls[kind]()
    assert time.monotonic() - started < 2


@pytest.mark.parametrize("wire", [
    b"",
    b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{",
    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n64\r\n{",
], ids=["no-answer", "short-body", "short-chunk"])
def test_broken_connection_is_not_called_no_connection(fake, wire):
    fake.wire["products"] = wire
    with pytest.raises(DojoError) as error:
        client(fake).products()
    assert "Die Verbindung zu DefectDojo ist abgebrochen" in str(error.value)
    assert "Keine Verbindung" not in str(error.value)


@pytest.mark.parametrize("wire", [
    "garbage %s\r\n\r\n" % TOKEN,
    "HTTP/1.1 302 Found\r\nLocation: /login/%s/x\r\nContent-Length: 0\r\n\r\n" % TOKEN,
], ids=["status-line", "location-path"])
def test_token_echoed_on_the_wire_is_scrubbed(fake, wire):
    fake.wire["products"] = wire.encode()
    with pytest.raises(DojoError) as error:
        client(fake).products()
    assert "***" in str(error.value)
    _assert_clean(error.value)


def test_forbidden(fake):
    fake.status["close"] = 403
    result = client(fake).close("7", "Behoben", NOTE)
    assert result.ok is False
    assert "Schreibrecht" in result.message and "Token" in result.message
    assert fake.requests == ["POST /api/v2/findings/7/close/"]


def test_unauthorized(fake):
    fake.status["products"] = 401
    with pytest.raises(DojoError) as error:
        client(fake).products()
    assert "Token" in str(error.value)


def test_bad_request_shows_trimmed_text_and_is_not_read_back(fake):
    fake.status["close"] = 400
    fake.error_body = '{"note": ["zu lang"]} ' + "x" * 1000
    result = client(fake).close("7", "Behoben", NOTE)
    assert result.ok is False
    assert "zu lang" in result.message
    assert len(result.message) < 450
    assert fake.requests == ["POST /api/v2/findings/7/close/"]


def test_missing_endpoint(fake):
    fake.status["close"] = 404
    result = client(fake).close("7", "Behoben", NOTE)
    assert result.ok is False
    assert result.message == (
        "Diese DefectDojo-Version bietet das Schließen über die Schnittstelle nicht an.")


def test_close_of_a_finding_that_is_gone(fake):
    result = client(fake).close("99", "Behoben", NOTE)
    assert result.ok is False
    assert "gibt es nicht mehr" in result.message


def test_404_and_finding_cannot_be_checked(fake):
    fake.status["close"] = 404
    fake.status["finding"] = 500
    result = client(fake).close("7", "Behoben", NOTE)
    assert result.ok is False
    assert "404" in result.message and "500" in result.message
    assert "gibt es nicht mehr" not in result.message


def test_no_server():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    api = DojoClient("http://127.0.0.1:%d" % port, TOKEN, timeout=2)
    with pytest.raises(DojoError) as error:
        api.products()
    assert "Keine Verbindung" in str(error.value)
    # nothing was sent, so there is nothing to be unclear about
    result = api.close("7", "Behoben", NOTE)
    assert (result.ok, result.unclear) == (False, False)
    assert result.message.startswith("Nicht geschlossen. Keine Verbindung")


def test_a_connection_that_breaks_while_sending_is_not_called_no_connection(fake, monkeypatch):
    def broken(connection, data):
        if connection.sock is None:
            connection.connect()
        raise BrokenPipeError("Broken pipe")

    monkeypatch.setattr(http.client.HTTPConnection, "send", broken)
    with pytest.raises(DojoError) as error:
        client(fake).products()
    assert str(error.value) == "Die Verbindung zu DefectDojo ist abgebrochen: Broken pipe."


@pytest.mark.parametrize("wire", [b"", b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{"])
def test_a_connection_lost_after_sending_is_unclear(fake, wire):
    fake.wire["close"] = wire
    result = client(fake).close("7", "Behoben", NOTE)
    assert (result.ok, result.unclear) == (False, True)
    assert "noch aktiv" in result.message and "abgebrochen" in result.message


def test_a_failure_while_sending_is_unclear(fake, monkeypatch):
    """urllib reports it like a failed connection, but something may have arrived."""
    real = http.client.HTTPConnection.send

    def broken(self, data):
        if self.sock is None:
            self.connect()
        if data.startswith(b"POST"):
            raise BrokenPipeError("weg")
        return real(self, data)

    monkeypatch.setattr(http.client.HTTPConnection, "send", broken)
    result = client(fake).close("7", "Behoben", NOTE)
    assert (result.ok, result.unclear) == (False, True)


# --- the token ---------------------------------------------------------------

def _assert_clean(error):
    texts = [str(error), repr(error), "".join(traceback.format_exception(error))]
    assert error.__cause__ is None and error.__context__ is None
    for text in texts:
        assert TOKEN not in text


def _set(**switches):
    def apply(server):
        for name, value in switches.items():
            setattr(server, name, value)
    return apply


KINDS = ("products", "findings", "finding", "close")


@pytest.mark.parametrize("switches", [
    _set(status=dict.fromkeys(KINDS, 400), error_body="bad token " + TOKEN),
    _set(status=dict.fromkeys(KINDS, 400), error_body="x" * 290 + TOKEN),
    _set(status=dict.fromkeys(KINDS, 401)),
    _set(status=dict.fromkeys(KINDS, 403)),
    _set(status=dict.fromkeys(KINDS, 500), error_body=TOKEN),
    _set(redirect=set(KINDS)),
    _set(raw=dict.fromkeys(KINDS, TOKEN.encode())),
    _set(token="another"),
])
def test_token_never_in_errors(fake, switches):
    switches(fake)
    api = client(fake)
    assert TOKEN not in repr(api)
    for call in (api.products, lambda: api.active_findings(1), lambda: api.finding("7")):
        with pytest.raises(DojoError) as error:
            call()
        _assert_clean(error.value)
    result = api.close("7", "Behoben", NOTE)
    assert TOKEN not in result.message and TOKEN[:8] not in result.message
    assert TOKEN not in repr(result)


@pytest.mark.parametrize("token", ["", "  ", TOKEN + "\nx", TOKEN + " x", TOKEN + "€"])
def test_unusable_token_is_refused_without_showing_it(token):
    with pytest.raises(DojoError) as error:
        DojoClient("https://dojo.example", token)
    _assert_clean(error.value)


def test_surrounding_whitespace_of_the_token_is_ignored(fake):
    assert DojoClient(fake.url, " %s\n" % TOKEN).products() == [(1, "app")]
