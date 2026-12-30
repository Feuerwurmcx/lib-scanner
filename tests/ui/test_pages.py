import re

import pytest
from django.test import Client

PAGES = [("/laeufe/", "Läufe"), ("/findings/", "Findings"), ("/verlauf/", "Verlauf"),
         ("/einstellungen/", "Einstellungen")]
pytestmark = pytest.mark.django_db  # the settings page reads the database
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
    "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")


def test_start_page_redirects_to_the_runs(client):
    response = client.get("/")
    assert (response.status_code, response["Location"]) == (302, "/laeufe/")


@pytest.mark.parametrize("path,title", PAGES)
def test_every_page_links_to_all_four_and_marks_itself(client, path, title):
    response = client.get(path)
    assert response.status_code == 200
    html = response.content.decode()
    assert "<h1>%s</h1>" % title in html
    for target, _ in PAGES:
        assert 'href="%s"' % target in html
    assert html.count('aria-current="page"') == 1
    assert 'href="%s" class="on" aria-current="page">%s<' % (path, title) in html
    assert 'href="/static/ui/ui.css"' in html


def test_foreign_host_is_refused(client):
    assert client.get("/laeufe/", HTTP_HOST="angreifer.example").status_code == 400


def test_security_headers(client):
    r = client.get("/laeufe/")
    assert r["X-Frame-Options"] == "DENY"
    assert r["Content-Security-Policy"] == CSP
    assert r["X-Content-Type-Options"] == "nosniff"


def test_error_responses_carry_the_policy_too(client):
    assert client.get("/gibt-es-nicht/")["Content-Security-Policy"] == CSP
    assert client.get("/laeufe/", HTTP_HOST="angreifer.example")["Content-Security-Policy"] == CSP


def test_the_csrf_cookie_has_a_name_of_its_own():
    """Cookies are shared between the ports of a host: another Django app replaces "csrftoken"."""
    client = Client(enforce_csrf_checks=True)
    response = client.get("/einstellungen/")
    assert list(response.cookies) == ["lib_scanner_csrftoken"]

    client.cookies["csrftoken"] = "x" * 32  # of the other app
    token = re.search(r'name="csrfmiddlewaretoken" value="([^"]+)"', response.content.decode())
    response = client.post("/einstellungen/adresse/", {
        "dojo_url": "https://dojo.example", "csrfmiddlewaretoken": token.group(1)})
    assert response.status_code == 302


def test_tests_never_use_the_real_data_directory(settings):
    assert "lib-scanner-ui-test-" in str(settings.UI_DATA_DIR)
