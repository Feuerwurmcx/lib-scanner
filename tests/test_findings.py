import io
import json
import pathlib
import urllib.request

import pytest

from libscanner.findings import (
    Finding, fetch_findings, filter_by_tags, load_findings_file, parse_component,
)

FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures"


@pytest.mark.parametrize("title,expected", [
    ("CVE-2026-100290 | TEAM2 | rpm/sles/glibc:2.38-150600.14.61.1", ("rpm", "glibc", "2.38-150600.14.61.1")),
    ("CVE-2026-119375 | TEAM2 | rpm/sles/libsqlite3-0:3.53.2-150000.3.42.1", ("rpm", "libsqlite3-0", "3.53.2-150000.3.42.1")),
    ("Sonatype-2026-010348 | TEAM1 | cargo/zstd-safe:8.0.0", ("cargo", "zstd-safe", "8.0.0")),
    ("CVE-2026-112307 | TEAM1 | pypi/sqlparse:0.6.0", ("pypi", "sqlparse", "0.6.0")),
    ("Irgendein Titel ohne Muster", (None, None, None)),
    ("X | rpm/sles/glibc:1:2.38-1", ("rpm", "glibc", "1:2.38-1")),
    ("X | RPM/sles/glibc:2.38", ("rpm", "glibc", "2.38")),
    ("X | npm/@scope/pkg:1.0.0", ("npm", "@scope/pkg", "1.0.0")),
])
def test_parse_component_from_title(title, expected):
    assert parse_component(title, None, None) == expected


def test_component_fields_win_for_name_and_version():
    assert parse_component("X | TEAM1 | pypi/sqlparse:0.6.0", "SQLParse", "0.6.1") == ("pypi", "SQLParse", "0.6.1")


def test_empty_component_fields_count_as_unset():
    assert parse_component("X | TEAM1 | pypi/sqlparse:0.6.0", "", "") == ("pypi", "sqlparse", "0.6.0")


def test_unmatched_title_with_component_fields():
    assert parse_component("Irgendwas", "foo", "1.0") == (None, "foo", "1.0")


@pytest.mark.parametrize("title,name,version,expected", [
    # the field repeats the path from the title
    ("X | T | rpm/sles/libcurl4:8.22.0-1", "rpm/sles/libcurl4", "8.22.0-1", ("rpm", "libcurl4", "8.22.0-1")),
    ("X | T | rpm/sles/libcurl4:8.22.0-1", "sles/libcurl4", "8.22.0-1", ("rpm", "libcurl4", "8.22.0-1")),
    ("X | T | pypi/django-crud-views:0.30.0", "pypi/django-crud-views", "0.30.0", ("pypi", "django-crud-views", "0.30.0")),
    ("X | T | cargo/zstd-safe:8.0.0", "CARGO/zstd-safe", "8.0.0", ("cargo", "zstd-safe", "8.0.0")),
    # no usable title: the field alone names the type
    ("Irgendwas", "rpm/sles/libcurl4", "8.22.0-1", ("rpm", "libcurl4", "8.22.0-1")),
    ("Irgendwas", "pypi/sqlparse", "0.6.0", ("pypi", "sqlparse", "0.6.0")),
    # a slash that is part of the name stays
    ("X | npm/@scope/pkg:1.0.0", "@scope/pkg", "1.0.0", ("npm", "@scope/pkg", "1.0.0")),
    ("Irgendwas", "@scope/pkg", "1.0", (None, "@scope/pkg", "1.0")),
])
def test_component_name_with_a_path_prefix(title, name, version, expected):
    assert parse_component(title, name, version) == expected


def test_export_with_path_in_component_name(tmp_path):
    path = tmp_path / "export.json"
    path.write_text(json.dumps([{
        "id": 1, "title": "CVE-1 | T | rpm/sles/glibc:2.38-1", "severity": "High",
        "component_name": "rpm/sles/glibc", "component_version": "2.38-1"}]))
    f = load_findings_file(str(path))[0]
    assert (f.type, f.name, f.version) == ("rpm", "glibc", "2.38-1")


def test_load_export_file():
    fs = load_findings_file(str(FIXTURES / "findings-export.json"))
    f = fs[0]
    assert (f.id, f.severity, f.vuln_id, f.epss, f.tags) == ("101", "Low", "CVE-2026-100290", 0.0034, ("preprod",))
    assert (f.type, f.name, f.version) == ("rpm", "glibc", "2.38-150600.14.61.1")
    assert [x.id for x in fs] == ["101", "201", "301"]
    assert fs[2].epss == 0.12


def _write(tmp_path, data):
    p = tmp_path / "f.json"
    p.write_text(data if isinstance(data, str) else json.dumps(data))
    return str(p)


def test_load_accepts_bare_list(tmp_path):
    p = _write(tmp_path, [{"id": 1, "title": "T | FK | pypi/a:1", "severity": "High"}])
    fs = load_findings_file(p)
    assert len(fs) == 1 and fs[0].id == "1" and fs[0].name == "a"


def test_missing_optional_fields_do_not_raise(tmp_path):
    p = _write(tmp_path, {"results": [{"id": 7, "title": "nix", "severity": "Info"}]})
    f = load_findings_file(p)[0]
    assert f.epss is None and f.tags == () and f.vuln_id == ""
    assert (f.type, f.name, f.version) == (None, None, None)


def test_non_numeric_epss_is_none(tmp_path):
    p = _write(tmp_path, [{"id": 1, "title": "t", "severity": "Low", "epss_score": "abc"}])
    assert load_findings_file(p)[0].epss is None


@pytest.mark.parametrize("content", ["{not json", '"string"', '{"foo": 1}', "42"])
def test_invalid_file_raises_with_path(tmp_path, content):
    p = _write(tmp_path, content)
    with pytest.raises(ValueError) as e:
        load_findings_file(p)
    assert p in str(e.value)


@pytest.mark.parametrize("item", [{"title": "t", "severity": "Low"}, {"id": 1, "severity": "Low"}, "x"])
def test_finding_without_id_or_title_raises(tmp_path, item):
    p = _write(tmp_path, [item])
    with pytest.raises(ValueError):
        load_findings_file(p)


class FakeResponse:
    def __init__(self, payload):
        self._b = json.dumps(payload).encode()
        self.closed = False

    def read(self):
        return self._b

    def close(self):
        self.closed = True


def _item(i):
    return {"id": i, "title": "T | FK | pypi/a:1", "severity": "Low"}


def test_fetch_follows_pagination_and_sends_token():
    seen = []
    pages = {
        "https://dd.example.test/api/v2/findings/?active=true&test__engagement__product=5&limit=200":
            {"next": "https://dd.example.test/api/v2/findings/?offset=200", "results": [_item(1)]},
        "https://dd.example.test/api/v2/findings/?offset=200": {"next": None, "results": [_item(2)]},
    }

    def opener(request, timeout):
        assert isinstance(request, urllib.request.Request)
        assert timeout == 60
        seen.append(request)
        return FakeResponse(pages[request.full_url])

    fs = fetch_findings("https://dd.example.test/", "SECRET", 5, opener)
    assert [f.id for f in fs] == ["1", "2"]
    assert len(seen) == 2
    for r in seen:
        assert r.get_header("Authorization") == "Token SECRET"
        assert "Authorization" not in r.headers  # not copied by urllib on redirect


def test_fetch_refuses_foreign_host_without_requesting():
    calls = []

    def opener(request, timeout):
        calls.append(request.full_url)
        return FakeResponse({"next": "https://evil.example.test/x", "results": [_item(1)]})

    with pytest.raises(ValueError) as e:
        fetch_findings("https://dd.example.test", "SECRET", 5, opener)
    assert len(calls) == 1
    assert "SECRET" not in str(e.value)


def test_fetch_keeps_base_scheme_and_host_when_next_changes_scheme():
    # a DefectDojo behind a TLS proxy announces "next" with http://
    urls = []

    def opener(request, timeout):
        urls.append(request.full_url)
        if len(urls) == 1:
            return FakeResponse({"next": "http://DD.example.test:8080/api/v2/findings/?offset=200",
                                 "results": [_item(1)]})
        return FakeResponse({"next": None, "results": [_item(2)]})

    fs = fetch_findings("https://dd.example.test", "SECRET", 5, opener)
    assert [f.id for f in fs] == ["1", "2"]
    assert urls[1] == "https://dd.example.test/api/v2/findings/?offset=200"


def test_fetch_relative_next_uses_base_host():
    urls = []

    def opener(request, timeout):
        urls.append(request.full_url)
        nxt = "/api/v2/findings/?offset=200" if len(urls) == 1 else None
        return FakeResponse({"next": nxt, "results": [_item(len(urls))]})

    assert len(fetch_findings("https://dd.example.test", "SECRET", 5, opener)) == 2
    assert urls[1] == "https://dd.example.test/api/v2/findings/?offset=200"


def test_fetch_detects_next_loop():
    def opener(request, timeout):
        return FakeResponse({"next": "https://dd.example.test/loop", "results": [_item(1)]})

    with pytest.raises(ValueError) as e:
        fetch_findings("https://dd.example.test", "SECRET", 5, opener)
    assert "SECRET" not in str(e.value)


def test_fetch_invalid_json_raises_without_token():
    class Bad:
        def read(self):
            return b"<html>"

    with pytest.raises(ValueError) as e:
        fetch_findings("https://dd.example.test", "SECRET", 5, lambda r, timeout: Bad())
    assert "SECRET" not in str(e.value)


FINDINGS = [
    Finding("101", "t", "Low", "", None, ("preprod",), None, None, None),
    Finding("201", "t", "High", "", None, ("prod", "beispiel-modul"), None, None, None),
    Finding("301", "t", "Medium", "", None, ("prod",), None, None, None),
]


def test_filter_by_tags_requires_all():
    kept, dropped = filter_by_tags(FINDINGS, ["prod", "beispiel-modul"])
    assert [f.id for f in kept] == ["201"] and dropped == 2


def test_filter_without_tags_keeps_all():
    kept, dropped = filter_by_tags(FINDINGS, [])
    assert kept == FINDINGS and dropped == 0
