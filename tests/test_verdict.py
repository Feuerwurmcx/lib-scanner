import copy

import pytest

from libscanner.findings import Finding
from libscanner.verdict import VERDICTS, judge, normalize_name, normalize_version

INV = {
    "schema": 1,
    "os": {"id": "sles", "version_id": "15.7"},
    "complete": {"rpm": True, "pypi": True, "cargo": False},
    "packages": [
        {"type": "rpm", "name": "glibc", "version": "2.38-150600.14.61.1", "source": "rpmdb",
         "files": ["/lib64/libc.so.6", "/usr/lib/locale/de_DE.utf8/LC_CTYPE"]},
        {"type": "rpm", "name": "curl", "version": "8.0-1", "source": "rpmdb",
         "files": ["/usr/bin/curl"]},
        {"type": "rpm", "name": "leer", "version": "1-1", "source": "rpmdb", "files": []},
        {"type": "pypi", "name": "sqlparse", "version": "0.6.0", "source": "dist-info",
         "files": ["/sp/sqlparse/lexer.py"]},
        {"type": "cargo", "name": "zstd-safe", "version": "8.0.0", "source": "pathtrace",
         "files": ["/usr/local/bin/uv"]},
    ],
}


def F(type, name, version, id="1", severity="High", epss=None):
    return Finding(id=id, title="t", severity=severity, vuln_id="CVE-1", epss=epss,
                   tags=(), type=type, name=name, version=version)


def ev(path, kind):
    return {"path": path, "kind": kind, "first": "2026-11-19T10:00:00Z", "count": 1,
            "by": "/usr/bin/python3.13", "source": "app"}


def v(finding, events, inv=INV):
    return judge([finding], inv, events)[0]


def test_geladen_via_shared_lib():
    assert v(F("rpm", "glibc", "2.38-150600.14.61.1"), [ev("/lib64/libc.so.6", "open")]).verdict == "geladen"


def test_nur_gelesen_when_only_data_files():
    j = v(F("rpm", "glibc", "2.38-150600.14.61.1"),
          [ev("/usr/lib/locale/de_DE.utf8/LC_CTYPE", "open")])
    assert j.verdict == "nur_gelesen"
    assert j.evidence == ["/usr/lib/locale/de_DE.utf8/LC_CTYPE"]


def test_nie_angefasst():
    j = v(F("rpm", "curl", "8.0-1"), [])
    assert (j.verdict, j.grade, j.evidence) == ("nie_angefasst", "sicher", [])


def test_exec_counts_as_geladen():
    assert v(F("rpm", "curl", "8.0-1"), [ev("/usr/bin/curl", "exec")]).verdict == "geladen"


def test_opening_a_binary_without_exec_is_nur_gelesen():
    assert v(F("rpm", "curl", "8.0-1"), [ev("/usr/bin/curl", "open")]).verdict == "nur_gelesen"


def test_pyc_counts_for_py():
    j = v(F("pypi", "sqlparse", "0.6.0"),
          [ev("/sp/sqlparse/__pycache__/lexer.cpython-313.pyc", "open")])
    assert j.verdict == "geladen"
    assert j.evidence == ["/sp/sqlparse/lexer.py"]


def test_opt_pyc_counts_for_py():
    assert v(F("pypi", "sqlparse", "0.6.0"),
             [ev("/sp/sqlparse/__pycache__/lexer.cpython-313.opt-1.pyc", "open")]).verdict == "geladen"


def test_pyc_listed_directly_counts_as_geladen():
    inv = copy.deepcopy(INV)
    pyc = "/sp/other/__pycache__/m.cpython-313.pyc"
    inv["packages"].append({"type": "pypi", "name": "other", "version": "1", "source": "dist-info",
                            "files": [pyc]})
    assert v(F("pypi", "other", "1"), [ev(pyc, "open")], inv).verdict == "geladen"


def test_pyc_of_foreign_py_does_not_count():
    assert v(F("pypi", "sqlparse", "0.6.0"),
             [ev("/sp/elsewhere/__pycache__/lexer.cpython-313.pyc", "open")]).verdict == "nie_angefasst"


def test_pypi_name_normalisation():
    assert v(F("pypi", "SQLParse", "0.6.0"), []).verdict == "nie_angefasst"


def test_cargo_follows_containing_binary():
    j = v(F("cargo", "zstd_safe", "8.0.0"), [])
    assert (j.verdict, j.grade, j.evidence) == ("nie_angefasst", "hinweis", ["/usr/local/bin/uv"])
    assert v(F("cargo", "zstd-safe", "8.0.0"), [ev("/usr/local/bin/uv", "exec")]).verdict == "geladen"


def test_cargo_plain_open_is_nur_gelesen():
    assert v(F("cargo", "zstd-safe", "8.0.0"), [ev("/usr/local/bin/uv", "open")]).verdict == "nur_gelesen"


def test_cargo_missing_is_never_nicht_im_image():
    j = v(F("cargo", "quinn", "0.11.9"), [])
    assert j.verdict == "nicht_zuordenbar"
    assert "nicht vollständig" in j.note


def test_rpm_missing_is_nicht_im_image():
    assert v(F("rpm", "gibtsnicht", "1-1"), []).verdict == "nicht_im_image"


def test_rpm_missing_with_incomplete_inventory_is_nicht_zuordenbar():
    inv = {**INV, "complete": {**INV["complete"], "rpm": False}}
    j = judge([F("rpm", "gibtsnicht", "1-1")], inv, [])[0]
    assert j.verdict == "nicht_zuordenbar" and "nicht vollständig" in j.note


def test_missing_complete_key_counts_as_incomplete():
    inv = {k: val for k, val in INV.items() if k != "complete"}
    assert judge([F("rpm", "gibtsnicht", "1-1")], inv, [])[0].verdict == "nicht_zuordenbar"
    inv = {**INV, "complete": {}}
    assert judge([F("pypi", "gibtsnicht", "1")], inv, [])[0].verdict == "nicht_zuordenbar"


@pytest.mark.parametrize("ver", ["1:2.38-150600.14.61.1", "2.38-150600.14.61.1.x86_64"])
def test_rpm_version_spellings_match(ver):
    assert v(F("rpm", "glibc", ver), [ev("/lib64/libc.so.6", "open")]).verdict == "geladen"


def test_other_version_is_nicht_im_image_with_note():
    j = v(F("rpm", "glibc", "2.31-1"), [])
    assert j.verdict == "nicht_im_image" and "2.38-150600.14.61.1" in j.note


def test_package_without_files_is_nicht_zuordenbar():
    j = v(F("rpm", "leer", "1-1"), [])
    assert j.verdict == "nicht_zuordenbar" and j.note == "Paket ohne Dateiliste"


@pytest.mark.parametrize("type,name", [
    ("rpm", "rpm/sles/glibc"), ("rpm", "sles/glibc"), ("pypi", "pypi/sqlparse"), ("cargo", "a/b"),
    ("rpm", "glibc 2.38"), ("pypi", ""),
])
def test_unreadable_name_is_never_nicht_im_image(type, name):
    j = v(F(type, name, "1.0"), [])
    assert j.verdict == "nicht_zuordenbar"
    assert j.note == "Paketname nicht lesbar: %r" % name


def test_unknown_type_is_nicht_zuordenbar():
    assert v(F(None, None, None), []).verdict == "nicht_zuordenbar"
    j = v(F("maven", "x", "1"), [])
    assert j.verdict == "nicht_zuordenbar" and j.note == "Paketart unbekannt"


def test_missing_name_or_version_is_nicht_zuordenbar():
    j = v(F("rpm", None, "1"), [])
    assert j.verdict == "nicht_zuordenbar" and j.note == "Paketname oder Version fehlt"
    assert v(F("pypi", "x", None), []).verdict == "nicht_zuordenbar"


def test_duplicate_entries_are_merged():
    inv = copy.deepcopy(INV)
    inv["packages"].append({"type": "pypi", "name": "SQLParse", "version": "0.6.0",
                            "source": "pathtrace", "files": ["/sp/sqlparse/extra.py"]})
    j = v(F("pypi", "sqlparse", "0.6.0"), [ev("/sp/sqlparse/extra.py", "open")], inv)
    assert (j.verdict, j.grade) == ("geladen", "sicher")   # not all entries are pathtrace


def test_evidence_is_capped_at_three():
    inv = copy.deepcopy(INV)
    files = ["/sp/big/m%d.py" % i for i in (5, 4, 3, 2, 1)]
    inv["packages"].append({"type": "pypi", "name": "big", "version": "1", "source": "dist-info",
                            "files": files})
    j = v(F("pypi", "big", "1"), [ev(p, "open") for p in files], inv)
    assert j.evidence == ["/sp/big/m1.py", "/sp/big/m2.py", "/sp/big/m3.py"]


def test_judge_does_not_mutate_inputs_and_is_deterministic():
    inv = copy.deepcopy(INV)
    events = [ev("/lib64/libc.so.6", "open")]
    findings = [F("rpm", "glibc", "2.38-150600.14.61.1")]
    before = copy.deepcopy((inv, events))
    assert judge(findings, inv, events) == judge(findings, inv, events)
    assert (inv, events) == before


def test_unknown_event_kind_fails_loudly():
    with pytest.raises(ValueError):
        judge([F("rpm", "curl", "8.0-1")], INV, [ev("/usr/bin/curl", "mmap")])


def test_normalizers():
    assert normalize_name("pypi", "A_b.C--d") == "a-b-c-d"
    assert normalize_name("cargo", "Zstd_Safe") == "zstd-safe"
    assert normalize_name("rpm", "Glibc_X") == "Glibc_X"
    assert normalize_version("rpm", "1:2.0-1.noarch") == "2.0-1"
    assert normalize_version("pypi", "1:2.0.x86_64") == "1:2.0.x86_64"


def test_sort_order():
    events = [ev("/lib64/libc.so.6", "open")]
    fs = [
        F("rpm", "curl", "8.0-1", id="a", severity="Critical"),                       # nie_angefasst
        F("rpm", "glibc", "2.38-150600.14.61.1", id="b", severity="Low"),             # geladen
        F("rpm", "glibc", "2.38-150600.14.61.1", id="c", severity="Critical"),
        F("rpm", "glibc", "2.38-150600.14.61.1", id="d", severity="High", epss=0.1),
        F("rpm", "glibc", "2.38-150600.14.61.1", id="e", severity="High", epss=0.9),
        F("rpm", "glibc", "2.38-150600.14.61.1", id="f", severity="High"),
        F("rpm", "glibc", "2.38-150600.14.61.1", id="g", severity="Weird"),
    ]
    out = judge(fs, INV, events)
    assert [j.finding.id for j in out] == ["c", "e", "d", "f", "b", "g", "a"]
    assert [j.verdict for j in out][-1] == "nie_angefasst"
    assert VERDICTS.index(out[0].verdict) <= VERDICTS.index(out[-1].verdict)


# -- versions spelled differently: never an all-clear -------------------------

@pytest.mark.parametrize("ver", ["0.6", "v0.6.0", "0.6.0.0", "0.6.0 ", "V0.6"])
def test_pypi_version_spelled_differently_is_nicht_zuordenbar(ver):
    j = v(F("pypi", "sqlparse", ver), [])
    assert j.verdict == "nicht_zuordenbar"
    assert j.note == "Version abweichend geschrieben: installiert ist 0.6.0"


def test_pypi_pre_release_separators_are_alike():
    inv = copy.deepcopy(INV)
    inv["packages"].append({"type": "pypi", "name": "pre", "version": "2.0.0rc1",
                            "source": "dist-info", "files": ["/sp/pre.py"]})
    for ver in ("2.0.0-rc1", "2.0.0_rc1", "2.0.0-_rc1", "2.0.0.rc1", "2.0.0rc2", "2.0.0"):
        j = v(F("pypi", "pre", ver), [], inv)
        assert j.verdict == "nicht_zuordenbar"
        assert j.note == "Version abweichend geschrieben: installiert ist 2.0.0rc1"
    assert v(F("pypi", "pre", "2.0.1"), [], inv).verdict == "nicht_im_image"


@pytest.mark.parametrize("finding,installed", [
    ("2.0.0-rc1", "2.0.0rc1"),
    ("1.0.rc1", "1.0rc1"),
    ("2.0rc1", "2.0.0rc1"),
    ("1.0.post0", "1.0"),
    ("1.00", "1.0"),
    ("1!2.0", "2.0"),
])
def test_pypi_pre_post_suffix_or_spelling_is_nicht_zuordenbar(finding, installed):
    inv = copy.deepcopy(INV)
    inv["packages"].append({"type": "pypi", "name": "pre", "version": installed,
                            "source": "dist-info", "files": ["/sp/pre.py"]})
    j = v(F("pypi", "pre", finding), [], inv)
    assert j.verdict == "nicht_zuordenbar"
    assert j.note == "Version abweichend geschrieben: installiert ist " + installed


@pytest.mark.parametrize("finding,installed", [
    ("2.0.1", "2.0.0"),
    ("2.1", "2.0.0"),
    ("abc", "1.0"),
    ("1.0", "abc"),
    ("", "1.0"),
])
def test_pypi_different_release_or_no_digits_is_nicht_im_image(finding, installed):
    inv = copy.deepcopy(INV)
    inv["packages"].append({"type": "pypi", "name": "pre", "version": installed,
                            "source": "dist-info", "files": ["/sp/pre.py"]})
    assert v(F("pypi", "pre", finding), [], inv).verdict == "nicht_im_image"


@pytest.mark.parametrize("ver", ["0.7.0", "0.6.1", "6.0", "0.60"])
def test_pypi_really_different_version_stays_nicht_im_image(ver):
    assert v(F("pypi", "sqlparse", ver), []).verdict == "nicht_im_image"


@pytest.mark.parametrize("ver", ["8.0", "1:8.0", "8.0.x86_64", " V8.0-1"])
def test_rpm_version_without_release_or_spelled_differently(ver):
    j = v(F("rpm", "curl", ver), [])
    assert j.verdict == "nicht_zuordenbar"
    assert j.note == "Version abweichend geschrieben: installiert ist 8.0-1"


@pytest.mark.parametrize("ver", ["8.1", "8.0-2", "8"])
def test_rpm_really_different_version_stays_nicht_im_image(ver):
    assert v(F("rpm", "curl", ver), []).verdict == "nicht_im_image"


def test_cargo_version_spelled_differently_gets_the_note():
    j = v(F("cargo", "zstd-safe", "v8.0.0"), [])
    assert j.verdict == "nicht_zuordenbar"
    assert j.note == "Version abweichend geschrieben: installiert ist 8.0.0"


def _archive_inv():
    inv = copy.deepcopy(INV)
    inv["packages"].append({"type": "pypi", "name": "pip", "version": "24.0", "source": "archive",
                            "files": ["/usr/lib64/python3.11/ensurepip/_bundled/pip-24.0-py3-none-any.whl"]})
    inv["packages"].append({"type": "pypi", "name": "old", "version": "1.2", "source": "archive",
                            "files": ["/opt/old-1.2-py3.8.egg"]})
    return inv


def test_opening_a_wheel_or_egg_counts_as_code_use():
    inv = _archive_inv()
    whl = "/usr/lib64/python3.11/ensurepip/_bundled/pip-24.0-py3-none-any.whl"
    j = v(F("pypi", "pip", "24.0"), [ev(whl, "open")], inv)
    assert (j.verdict, j.evidence) == ("geladen", [whl])
    assert v(F("pypi", "old", "1.2"), [ev("/opt/old-1.2-py3.8.egg", "open")], inv).verdict == "geladen"


def test_untouched_archive_package_is_nie_angefasst():
    assert v(F("pypi", "pip", "24.0"), [], _archive_inv()).verdict == "nie_angefasst"


def test_cargo_nie_angefasst_needs_every_program_scanned():
    inv = {**INV, "unscanned": ["/opt/secret-tool"], "unreadable": ["/opt/secret-tool"]}
    j = v(F("cargo", "zstd-safe", "8.0.0"), [], inv)
    assert j.verdict == "nicht_zuordenbar"
    assert j.note == "Nicht alle Programme konnten nach Crates durchsucht werden"
    assert j.evidence == ["/usr/local/bin/uv"]
    # used crates and other package types are unaffected
    assert v(F("cargo", "zstd-safe", "8.0.0"), [ev("/usr/local/bin/uv", "exec")], inv).verdict == "geladen"
    assert v(F("rpm", "curl", "8.0-1"), [], inv).verdict == "nie_angefasst"


def test_ident_marker_downgrades_cargo_only():
    marker = "<Inventar lief nicht mit den Rechten der App>"
    inv = {**_archive_inv(), "unscanned": [marker], "unreadable": [marker]}
    assert v(F("cargo", "zstd-safe", "8.0.0"), [], inv).verdict == "nicht_zuordenbar"
    assert v(F("rpm", "curl", "8.0-1"), [], inv).verdict == "nie_angefasst"
    assert v(F("pypi", "pip", "24.0"), [], inv).verdict == "nie_angefasst"


def test_unreadable_without_unscanned_keeps_cargo_nie_angefasst():
    inv = {**INV, "unreadable": ["/root"], "unscanned": []}
    assert v(F("cargo", "zstd-safe", "8.0.0"), [], inv).verdict == "nie_angefasst"


def test_pypi_all_zero_versions_are_alike():
    inv = copy.deepcopy(INV)
    inv["packages"].append({"type": "pypi", "name": "zero", "version": "0.0",
                            "source": "dist-info", "files": ["/sp/zero.py"]})
    assert v(F("pypi", "zero", "0"), [], inv).verdict == "nicht_zuordenbar"
