import pytest

from libscanner.ui.cluster import PackageSet
from libscanner.ui.rules import EnvResult, comment_line, evaluate, lock_reason


def pods(*rpm_versions, **kwargs):
    """One container per argument; None: not installed there."""
    name = kwargs.get("name", "python313")
    return [PackageSet("web-%d/app" % i, {name: [v]} if v is not None else {}, {}, {}, [])
            for i, v in enumerate(rpm_versions, 1)]


def unreadable_pod(label="job-1/app", reason="kein Zugriff"):
    return PackageSet(label, None, None, {"rpm": reason, "pypi": reason}, [])


def check(sets, version="3.13.16-1"):
    return evaluate("rpm", "python313", version, sets)


def test_not_installed_anywhere():
    assert check(pods(None, None)) == EnvResult("weg", (), "", ())


def test_newer_everywhere():
    assert check(pods("3.13.18-1", "3.13.18-1")) == EnvResult("neuer", ("3.13.18-1",), "", ())


def test_newer_in_some_and_absent_in_others():
    assert check(pods("3.13.18-1", None)).state == "neuer"


@pytest.mark.parametrize("old", ["3.13.16-1", "3.13.14-1"])
def test_reported_or_older_version_still_installed(old):
    result = check(pods("3.13.18-1", old))
    assert result.state == "noch_da"
    assert result.detail == "web-2/app"
    assert result.versions == (old, "3.13.18-1")


def test_older_version_next_to_a_newer_one_in_the_same_container():
    sets = [PackageSet("web-1/app", {"python313": ["3.13.18-1", "3.13.14-1"]}, {}, {}, [])]
    assert check(sets).state == "noch_da"


def test_at_most_three_containers_are_named():
    assert check(pods(*["3.13.16-1"] * 3)).detail == "web-1/app, web-2/app, web-3/app"
    assert check(pods(*["3.13.16-1"] * 5)).detail == (
        "web-1/app, web-2/app, web-3/app und 2 weitere")


def test_unreadable_container_is_unclear():
    result = check(pods("3.13.18-1") + [unreadable_pod()])
    assert result == EnvResult("unklar", ("3.13.18-1",), "job-1/app: kein Zugriff", ())


def test_unreadable_container_does_not_hide_an_old_version():
    for sets in (pods("3.13.16-1") + [unreadable_pod()], [unreadable_pod()] + pods("3.13.16-1")):
        assert check(sets).state == "noch_da"


@pytest.mark.parametrize("installed", ["8.0-3", ""])
def test_not_comparable_is_unclear(installed):
    result = evaluate("rpm", "python313", "8.0", pods(installed))
    assert result.state == "unklar"
    assert "nicht vergleichbar" in result.detail
    assert result.versions == ((installed,) if installed else ())


def test_unknown_version_next_to_a_newer_one_is_unclear():
    sets = [PackageSet("web-1/app", {}, {"django": ["", "5.0"]}, {}, [])]
    result = evaluate("pypi", "django", "4.2", sets)
    assert result.state == "unklar" and result.versions == ("5.0",)


@pytest.mark.parametrize("sets, detail", [([], "keine laufenden Pods"),
                                          (None, "noch nicht geprüft")])
def test_nothing_to_look_at_is_unclear(sets, detail):
    assert check(sets) == EnvResult("unklar", (), detail, ())


@pytest.mark.parametrize("kind, name, version", [
    ("cargo", "serde", "1.0"),
    ("npm", "lodash", "1.0"),
    (None, "python313", "1.0"),
    ("rpm", None, "1.0"),
    ("rpm", "", "1.0"),
    ("rpm", "sles/python313", "1.0"),
    ("rpm", "python 313", "1.0"),
    ("pypi", "django\t", "1.0"),
    ("rpm", "python313", None),
    ("rpm", "python313", ""),
])
def test_finding_that_cannot_be_checked_is_unclear(kind, name, version):
    result = evaluate(kind, name, version, pods(None))
    assert result.state == "unklar" and result.detail


@pytest.mark.parametrize("kind, name, real", [
    ("rpm", "python313.x86_64", "python313"),
    ("rpm", "python313.aarch64", "python313"),
    ("rpm", "python313.noarch", "python313"),
    ("pypi", "django==4", "django"),
    ("rpm", "rpm:python313", "python313"),
    ("rpm", "python313\u200b", "python313"),
    ("rpm", "python313\n", "python313"),
    ("pypi", "django\n", "django"),
    ("pypi", "django-", "django"),
    ("pypi", "djang\u00f6", "django"),
])
def test_name_no_package_can_have_is_unclear_not_gone(kind, name, real):
    sets = [PackageSet("web-1/app", {real: ["1.0-1"]}, {real: ["1.0"]}, {}, [])]
    result = evaluate(kind, name, "1.0", sets)
    assert result == EnvResult("unklar", (), "kein eindeutiger Paketname am Finding", ())


@pytest.mark.parametrize("kind, name", [
    ("rpm", "python313"), ("rpm", "libstdc++6"), ("rpm", "libopenssl3"),
    ("rpm", "perl-base"), ("pypi", "typing_extensions"),
    ("pypi", "backports.tarfile"), ("pypi", "q"),
])
def test_ordinary_names_are_checked(kind, name):
    key = "typing-extensions" if name == "typing_extensions" else name
    key = "backports-tarfile" if name == "backports.tarfile" else key
    sets = [PackageSet("web-1/app", {key: ["1.0"]}, {key: ["1.0"]}, {}, [])]
    assert evaluate(kind, name, "1.0", sets).state == "noch_da"


def test_finding_name_is_normalised():
    sets = [PackageSet("web-1/app", {}, {"typing-extensions": ["4.0"]}, {}, [])]
    assert evaluate("pypi", "Typing_Extensions", "4.0", sets).state == "noch_da"


def test_versions_are_distinct_and_in_version_order():
    result = check(pods("3.13.100-1", "3.13.18-1", "3.13.100-1"))
    assert result.versions == ("3.13.18-1", "3.13.100-1")


def test_unreadable_directories_matter_for_pypi_only():
    sets = [PackageSet("web-1/app", {}, {"django": ["5.0"]}, {}, ["/root"]),
            PackageSet("web-2/app", {}, {"django": ["5.0"]}, {}, ["/root", "/data"])]
    result = evaluate("pypi", "django", "4.2", sets)
    assert result.state == "neuer"
    assert result.unreadable == ("/data", "/root")
    assert evaluate("pypi", "django", "4.2", sets[:1]).unreadable == ("/root",)
    assert evaluate("rpm", "django", "4.2", sets).unreadable == ()


OK = EnvResult("neuer", ("2-1",), "", ())
BAD = EnvResult("noch_da", ("1-1",), "pod/app", ())
UNK = EnvResult("unklar", (), "kein Zugriff", ())
GONE = EnvResult("weg", (), "", ())


def lock(tags, **results):
    return lock_reason(tags, {"dev", "prod"}, {"modul"}, results)


def test_lock_reason():
    assert lock(["dev", "prod", "modul"], dev=OK, prod=OK) == ""
    assert lock(["dev"], dev=OK, prod=BAD) == ""  # prod is not on the finding
    assert lock(["dev", "prod"], dev=OK, prod=BAD) == "läuft noch in prod"
    assert lock(["dev", "prod"], dev=OK, prod=UNK) == "in prod nicht prüfbar: kein Zugriff"
    assert lock(["dev", "prod"], dev=OK) == "in prod nicht prüfbar: noch nicht geprüft"
    assert lock(["dev", "neu"], dev=OK) == "Tag neu ist nicht eingeordnet"
    assert lock(["modul"]) == "kein Umgebungs-Tag am Finding"
    assert lock([]) == "kein Umgebungs-Tag am Finding"


def test_lock_reason_precedence_ignores_tag_order():
    assert lock(["prod", "dev", "neu"], dev=BAD, prod=UNK) == "Tag neu ist nicht eingeordnet"
    assert lock(["prod", "dev"], dev=BAD, prod=UNK) == "läuft noch in dev"


def test_lock_reason_names_all_tags_in_finding_order():
    assert lock(["prod", "dev"], dev=BAD, prod=BAD) == "läuft noch in prod, dev"
    assert lock(["prod", "dev"], dev=UNK, prod=UNK) == "in prod, dev nicht prüfbar: kein Zugriff"
    assert lock(["prod", "dev"], dev=UNK) == (
        "in prod nicht prüfbar: noch nicht geprüft; in dev nicht prüfbar: kein Zugriff")
    assert lock(["b", "a", "b"]) == "Tags b, a sind nicht eingeordnet"


def test_lock_reason_compares_tags_exactly():
    assert lock(["Prod"], prod=OK) == "Tag Prod ist nicht eingeordnet"


def test_unknown_state_locks():
    odd = EnvResult("?", (), "seltsam", ())
    assert lock(["dev"], dev=odd) == "in dev nicht prüfbar: seltsam"


def comment(**results):
    return comment_line("python313", "3.13.16", results)


def test_comment_line():
    assert comment(dev=OK, preprod=OK, prod=GONE) == (
        "python313: Finding nennt 3.13.16, installiert ist 2-1 (dev, preprod), "
        "nicht installiert in prod.")


def test_comment_line_keeps_the_order_of_the_environments():
    other = EnvResult("neuer", ("3-1", "4-1"), "", ())
    assert comment(prod=other, dev=OK, preprod=other) == (
        "python313: Finding nennt 3.13.16, installiert ist 3-1 und 4-1 (prod, preprod), "
        "2-1 (dev).")


def test_comment_line_gone_everywhere():
    assert comment(dev=GONE, prod=GONE) == (
        "python313: Finding nennt 3.13.16, nicht installiert in dev, prod.")


@pytest.mark.parametrize("results", [{}, {"dev": OK, "prod": BAD}, {"dev": GONE, "prod": UNK}])
def test_no_comment_line_unless_everything_is_fixed(results):
    assert comment_line("python313", "3.13.16", results) == ""
