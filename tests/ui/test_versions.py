import pytest

from libscanner.ui.versions import compare_installed, rpmvercmp


@pytest.mark.parametrize("a,b,expected", [
    ("1.0", "1.0", 0), ("1.0", "1.0.", 0), ("1.0", "1.1", -1), ("1.10", "1.9", 1), ("1.010", "1.10", 0),
    ("1.0a", "1.0", 1), ("1.0", "1.0.1", -1), ("1.a", "1.1", -1), ("a", "b", -1),
    ("1.0~rc1", "1.0", -1), ("1.0~rc1", "1.0~rc2", -1), ("1.0^git1", "1.0", 1), ("1.0^git1", "1.0.1", -1),
    ("150700.4.61.1", "150700.4.9.1", 1),
    ("1_0", "1.0", 0), ("1.0~", "1.0", -1), ("1.0^", "1.0", 1), ("1.0~", "1.0^", -1),
    ("1.0^git1~pre", "1.0^git1", -1), ("1.0~rc1^git1", "1.0~rc1", 1), ("B", "a", -1),
    # longer than Python's limit for int()
    ("1" + "0" * 5000, "9" * 5000, 1),
])
def test_rpmvercmp(a, b, expected):
    assert rpmvercmp(a, b) == expected and rpmvercmp(b, a) == -expected


@pytest.mark.parametrize("kind,reported,installed,expected", [
    ("rpm", "3.13.16-150700.4.61.1", "3.13.18-150700.4.66.1", "neuer"),
    ("rpm", "3.13.16-150700.4.61.1", "3.13.16-150700.4.61.1", "nicht_neuer"),
    ("rpm", "3.13.16-150700.4.61.1", "3.13.16-150700.4.9.1", "nicht_neuer"),
    ("rpm", "3.13.16-150700.4.61.1.x86_64", "3.13.16-150700.4.61.1", "nicht_neuer"),
    ("rpm", "0:8.14.1-1.1", "8.22.0-1.1", "neuer"),
    ("rpm", "9.0-1", "1:8.0-1", "nicht_neuer"),      # reported without epoch: epoch does not count
    ("rpm", "1:9.0-1", "2:8.0-1", "neuer"),
    ("rpm", "1:9.0-1", "9.5-1", "nicht_neuer"),       # installed without epoch is epoch 0
    ("rpm", "8.0", "8.0-3", "unklar"), ("rpm", "8.0", "8.1-1", "neuer"), ("rpm", "8.0", "7.9-1", "nicht_neuer"),
    ("pypi", "0.5.3", "0.5.10", "neuer"), ("pypi", "1.0", "1.0.0", "nicht_neuer"),
    ("pypi", "2.0", "2.0rc1", "nicht_neuer"), ("pypi", "1.0", "1.0+lokal", "nicht_neuer"),
    ("pypi", "1.0", "", "unklar"), ("pypi", "kaputt", "1.0", "unklar"),
    ("cargo", "1.0.0", "2.0.0", "unklar"), ("npm", "1", "2", "unklar"),
])
def test_compare_installed(kind, reported, installed, expected):
    assert compare_installed(kind, reported, installed) == expected


@pytest.mark.parametrize("reported,installed,expected", [
    ("8.0-3", "8.0", "unklar"),              # which build is installed is not known
    ("8.0", "8.0", "nicht_neuer"),
    ("8.0-3", "8.1", "neuer"),
    ("1:8.0-1", "1:8.0-2", "neuer"),
    ("2:1.0-1", "1:9.0-1", "nicht_neuer"),
    ("9.0-1", "1:9.5-1", "neuer"),
    ("8.0-1", "8.0-1.aarch64", "nicht_neuer"),
])
def test_compare_installed_rpm(reported, installed, expected):
    assert compare_installed("rpm", reported, installed) == expected


# each of these as reported and as installed, against a good version on the other side
@pytest.mark.parametrize("broken", [
    "", None, "   ", "x:9.0-1", ":9.0-1", "(none):9.0-1", "1:2:9.0-1", "1:", "-1", "9.0-",
    ".x86_64", "kaputt", "(none)", "< 9.0", ">=9.0", "9.0, 9.1", "9.0-1\n", "9.0-rc1-1", "...",
])
def test_broken_rpm_version_is_unclear(broken):
    assert compare_installed("rpm", broken, "9.5-1") == "unklar"
    assert compare_installed("rpm", "1.0-1", broken) == "unklar"


@pytest.mark.parametrize("broken", ["", None, "kaputt", "< 9.0", "9" * 5000])
def test_broken_pypi_version_is_unclear(broken):
    assert compare_installed("pypi", broken, "9.5") == "unklar"
    assert compare_installed("pypi", "1.0", broken) == "unklar"
