"""Is the installed package newer than the version a finding reports?

A wrong "neuer" lets a finding be closed as fixed, so anything that cannot be
read or compared is "unklar".
"""
import re

from packaging.version import Version

from libscanner.verdict import normalize_version

_SEGMENT_RE = re.compile(r"[0-9]+|[A-Za-z]+|[~^]")
# ranks of rpm's segments: "~" sorts before the end of a version, "^" after it
_TILDE, _END, _CARET, _ALPHA, _DIGITS = range(5)
# the characters rpm allows in a version or release
_PART_RE = re.compile(r"[A-Za-z0-9._+~^]+")
_EPOCH_RE = re.compile(r"[0-9]+")


def _key(text: str) -> list:
    key = []
    for segment in _SEGMENT_RE.findall(text):
        if segment == "~":
            key.append((_TILDE,))
        elif segment == "^":
            key.append((_CARET,))
        elif segment.isdigit():
            # by value, without int(): that refuses very long numbers
            number = segment.lstrip("0")
            key.append((_DIGITS, len(number), number))
        else:
            key.append((_ALPHA, segment))
    key.append((_END,))
    return key


def _cmp(a, b) -> int:
    return (a > b) - (a < b)


def rpmvercmp(a: str, b: str) -> int:
    """Compare two rpm version or release strings like rpm does: -1, 0 or 1."""
    return _cmp(_key(a), _key(b))


def _parse_rpm(text: str):
    """``(epoch or None, version, release or None)``; ValueError if malformed."""
    epoch = None
    if ":" in text:
        head, text = text.split(":", 1)
        if not _EPOCH_RE.fullmatch(head) or ":" in text:
            raise ValueError("bad epoch")
        epoch = int(head)
    version, dash, release = normalize_version("rpm", text).rpartition("-")
    if not dash:
        version, release = release, None
    parts = (version,) if release is None else (version, release)
    # a version without any digit is a placeholder or prose, not a version
    if not all(map(_PART_RE.fullmatch, parts)) or not any(c in "0123456789" for c in version):
        raise ValueError("bad version")
    return epoch, version, release


def _compare_rpm(reported: str, installed: str) -> str:
    want_epoch, want_version, want_release = _parse_rpm(reported)
    have_epoch, have_version, have_release = _parse_rpm(installed)
    order = 0
    # a finding without epoch says nothing about it: the version decides
    if want_epoch is not None:
        order = _cmp(have_epoch or 0, want_epoch)
    if order == 0:
        order = rpmvercmp(have_version, want_version)
    if order == 0:
        if (want_release is None) != (have_release is None):
            return "unklar"  # same version, but only one side names the build
        if want_release is not None:
            order = rpmvercmp(have_release, want_release)
    return "neuer" if order > 0 else "nicht_neuer"


def _compare_pypi(reported: str, installed: str) -> str:
    # without the local label: a local build of the same release is not newer
    want = Version(Version(reported).public)
    have = Version(Version(installed).public)
    return "neuer" if have > want else "nicht_neuer"


_COMPARE = {"rpm": _compare_rpm, "pypi": _compare_pypi}


def compare_installed(kind: str, reported: str, installed: str) -> str:
    """"neuer", "nicht_neuer" or "unklar" for the installed version."""
    compare = _COMPARE.get(kind)
    if compare is None or not reported or not installed:
        return "unklar"
    try:
        return compare(reported, installed)
    except ValueError:  # includes packaging's InvalidVersion
        return "unklar"
