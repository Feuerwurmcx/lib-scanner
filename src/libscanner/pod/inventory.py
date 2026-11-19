"""Inventory of installed packages (rpm, pypi) with the files they own.

Stdlib only, Python 3.8 compatible (runs inside the pod).
"""
import csv
import errno
import os
import subprocess
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

_RPM_LIST = ["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"]
_RPM_FILES = ["rpm", "-qa", "--qf", "[%{NAME}\t%{VERSION}-%{RELEASE}\t%{FILENAMES}\n]"]
_RPM_IGNORED = {"gpg-pubkey"}


def _entry(type_, name, version, source, files):
    # type: (str, str, str, str, List[str]) -> Dict[str, Any]
    return {
        "type": type_,
        "name": name,
        "version": version,
        "source": source,
        "files": sorted({os.path.realpath(f) for f in files}),
    }


def _run_rpm(run, argv):
    # type: (Callable, List[str]) -> Optional[str]
    try:
        proc = run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except OSError:
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.decode("utf-8", errors="surrogateescape")


def rpm_packages(run=subprocess.run):
    # type: (Callable) -> Tuple[List[Dict[str, Any]], bool]
    """All installed rpm packages; second value False if rpm was unusable."""
    listing = _run_rpm(run, _RPM_LIST)
    if listing is None:
        return [], False
    files_out = _run_rpm(run, _RPM_FILES)
    if files_out is None:
        return [], False

    files = {}  # type: Dict[Tuple[str, str], List[str]]
    for line in files_out.split("\n"):
        if not line:
            continue
        parts = line.split("\t", 2)
        if len(parts) != 3 or parts[0] in _RPM_IGNORED or parts[2] == "(none)":
            continue
        files.setdefault((parts[0], parts[1]), []).append(parts[2])

    keys = set()
    for line in listing.split("\n"):
        if not line:
            continue
        parts = line.split("\t")
        if len(parts) != 2 or parts[0] in _RPM_IGNORED:
            continue
        keys.add((parts[0], parts[1]))
    # A package that only shows up in the file listing is still installed.
    keys.update(files)
    pkgs = [_entry("rpm", n, v, "rpmdb", files.get((n, v), [])) for n, v in sorted(keys)]
    return pkgs, True


def _read_text(path, unreadable):
    # type: (str, Optional[List[str]]) -> Optional[str]
    """File content; None if missing (legitimate) or unreadable (reported)."""
    try:
        with open(path, "r", encoding="utf-8", errors="surrogateescape", newline="") as fh:
            return fh.read()
    except OSError as exc:
        if exc.errno not in (errno.ENOENT, errno.ENOTDIR) and unreadable is not None:
            unreadable.append(path)
        return None


def _name_version(text):
    # type: (str) -> Tuple[Optional[str], Optional[str]]
    name = version = None
    for line in text.splitlines():
        if not line.strip():
            break  # end of the header block
        key, sep, value = line.partition(":")
        if not sep:
            continue
        key = key.strip().lower()
        if key == "name" and name is None:
            name = value.strip()
        elif key == "version" and version is None:
            version = value.strip()
    return (name or None), (version or None)


def _dist_info(path, unreadable):
    # type: (str, Optional[List[str]]) -> Optional[Dict[str, Any]]
    text = _read_text(os.path.join(path, "METADATA"), unreadable)
    if text is None:
        return None
    name, version = _name_version(text)
    if not name or not version:
        return None
    base = os.path.dirname(path)
    files = []  # type: List[str]
    record = _read_text(os.path.join(path, "RECORD"), unreadable)
    if record:
        for row in csv.reader(record.splitlines()):
            if row and row[0]:
                files.append(os.path.join(base, row[0]))
    return _entry("pypi", name, version, "dist-info", files)


def _egg_info(path, is_dir, unreadable):
    # type: (str, bool, Optional[List[str]]) -> Optional[Dict[str, Any]]
    text = _read_text(os.path.join(path, "PKG-INFO") if is_dir else path, unreadable)
    if text is None:
        return None
    name, version = _name_version(text)
    if not name or not version:
        return None
    files = []  # type: List[str]
    if is_dir:
        listed = _read_text(os.path.join(path, "installed-files.txt"), unreadable)
        if listed:
            files = [os.path.join(path, ln) for ln in listed.splitlines() if ln.strip()]
    return _entry("pypi", name, version, "egg-info", files)


def pypi_packages(roots, skip=(), unreadable=None):
    # type: (Sequence[str], Sequence[str], Optional[List[str]]) -> List[Dict[str, Any]]
    """Python packages found via ``*.dist-info`` / ``*.egg-info`` below ``roots``.

    One entry per (name, version, source); the files of several installations
    (e.g. two virtualenvs) are merged. If ``unreadable`` is a list, paths that
    exist but could not be read are appended to it.
    """
    skipped = {os.path.realpath(s) for s in skip}
    seen = set()  # type: set
    found = {}  # type: Dict[Tuple[str, str, str], Dict[str, Any]]

    def on_error(exc):
        # type: (OSError) -> None
        if unreadable is not None:
            unreadable.append(exc.filename or root)

    def handle(path, is_dir):
        real = os.path.realpath(path)
        if real in seen:
            return
        seen.add(real)
        if path.endswith(".dist-info"):
            pkg = _dist_info(path, unreadable) if is_dir else None
        else:
            pkg = _egg_info(path, is_dir, unreadable)
        if pkg is not None:
            key = (pkg["name"], pkg["version"], pkg["source"])
            if key in found:
                merged = set(found[key]["files"]) | set(pkg["files"])
                found[key]["files"] = sorted(merged)
            else:
                found[key] = pkg

    for root in roots:
        for cur, dirs, names in os.walk(root, followlinks=False, onerror=on_error):
            keep = []
            for d in dirs:
                full = os.path.join(cur, d)
                if os.path.islink(full) or os.path.realpath(full) in skipped:
                    continue
                if d.endswith((".dist-info", ".egg-info")):
                    handle(full, True)
                    continue
                keep.append(d)
            dirs[:] = keep
            for n in names:
                full = os.path.join(cur, n)
                if n.endswith(".egg-info") and not os.path.islink(full):
                    handle(full, False)
    return [found[k] for k in sorted(found, key=lambda k: (k[0], k[1], k[2]))]
