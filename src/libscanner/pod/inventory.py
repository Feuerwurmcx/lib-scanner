"""Inventory of installed packages (rpm, pypi, cargo) with the files they own.

Stdlib only, Python 3.8 compatible (runs inside the pod).
"""
import csv
import errno
import json
import os
import stat
import subprocess
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from libscanner.pod.elfcrates import crates_in_elf
from libscanner.pod.recorder import current_ident
from libscanner.pod.rpmdb import RPM_DB_DIRS, RpmDbError, read_db

_RPM_LIST = ["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"]
# '=' repeats a single-value tag for every file; without it rpm 4.14 reports
# "array iterator used with different sized arrays" on stderr and exits 0
_RPM_FILES = ["rpm", "-qa", "--qf", "[%{=NAME}\t%{=VERSION}-%{=RELEASE}\t%{FILENAMES}\n]"]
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
    """Output of one rpm call; None if it failed.

    FileNotFoundError (there is no rpm program) is passed on to the caller.
    """
    try:
        # C locale: rpm translates its message prefixes ("error: ") otherwise.
        # This is the inventory's own child, not the app.
        proc = run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                   env=dict(os.environ, LC_ALL="C"))
    except FileNotFoundError:
        raise
    except (PermissionError, NotADirectoryError):
        # also raised without any rpm, for a PATH entry that cannot be searched
        # or is not a directory; exists() is False below such an entry
        if any(os.path.exists(os.path.join(d, argv[0])) for d in os.get_exec_path()):
            return None
        raise FileNotFoundError(argv[0])
    except OSError:
        return None
    if proc.returncode != 0:
        return None
    # rpm reports some errors (e.g. a bad query format) only on stderr, and
    # still exits 0; "fatal error:" counts too
    if any(b"error:" in line for line in (proc.stderr or b"").splitlines()):
        return None
    return proc.stdout.decode("utf-8", errors="surrogateescape")


def _rpm_entries(keys, files):
    # type: (Set[Tuple[str, str]], Dict[Tuple[str, str], List[str]]) -> Tuple[List[Dict[str, Any]], bool]
    """Inventory entries from (name, version-release) keys and their files."""
    if keys and not files:
        return [], False  # packages, but not one file: the file list is broken
    # A package that only shows up in the file listing is still installed.
    keys = keys.union(files)
    pkgs = [_entry("rpm", n, v, "rpmdb", files.get((n, v), [])) for n, v in sorted(keys)]
    return pkgs, bool(pkgs)


def _database_packages(db_dirs):
    # type: (Sequence[str]) -> Tuple[List[Dict[str, Any]], bool]
    """Like :func:`rpm_packages`, read from the package database itself."""
    try:
        packages = read_db(db_dirs)
    except RpmDbError:
        return [], False
    keys = set()  # type: Set[Tuple[str, str]]
    files = {}  # type: Dict[Tuple[str, str], List[str]]
    for package in packages:
        key = (package.name, "%s-%s" % (package.version, package.release))
        keys.add(key)
        if not all(f.startswith("/") for f in package.files):
            return [], False
        if package.files:
            files.setdefault(key, []).extend(package.files)
    return _rpm_entries(keys, files)


def rpm_packages(run=subprocess.run, db_dirs=RPM_DB_DIRS):
    # type: (Callable, Sequence[str]) -> Tuple[List[Dict[str, Any]], bool]
    """All installed rpm packages; second value False if the list is unusable.

    Without an rpm program the package database below ``db_dirs`` is read. An
    rpm that is there but fails is not replaced by that.

    An rpm that exits 0 but lists no package is not a complete inventory:
    every rpm finding would otherwise become ``nicht_im_image``. Neither is a
    listing with a malformed line, nor a file listing without a single file.
    """
    try:
        listing = _run_rpm(run, _RPM_LIST)
    except FileNotFoundError:
        return _database_packages(db_dirs)
    if listing is None:
        return [], False
    try:
        files_out = _run_rpm(run, _RPM_FILES)
    except FileNotFoundError:
        return [], False  # rpm was there a moment ago
    if files_out is None:
        return [], False

    files = {}  # type: Dict[Tuple[str, str], List[str]]
    for line in files_out.split("\n"):
        if not line:
            continue
        parts = line.split("\t", 2)
        if len(parts) != 3 or not parts[0] or not parts[1]:
            return [], False
        if parts[0] in _RPM_IGNORED or parts[2] == "(none)":
            continue
        if not parts[2].startswith("/"):
            return [], False
        files.setdefault((parts[0], parts[1]), []).append(parts[2])

    keys = set()
    for line in listing.split("\n"):
        if not line:
            continue
        parts = line.split("\t")
        if len(parts) != 2 or not parts[0] or not parts[1]:
            return [], False
        if parts[0] in _RPM_IGNORED:
            continue
        keys.add((parts[0], parts[1]))
    return _rpm_entries(keys, files)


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


def _archive(path):
    # type: (str) -> Optional[Dict[str, Any]]
    """A ``*.whl`` / ``*.egg`` file as a package; None if the name is not parsable.

    ``<name>-<version>-<tags>.whl`` and ``<name>-<version>[-py…].egg``.
    """
    base = os.path.basename(path)
    if base.endswith(".whl"):
        parts = base[:-len(".whl")].split("-")
        if len(parts) < 3:
            return None
    else:
        parts = base[:-len(".egg")].split("-")
        if len(parts) < 2:
            return None
    name, version = parts[0], parts[1]
    if not name or not version:
        return None
    return _entry("pypi", name, version, "archive", [path])


def pypi_packages(roots, skip=(), unreadable=None):
    # type: (Sequence[str], Sequence[str], Optional[List[str]]) -> List[Dict[str, Any]]
    """Python packages found via ``*.dist-info`` / ``*.egg-info`` below ``roots``,
    plus every regular ``*.whl`` / ``*.egg`` file (``source: "archive"``).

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

    def add(pkg):
        # type: (Optional[Dict[str, Any]]) -> None
        if pkg is not None:
            key = (pkg["name"], pkg["version"], pkg["source"])
            if key in found:
                merged = set(found[key]["files"]) | set(pkg["files"])
                found[key]["files"] = sorted(merged)
            else:
                found[key] = pkg

    def handle(path, is_dir):
        real = os.path.realpath(path)
        if real in seen:
            return
        seen.add(real)
        if path.endswith(".dist-info"):
            add(_dist_info(path, unreadable) if is_dir else None)
        else:
            add(_egg_info(path, is_dir, unreadable))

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
                elif n.endswith((".whl", ".egg")):
                    try:
                        regular = stat.S_ISREG(os.lstat(full).st_mode)
                    except OSError as exc:
                        if exc.errno != errno.ENOENT and unreadable is not None:
                            unreadable.append(full)
                        continue
                    if regular:
                        add(_archive(full))
    return [found[k] for k in sorted(found, key=lambda k: (k[0], k[1], k[2]))]


_OS_RELEASE = "/etc/os-release"
_DEFAULT_SKIP = ("/proc", "/sys", "/dev", "/lsrec")


def _os_info():
    # type: () -> Dict[str, str]
    info = {"id": "", "version_id": ""}
    try:
        with open(_OS_RELEASE, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError:
        return info
    for line in text.splitlines():
        key, sep, value = line.strip().partition("=")
        if sep and key in ("ID", "VERSION_ID"):
            info[key.lower()] = value.strip().strip("\"'")
    return info


def _can_open(path):
    # type: (str) -> bool
    """True if the file opens for reading (a failure after that is reachable)."""
    try:
        with open(path, "rb"):
            return True
    except OSError:
        return False


def _cargo_packages(roots, skip, unreadable, unscanned):
    # type: (Sequence[str], Sequence[str], List[str], List[str]) -> List[Dict[str, Any]]
    """Crates in the ELF files below ``roots``.

    ``unscanned`` gets every path that could hide a program the scan did not
    see: files that could not be opened but this user may execute, files that
    could not be mapped, and directories that could not be listed but can be
    entered (files inside can still be executed by path). A file this user can
    neither read nor execute cannot be run or loaded by the app (same user), so
    it is only ``unreadable``. Everything in ``unscanned`` is also added to
    ``unreadable``.
    """
    skipped = {os.path.realpath(s) for s in skip}
    found = {}  # type: Dict[Tuple[str, str], Tuple[Set[str], Set[str]]]  # -> (sources, files)

    def on_error(exc):
        # type: (OSError) -> None
        if exc.errno != errno.ENOENT and exc.filename:
            unreadable.append(exc.filename)
            if os.access(exc.filename, os.X_OK):
                unscanned.append(exc.filename)

    for root in roots:
        for cur, dirs, names in os.walk(root, followlinks=False, onerror=on_error):
            dirs[:] = [
                d for d in dirs
                if not os.path.islink(os.path.join(cur, d))
                and os.path.realpath(os.path.join(cur, d)) not in skipped
            ]
            for n in names:
                full = os.path.join(cur, n)
                try:
                    mode = os.lstat(full).st_mode
                except OSError as exc:
                    # no search permission on the directory: the app cannot
                    # open or execute the file either
                    if exc.errno != errno.ENOENT:  # vanished files are fine
                        unreadable.append(full)
                    continue
                if not stat.S_ISREG(mode):
                    continue
                try:
                    crates, source = crates_in_elf(full)
                except OSError as exc:
                    if exc.errno != errno.ENOENT:  # vanished files are fine
                        unreadable.append(full)
                        # an execute bit for another user (-rwx------ root)
                        # does not let this user run the file
                        if os.access(full, os.X_OK) or _can_open(full):
                            unscanned.append(full)
                    continue
                real = os.path.realpath(full)
                for crate in crates:
                    sources, files = found.setdefault(crate, (set(), set()))
                    sources.add(source)
                    files.add(real)
    return [
        {
            "type": "cargo",
            "name": name,
            "version": version,
            "source": "auditable" if "auditable" in sources else "pathtrace",
            "files": sorted(files),
        }
        for (name, version), (sources, files) in found.items()
    ]


def build_inventory(roots=("/",), skip=_DEFAULT_SKIP):
    # type: (Sequence[str], Sequence[str]) -> Dict[str, Any]
    """The complete ``inventar.json`` content (rpm, pypi and cargo packages)."""
    unreadable = []  # type: List[str]
    unscanned = []  # type: List[str]
    rpm, rpm_complete = rpm_packages()
    pypi = pypi_packages(roots, skip, unreadable)
    cargo = _cargo_packages(roots, skip, unreadable, unscanned)
    packages = rpm + pypi + cargo
    packages.sort(key=lambda p: (p["type"], p["name"], p["version"]))
    return {
        "schema": 1,
        "os": _os_info(),
        "complete": {"rpm": rpm_complete, "pypi": True, "cargo": False},
        "unreadable": sorted(set(unreadable)),
        "unscanned": sorted(set(unscanned)),
        "ident": current_ident(),
        "packages": packages,
    }


def _dumps(inventory):
    # type: (Dict[str, Any]) -> str
    # ensure_ascii: surrogate-escaped (non-UTF-8) file names must not abort the dump
    return json.dumps(inventory, ensure_ascii=True)


def write_inventory(out_path, roots=("/",), skip=_DEFAULT_SKIP):
    # type: (str, Sequence[str], Sequence[str]) -> Dict[str, Any]
    """Build the inventory and write it atomically to ``out_path`` as JSON."""
    inventory = build_inventory(roots, skip)
    tmp = out_path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(_dumps(inventory))
    os.replace(tmp, out_path)
    return inventory
