import os
import subprocess

import pytest

from helpers.make_rpmdb import make_rpmdb
from libscanner.pod.inventory import pypi_packages, rpm_packages

LIST_OUT = (
    "glibc\t2.38-150600.14.61.1\n"
    "leer\t1.0-1\n"
    "gpg-pubkey\t1234abcd-5678\n"
    "dup\t1.0-1\n"
    "dup\t2.0-1\n"
)
FILES_OUT = (
    "glibc\t2.38-150600.14.61.1\t/lib64/libm.so.6\n"
    "glibc\t2.38-150600.14.61.1\t/lib64/libc.so.6\n"
    "glibc\t2.38-150600.14.61.1\t/lib64/libc.so.6\n"
    "gpg-pubkey\t1234abcd-5678\t(none)\n"
    "dup\t1.0-1\t/usr/share/dup1\n"
    "dup\t2.0-1\t/usr/share/dup2\n"
)


def _result(out, code=0):
    return subprocess.CompletedProcess([], code, stdout=out, stderr=b"")


def fake_rpm(argv, **kwargs):
    assert kwargs["stdout"] == subprocess.PIPE and kwargs["stderr"] == subprocess.PIPE
    # untranslated messages: the stderr check looks for "error:"
    assert kwargs["env"]["LC_ALL"] == "C"
    out = FILES_OUT if "[" in argv[-1] else LIST_OUT
    return _result(out.encode("utf-8"))


def _raise(exc):
    raise exc


def raise_file_not_found(argv, **kwargs):
    raise FileNotFoundError("rpm")


def fake_rpm_exit_1(argv, **kwargs):
    return _result(b"", 1)


def test_rpm_parses_packages_and_files():
    pkgs, ok = rpm_packages(run=fake_rpm)
    assert ok is True
    glibc = next(p for p in pkgs if p["name"] == "glibc")
    assert glibc == {"type": "rpm", "name": "glibc", "version": "2.38-150600.14.61.1",
                     "source": "rpmdb", "files": ["/lib64/libc.so.6", "/lib64/libm.so.6"]}
    assert next(p for p in pkgs if p["name"] == "leer")["files"] == []
    assert all(p["name"] != "gpg-pubkey" for p in pkgs)


def test_rpm_same_name_different_versions_are_two_entries():
    pkgs, _ = rpm_packages(run=fake_rpm)
    dups = [(p["version"], p["files"]) for p in pkgs if p["name"] == "dup"]
    assert dups == [("1.0-1", ["/usr/share/dup1"]), ("2.0-1", ["/usr/share/dup2"])]
    assert [(p["name"], p["version"]) for p in pkgs] == sorted((p["name"], p["version"]) for p in pkgs)


def test_rpm_missing_binary_is_incomplete():
    assert rpm_packages(run=raise_file_not_found, db_dirs=()) == ([], False)


def test_rpm_nonzero_exit_is_incomplete():
    assert rpm_packages(run=fake_rpm_exit_1) == ([], False)


def test_rpm_empty_output_is_incomplete():
    assert rpm_packages(run=lambda argv, **kw: _result(b"")) == ([], False)


def test_rpm_only_ignored_packages_is_incomplete():
    def run(argv, **kwargs):
        if "[" in argv[-1]:
            return _result(b"gpg-pubkey\t1-1\t(none)\n")
        return _result(b"gpg-pubkey\t1-1\n")
    assert rpm_packages(run=run) == ([], False)


def test_rpm_second_call_failure_is_incomplete():
    def run(argv, **kwargs):
        if "[" in argv[-1]:
            return _result(b"", 1)
        return _result(LIST_OUT.encode())
    assert rpm_packages(run=run) == ([], False)


def test_rpm_non_utf8_file_name_keeps_inventory():
    def run(argv, **kwargs):
        if "[" in argv[-1]:
            return _result(b"foo\t1-1\t/usr/share/\xff.txt\n")
        return _result(b"foo\t1-1\n")
    pkgs, ok = rpm_packages(run=run)
    assert ok is True
    assert len(pkgs) == 1 and len(pkgs[0]["files"]) == 1


def rpm_4_14(argv, **kwargs):
    """Like rpm 4.14.3: a scalar tag inside [...] without '=' is an error on
    stderr, yet rpm exits 0 (and prints a few lines of garbage)."""
    qf = argv[-1]
    if not qf.startswith("["):
        return _result(LIST_OUT.encode())
    if "%{NAME}" in qf:
        return subprocess.CompletedProcess(
            [], 0, stdout=b"glibc\t2.38-150600.14.61.1\t/lib64/libm.so.6\n",
            stderr=b"error: incorrect format: array iterator used with different sized arrays\n")
    return _result(FILES_OUT.encode())


def test_rpm_file_query_repeats_the_package_tags_per_file():
    pkgs, ok = rpm_packages(run=rpm_4_14)
    assert ok is True
    glibc = next(p for p in pkgs if p["name"] == "glibc")
    assert glibc["files"] == ["/lib64/libc.so.6", "/lib64/libm.so.6"]


def test_rpm_error_on_stderr_with_exit_0_is_incomplete():
    def run(argv, **kwargs):
        if argv[-1].startswith("["):
            return subprocess.CompletedProcess([], 0, stdout=FILES_OUT.encode(),
                                               stderr=b"error: incorrect format: x\n")
        return _result(LIST_OUT.encode())
    assert rpm_packages(run=run) == ([], False)


def test_rpm_warning_on_stderr_keeps_inventory():
    def run(argv, **kwargs):
        out = FILES_OUT if argv[-1].startswith("[") else LIST_OUT
        return subprocess.CompletedProcess([], 0, stdout=out.encode(),
                                           stderr=b"warning: some harmless remark\n")
    pkgs, ok = rpm_packages(run=run)
    assert ok is True and pkgs


def test_rpm_runs_with_the_c_locale_and_keeps_the_rest_of_the_environment(monkeypatch):
    monkeypatch.setenv("LANG", "de_DE.UTF-8")
    monkeypatch.setenv("LSREC_TEST_MARKER", "x")
    seen = []

    def run(argv, **kwargs):
        seen.append(kwargs["env"])
        return fake_rpm(argv, **kwargs)
    pkgs, ok = rpm_packages(run=run)
    assert ok is True and len(seen) == 2
    assert all(e["LC_ALL"] == "C" and e["LSREC_TEST_MARKER"] == "x" for e in seen)


def test_rpm_fatal_error_on_stderr_is_incomplete():
    def run(argv, **kwargs):
        out = FILES_OUT if argv[-1].startswith("[") else LIST_OUT
        return subprocess.CompletedProcess([], 0, stdout=out.encode(),
                                           stderr=b"rpm: fatal error: something broke\n")
    assert rpm_packages(run=run) == ([], False)


def test_rpm_file_listing_without_any_file_is_incomplete():
    # the 4.14 failure shape: exit 0, packages listed, no file line at all
    def run(argv, **kwargs):
        return _result(b"" if argv[-1].startswith("[") else LIST_OUT.encode())
    assert rpm_packages(run=run) == ([], False)


@pytest.mark.parametrize("bad", [
    b"glibc\t2.38-1\n",                    # field missing
    b"glibc\t\t/lib64/libc.so.6\n",        # empty version
    b"glibc\t2.38-1\tlib64/libc.so.6\n",   # not a path
])
def test_rpm_malformed_file_line_is_incomplete(bad):
    def run(argv, **kwargs):
        if argv[-1].startswith("["):
            return _result(FILES_OUT.encode() + bad)
        return _result(LIST_OUT.encode())
    assert rpm_packages(run=run) == ([], False)


@pytest.mark.parametrize("bad", [b"glibc\n", b"glibc\t1\textra\n", b"\t1.0-1\n"])
def test_rpm_malformed_package_line_is_incomplete(bad):
    def run(argv, **kwargs):
        if argv[-1].startswith("["):
            return _result(FILES_OUT.encode())
        return _result(LIST_OUT.encode() + bad)
    assert rpm_packages(run=run) == ([], False)


# --- without the rpm program: the package database ----------------------------

def rpm_on_path(tmp_path, monkeypatch):
    """PATH holds one directory with an rpm that cannot be started."""
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "rpm").write_bytes(b"")
    (tmp_path / "bin" / "rpm").chmod(0o644)
    monkeypatch.setenv("PATH", str(tmp_path / "bin"))


def write_db(directory, *packages):
    (directory / "Packages.db").write_bytes(make_rpmdb(list(packages)))


def test_without_rpm_the_database_is_read(tmp_path):
    write_db(tmp_path, {"name": "libcurl4", "version": "8.22.0", "release": "1.1",
                        "files": ["/usr/lib64/libcurl.so.4"]})
    pkgs, ok = rpm_packages(run=raise_file_not_found, db_dirs=(str(tmp_path),))
    assert ok is True
    assert pkgs == [{"type": "rpm", "name": "libcurl4", "version": "8.22.0-1.1", "source": "rpmdb",
                     "files": [os.path.realpath("/usr/lib64/libcurl.so.4")]}]


def test_database_gives_the_same_result_as_rpm(tmp_path):
    # the packages of LIST_OUT / FILES_OUT; "dup 1.0-1" twice, as with two architectures
    glibc = {"name": "glibc", "version": "2.38", "release": "150600.14.61.1",
             "files": ["/lib64/libm.so.6", "/lib64/libc.so.6", "/lib64/libc.so.6"]}
    write_db(tmp_path,
             {"name": "leer", "version": "1.0", "release": "1"},
             {"name": "dup", "version": "2.0", "release": "1", "files": ["/usr/share/dup2"]},
             {"name": "dup", "version": "1.0", "release": "1", "files": ["/usr/share/dup1"]},
             {"name": "dup", "version": "1.0", "release": "1"},
             {"name": "gpg-pubkey", "version": "1234abcd", "release": "5678"},
             glibc)
    assert rpm_packages(run=raise_file_not_found, db_dirs=(str(tmp_path),)) == rpm_packages(run=fake_rpm)


@pytest.mark.parametrize("run", [
    fake_rpm_exit_1,
    lambda argv, **kw: _raise(PermissionError("rpm")),  # present, but cannot be started
    lambda argv, **kw: subprocess.CompletedProcess([], 0, stdout=LIST_OUT.encode(), stderr=b"error: x\n"),
])
def test_failing_rpm_does_not_fall_back(tmp_path, monkeypatch, run):
    # a PermissionError only means "rpm is there" if PATH really holds one
    rpm_on_path(tmp_path, monkeypatch)
    write_db(tmp_path, {"name": "a", "version": "1", "release": "1", "files": ["/a"]})
    assert rpm_packages(run=run, db_dirs=(str(tmp_path),)) == ([], False)


def test_rpm_vanishing_between_the_calls_does_not_fall_back(tmp_path):
    write_db(tmp_path, {"name": "a", "version": "1", "release": "1", "files": ["/a"]})

    def run(argv, **kwargs):
        if argv[-1].startswith("["):
            raise FileNotFoundError("rpm")
        return _result(LIST_OUT.encode())
    assert rpm_packages(run=run, db_dirs=(str(tmp_path),)) == ([], False)


# --- the real subprocess.run with a PATH of its own ----------------------------

def db_with_one_package(directory):
    write_db(directory, {"name": "a", "version": "1", "release": "1", "files": ["/a"]})


def search_path(tmp_path, monkeypatch, *names):
    """PATH made of entries below tmp_path, so the machine's rpm never counts."""
    monkeypatch.setenv("PATH", os.pathsep.join(str(tmp_path / n) for n in names))


@pytest.fixture
def locked_dir(tmp_path):
    path = tmp_path / "locked"
    path.mkdir()
    path.chmod(0)
    yield path
    path.chmod(0o700)


@pytest.mark.skipif(os.geteuid() == 0, reason="root searches everything")
def test_unsearchable_path_entry_without_rpm_reads_the_database(tmp_path, monkeypatch, locked_dir):
    db_with_one_package(tmp_path)
    (tmp_path / "bin").mkdir()
    search_path(tmp_path, monkeypatch, "locked", "bin")
    pkgs, ok = rpm_packages(db_dirs=(str(tmp_path),))
    assert ok is True and [p["name"] for p in pkgs] == ["a"]


def test_file_as_path_entry_without_rpm_reads_the_database(tmp_path, monkeypatch):
    db_with_one_package(tmp_path)
    (tmp_path / "bin").mkdir()
    (tmp_path / "file").write_bytes(b"")
    search_path(tmp_path, monkeypatch, "bin", "file")  # last entry decides the error
    pkgs, ok = rpm_packages(db_dirs=(str(tmp_path),))
    assert ok is True and [p["name"] for p in pkgs] == ["a"]


def test_rpm_that_is_not_executable_does_not_fall_back(tmp_path, monkeypatch):
    db_with_one_package(tmp_path)
    rpm_on_path(tmp_path, monkeypatch)
    assert rpm_packages(db_dirs=(str(tmp_path),)) == ([], False)


@pytest.mark.skipif(os.geteuid() == 0, reason="root searches everything")
def test_rpm_behind_an_unsearchable_entry_does_not_fall_back(tmp_path, monkeypatch, locked_dir):
    db_with_one_package(tmp_path)
    rpm_on_path(tmp_path, monkeypatch)
    search_path(tmp_path, monkeypatch, "locked", "bin")
    assert rpm_packages(db_dirs=(str(tmp_path),)) == ([], False)


def test_damaged_database_is_incomplete(tmp_path):
    (tmp_path / "Packages.db").write_bytes(b"\0" * 4096)
    assert rpm_packages(run=raise_file_not_found, db_dirs=(str(tmp_path),)) == ([], False)


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads everything")
def test_unreadable_database_is_incomplete(tmp_path):
    write_db(tmp_path, {"name": "a", "version": "1", "release": "1", "files": ["/a"]})
    (tmp_path / "Packages.db").chmod(0)
    assert rpm_packages(run=raise_file_not_found, db_dirs=(str(tmp_path),)) == ([], False)


def test_database_with_packages_but_no_file_is_incomplete(tmp_path):
    write_db(tmp_path, {"name": "a", "version": "1", "release": "1"})
    assert rpm_packages(run=raise_file_not_found, db_dirs=(str(tmp_path),)) == ([], False)


def test_database_with_a_relative_file_name_is_incomplete(tmp_path):
    # as with rpm: such a path would be resolved against the current directory
    write_db(tmp_path, {"name": "a", "version": "1", "release": "1", "files": ["/a", "lib/b"]})
    assert rpm_packages(run=raise_file_not_found, db_dirs=(str(tmp_path),)) == ([], False)


def make_dist(site, name, version, files):
    site.mkdir(parents=True, exist_ok=True)
    info = site / "{}-{}.dist-info".format(name, version)
    info.mkdir()
    (info / "METADATA").write_text("Metadata-Version: 2.1\nName: {}\nVersion: {}\n\nbody\n".format(name, version))
    rows = []
    for f in files:
        p = site / f
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("x")
        rows.append("{},sha256=abc,1".format(f))
    rows.append("{}/RECORD,,".format(info.name))
    (info / "RECORD").write_text("\n".join(rows) + "\n")
    return info


def test_pypi_dist_info(tmp_path):
    site = tmp_path / "site-packages"
    make_dist(site, "sqlparse", "0.6.0", ["sqlparse/__init__.py", "sqlparse/lexer.py"])
    pkgs = pypi_packages([str(tmp_path)])
    info = site / "sqlparse-0.6.0.dist-info"
    expected = sorted(os.path.realpath(str(p)) for p in [
        site / "sqlparse" / "__init__.py", site / "sqlparse" / "lexer.py", info / "RECORD"])
    assert pkgs == [{"type": "pypi", "name": "sqlparse", "version": "0.6.0", "source": "dist-info",
                     "files": expected}]


def test_pypi_finds_packages_outside_sys_path(tmp_path):
    make_dist(tmp_path / "a" / "site-packages", "alpha", "1.0", ["alpha.py"])
    make_dist(tmp_path / "b" / "lib" / "site-packages", "beta", "2.0", ["beta.py"])
    pkgs = pypi_packages([str(tmp_path)])
    assert [(p["name"], p["version"]) for p in pkgs] == [("alpha", "1.0"), ("beta", "2.0")]


def test_pypi_egg_info_without_file_list_has_no_files(tmp_path):
    egg = tmp_path / "old-1.2.egg-info"
    egg.mkdir()
    (egg / "PKG-INFO").write_text("Metadata-Version: 1.1\nName: old\nVersion: 1.2\n")
    assert pypi_packages([str(tmp_path)]) == [
        {"type": "pypi", "name": "old", "version": "1.2", "source": "egg-info", "files": []}]


def test_pypi_egg_info_with_installed_files(tmp_path):
    egg = tmp_path / "old-1.2.egg-info"
    egg.mkdir()
    (egg / "PKG-INFO").write_text("Name: old\nVersion: 1.2\n")
    (egg / "installed-files.txt").write_text("../old.py\nPKG-INFO\n")
    (tmp_path / "old.py").write_text("x")
    (pkg,) = pypi_packages([str(tmp_path)])
    assert pkg["files"] == sorted([os.path.realpath(str(tmp_path / "old.py")),
                                   os.path.realpath(str(egg / "PKG-INFO"))])


def test_pypi_egg_info_plain_file(tmp_path):
    (tmp_path / "solo-0.1.egg-info").write_text("Name: solo\nVersion: 0.1\n")
    assert pypi_packages([str(tmp_path)]) == [
        {"type": "pypi", "name": "solo", "version": "0.1", "source": "egg-info", "files": []}]


def test_pypi_skips_given_dirs(tmp_path):
    make_dist(tmp_path / "skipme", "hidden", "1.0", ["hidden.py"])
    make_dist(tmp_path / "keep", "shown", "1.0", ["shown.py"])
    pkgs = pypi_packages([str(tmp_path)], skip=[str(tmp_path / "skipme")])
    assert [p["name"] for p in pkgs] == ["shown"]


def test_pypi_skips_dist_info_without_name_or_version(tmp_path):
    bad = tmp_path / "bad-1.0.dist-info"
    bad.mkdir()
    (bad / "METADATA").write_text("Name: bad\n")
    nometa = tmp_path / "x-1.0.dist-info"
    nometa.mkdir()
    assert pypi_packages([str(tmp_path)]) == []


def test_pypi_record_path_outside_parent_is_normalised(tmp_path):
    site = tmp_path / "lib" / "site-packages"
    make_dist(site, "tool", "1.0", [])
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "tool").write_text("x")
    info = site / "tool-1.0.dist-info"
    (info / "RECORD").write_text("../../bin/tool,,\n")
    (pkg,) = pypi_packages([str(tmp_path)])
    assert pkg["files"] == [os.path.realpath(str(tmp_path / "bin" / "tool"))]


def test_pypi_does_not_follow_symlinks(tmp_path):
    real = tmp_path / "real"
    make_dist(real / "site-packages", "viaLink", "1.0", ["v.py"])
    root = tmp_path / "root"
    root.mkdir()
    os.symlink(str(real), str(root / "link"))
    assert pypi_packages([str(root)]) == []


def test_pypi_unreadable_dir_is_skipped(tmp_path):
    make_dist(tmp_path / "ok", "fine", "1.0", [])
    locked = tmp_path / "locked"
    locked.mkdir()
    os.chmod(str(locked), 0)
    try:
        assert [p["name"] for p in pypi_packages([str(tmp_path)])] == ["fine"]
    finally:
        os.chmod(str(locked), 0o700)


def test_pypi_same_package_in_two_trees_merges_files(tmp_path):
    make_dist(tmp_path / "a" / "site-packages", "dup", "1.0", ["dup.py"])
    make_dist(tmp_path / "b" / "site-packages", "dup", "1.0", ["dup.py"])
    (pkg,) = pypi_packages([str(tmp_path)])
    paths = [os.path.realpath(str(tmp_path / t / "site-packages" / "dup.py")) for t in "ab"]
    assert all(p in pkg["files"] for p in paths)
    assert pkg["files"] == sorted(set(pkg["files"]))
    assert len(pkg["files"]) == 4  # dup.py + RECORD per tree


def test_pypi_reports_unreadable_dir(tmp_path):
    if os.geteuid() == 0:
        pytest.skip("root ignores permissions")
    locked = tmp_path / "locked"
    make_dist(locked, "hid", "1.0", [])
    os.chmod(str(locked), 0)
    try:
        bad = []
        assert pypi_packages([str(tmp_path)], unreadable=bad) == []
        assert str(locked) in bad
    finally:
        os.chmod(str(locked), 0o700)


def test_pypi_reports_unreadable_metadata_but_not_missing(tmp_path):
    if os.geteuid() == 0:
        pytest.skip("root ignores permissions")
    info = make_dist(tmp_path / "s1", "locked", "1.0", [])
    os.chmod(str(info / "METADATA"), 0)
    (tmp_path / "s2" / "none-1.0.dist-info").mkdir(parents=True)
    bad = []
    assert pypi_packages([str(tmp_path)], unreadable=bad) == []
    assert bad == [str(info / "METADATA")]


def test_pypi_archives_are_packages(tmp_path):
    bundled = tmp_path / "ensurepip" / "_bundled"
    bundled.mkdir(parents=True)
    whl = bundled / "pip-24.0-py3-none-any.whl"
    whl.write_bytes(b"PK")
    egg = tmp_path / "Old_Tool-1.2-py3.8.egg"
    egg.write_bytes(b"PK")
    plain = tmp_path / "bare-0.3.egg"
    plain.write_bytes(b"PK")
    (tmp_path / "junk.whl").write_bytes(b"PK")          # no name-version: skipped
    (tmp_path / "-1.0-py3-none-any.whl").write_bytes(b"PK")  # empty name: skipped
    os.symlink(str(whl), str(tmp_path / "link-9.9-py3-none-any.whl"))  # not a regular file
    (tmp_path / "dir-1.0.egg").mkdir()                  # directory, not an archive
    pkgs = pypi_packages([str(tmp_path)])
    assert pkgs == [
        {"type": "pypi", "name": "Old_Tool", "version": "1.2", "source": "archive",
         "files": [os.path.realpath(str(egg))]},
        {"type": "pypi", "name": "bare", "version": "0.3", "source": "archive",
         "files": [os.path.realpath(str(plain))]},
        {"type": "pypi", "name": "pip", "version": "24.0", "source": "archive",
         "files": [os.path.realpath(str(whl))]},
    ]


def test_pypi_same_archive_package_twice_merges_files(tmp_path):
    for d in ("a", "b"):
        (tmp_path / d).mkdir()
        (tmp_path / d / "pip-24.0-py3-none-any.whl").write_bytes(b"PK")
    (pkg,) = pypi_packages([str(tmp_path)])
    assert pkg["source"] == "archive" and len(pkg["files"]) == 2


# --- cargo / build_inventory -------------------------------------------------

import json  # noqa: E402

from helpers.make_elf import make_elf  # noqa: E402
from libscanner.pod import inventory as inv_mod  # noqa: E402
from libscanner.pod.inventory import build_inventory, write_inventory  # noqa: E402

ZSTD = b"/root/.cargo/registry/src/idx-1/zstd-safe-8.0.0/src/lib.rs"
CTE = b"/root/.cargo/registry/src/idx-1/constant_time_eq-0.4.2/src/lib.rs"


@pytest.fixture
def rpm_ok(monkeypatch):
    monkeypatch.setattr(inv_mod, "rpm_packages", lambda: ([], True))


def test_build_inventory_shape(tmp_path, monkeypatch, rpm_ok):
    make_dist(tmp_path / "site", "demo", "1.0", ["demo/__init__.py"])
    (tmp_path / "bin").mkdir()
    make_elf(tmp_path / "bin" / "tool", strings=[ZSTD, CTE])
    inv = build_inventory(roots=[str(tmp_path)], skip=[])
    assert inv["schema"] == 1 and inv["complete"] == {"rpm": True, "pypi": True, "cargo": False}
    assert set(inv["os"]) == {"id", "version_id"}
    assert inv["unreadable"] == []
    assert any(p["type"] == "pypi" and p["name"] == "demo" for p in inv["packages"])
    cargo = [p for p in inv["packages"] if p["type"] == "cargo"]
    assert [(p["name"], p["version"], p["source"]) for p in cargo] == [
        ("constant_time_eq", "0.4.2", "pathtrace"), ("zstd-safe", "8.0.0", "pathtrace")]
    assert cargo[0]["files"] == [os.path.realpath(str(tmp_path / "bin" / "tool"))]
    keys = [(p["type"], p["name"], p["version"]) for p in inv["packages"]]
    assert keys == sorted(keys)


def test_build_inventory_carries_ident(tmp_path, rpm_ok, monkeypatch):
    monkeypatch.setattr(os, "getuid", lambda: 1000)
    monkeypatch.setattr(os, "getgid", lambda: 1001)
    monkeypatch.setattr(os, "getgroups", lambda: [1001, 5])
    inv = build_inventory(roots=[str(tmp_path)], skip=[])
    assert inv["ident"] == {"uid": 1000, "gid": 1001, "groups": [5, 1001]}


def test_build_inventory_rpm_unavailable_marks_incomplete(tmp_path, monkeypatch):
    monkeypatch.setattr(inv_mod, "rpm_packages", lambda: ([], False))
    inv = build_inventory(roots=[str(tmp_path)], skip=[])
    assert inv["complete"]["rpm"] is False


def test_build_inventory_includes_rpm_packages(tmp_path, monkeypatch):
    pkg = {"type": "rpm", "name": "glibc", "version": "1", "source": "rpmdb", "files": ["/x"]}
    monkeypatch.setattr(inv_mod, "rpm_packages", lambda: ([pkg], True))
    assert pkg in build_inventory(roots=[str(tmp_path)], skip=[])["packages"]


def test_build_inventory_auditable_beats_pathtrace_and_merges_files(tmp_path, rpm_ok):
    make_elf(tmp_path / "a", dep_v0={"packages": [{"name": "zstd-safe", "version": "8.0.0"}]})
    make_elf(tmp_path / "b", strings=[ZSTD])
    inv = build_inventory(roots=[str(tmp_path)], skip=[])
    cargo = [p for p in inv["packages"] if p["type"] == "cargo"]
    assert len(cargo) == 1
    assert cargo[0]["source"] == "auditable"
    assert cargo[0]["files"] == sorted(os.path.realpath(str(tmp_path / n)) for n in ("a", "b"))


def test_build_inventory_ignores_symlinks_and_non_regular(tmp_path, rpm_ok):
    make_elf(tmp_path / "real", strings=[ZSTD])
    os.symlink(str(tmp_path / "real"), str(tmp_path / "link"))
    os.symlink(str(tmp_path), str(tmp_path / "loop"))
    os.mkfifo(str(tmp_path / "fifo"))
    inv = build_inventory(roots=[str(tmp_path)], skip=[])
    cargo = [p for p in inv["packages"] if p["type"] == "cargo"]
    assert cargo[0]["files"] == [os.path.realpath(str(tmp_path / "real"))]


def test_build_inventory_honours_skip(tmp_path, rpm_ok):
    (tmp_path / "skipme").mkdir()
    make_elf(tmp_path / "skipme" / "t", strings=[ZSTD])
    inv = build_inventory(roots=[str(tmp_path)], skip=[str(tmp_path / "skipme")])
    assert [p for p in inv["packages"] if p["type"] == "cargo"] == []


def test_build_inventory_file_vanishing_is_tolerated(tmp_path, monkeypatch, rpm_ok):
    make_elf(tmp_path / "a", strings=[ZSTD])
    make_elf(tmp_path / "b", strings=[CTE])
    real = inv_mod.crates_in_elf

    def flaky(path):
        if path.endswith("/a"):
            raise FileNotFoundError(2, "gone", path)
        return real(path)

    monkeypatch.setattr(inv_mod, "crates_in_elf", flaky)
    inv = build_inventory(roots=[str(tmp_path)], skip=[])
    assert [p["name"] for p in inv["packages"] if p["type"] == "cargo"] == ["constant_time_eq"]
    assert inv["unreadable"] == []


def test_build_inventory_reports_unreadable_dir_and_file(tmp_path, rpm_ok):
    if os.geteuid() == 0:
        pytest.skip("root can read everything")
    locked = tmp_path / "locked"
    locked.mkdir()
    secret = tmp_path / "secret"
    make_elf(secret, strings=[ZSTD])
    os.chmod(str(locked), 0)
    os.chmod(str(secret), 0)
    try:
        inv = build_inventory(roots=[str(tmp_path)], skip=[])
    finally:
        os.chmod(str(locked), 0o755)
        os.chmod(str(secret), 0o644)
    assert inv["unreadable"] == sorted({str(locked), str(secret)})
    # neither the 0o000 file nor the 0o000 directory can be executed or loaded
    # by this user, so nothing could hide there: unreadable, but not unscanned
    assert inv["unscanned"] == []


def test_build_inventory_unreadable_file_without_exec_bit_is_not_unscanned(tmp_path, rpm_ok):
    if os.geteuid() == 0:
        pytest.skip("root can read everything")
    shadow = tmp_path / "shadow"
    shadow.write_text("x")
    os.chmod(str(shadow), 0)
    try:
        inv = build_inventory(roots=[str(tmp_path)], skip=[])
    finally:
        os.chmod(str(shadow), 0o644)
    assert inv["unreadable"] == [str(shadow)]
    assert inv["unscanned"] == []


def test_build_inventory_unreadable_file_with_exec_bit_is_unscanned(tmp_path, rpm_ok):
    if os.geteuid() == 0:
        pytest.skip("root can read everything")
    prog = tmp_path / "prog"
    make_elf(prog, strings=[ZSTD])
    os.chmod(str(prog), 0o111)  # executable but not readable
    try:
        inv = build_inventory(roots=[str(tmp_path)], skip=[])
    finally:
        os.chmod(str(prog), 0o755)
    assert inv["unreadable"] == [str(prog)]
    assert inv["unscanned"] == [str(prog)]


def test_build_inventory_file_only_others_may_execute_is_not_unscanned(tmp_path, rpm_ok):
    # like /sbin/unix_update (-rwx------ root) seen by a non-root user: execute
    # bits exist, but not for this user, who can neither run nor load it
    if os.geteuid() == 0:
        pytest.skip("root can read everything")
    prog = tmp_path / "prog"
    make_elf(prog, strings=[ZSTD])
    os.chmod(str(prog), 0o011)  # executable for group and others, not for the owner
    try:
        inv = build_inventory(roots=[str(tmp_path)], skip=[])
    finally:
        os.chmod(str(prog), 0o755)
    assert inv["unreadable"] == [str(prog)]
    assert inv["unscanned"] == []


def test_build_inventory_searchable_but_unlistable_dir_is_unscanned(tmp_path, rpm_ok):
    if os.geteuid() == 0:
        pytest.skip("root can read everything")
    hidden = tmp_path / "hidden"
    hidden.mkdir()
    make_elf(hidden / "tool", strings=[ZSTD])
    os.chmod(str(hidden), 0o100)
    try:
        inv = build_inventory(roots=[str(tmp_path)], skip=[])
    finally:
        os.chmod(str(hidden), 0o755)
    assert inv["unscanned"] == [str(hidden)]
    assert str(hidden) in inv["unreadable"]
    assert [p for p in inv["packages"] if p["type"] == "cargo"] == []


def test_build_inventory_mmap_failure_is_unscanned(tmp_path, monkeypatch, rpm_ok):
    import errno
    import mmap
    make_elf(tmp_path / "big", strings=[ZSTD])

    def failing(*args, **kwargs):
        raise OSError(errno.ENOMEM, "Cannot allocate memory")

    monkeypatch.setattr(mmap, "mmap", failing)
    inv = build_inventory(roots=[str(tmp_path)], skip=[])
    assert inv["unscanned"] == [str(tmp_path / "big")]
    assert inv["unreadable"] == [str(tmp_path / "big")]


def test_build_inventory_mmap_failure_is_unscanned_even_without_exec_bit(tmp_path, monkeypatch, rpm_ok):
    import errno
    import mmap
    big = tmp_path / "big"
    make_elf(big, strings=[ZSTD])
    os.chmod(str(big), 0o644)

    def failing(*args, **kwargs):
        raise OSError(errno.ENOMEM, "Cannot allocate memory")

    monkeypatch.setattr(mmap, "mmap", failing)
    inv = build_inventory(roots=[str(tmp_path)], skip=[])
    assert inv["unscanned"] == [str(big)]


def test_build_inventory_nothing_unscanned(tmp_path, rpm_ok):
    make_elf(tmp_path / "ok", strings=[ZSTD])
    assert build_inventory(roots=[str(tmp_path)], skip=[])["unscanned"] == []


def test_build_inventory_reads_os_release(tmp_path, monkeypatch, rpm_ok):
    rel = tmp_path / "os-release"
    rel.write_text('NAME="SLES"\nID="sles"\nVERSION_ID=15.7\n# c\n')
    monkeypatch.setattr(inv_mod, "_OS_RELEASE", str(rel))
    assert build_inventory(roots=[], skip=[])["os"] == {"id": "sles", "version_id": "15.7"}
    monkeypatch.setattr(inv_mod, "_OS_RELEASE", str(tmp_path / "missing"))
    assert build_inventory(roots=[], skip=[])["os"] == {"id": "", "version_id": ""}


def test_write_inventory_is_atomic_and_returns_inventory(tmp_path, rpm_ok):
    root = tmp_path / "root"
    root.mkdir()
    make_elf(root / "t", strings=[ZSTD])
    out = tmp_path / "inventar.json"
    inv = write_inventory(str(out), roots=[str(root)], skip=[])
    assert json.loads(out.read_text()) == inv
    assert not os.path.exists(str(out) + ".tmp")
    assert inv["packages"][0]["name"] == "zstd-safe"


def test_inventory_with_non_utf8_path_is_written(tmp_path, monkeypatch):
    odd = b"/x/\xff.so".decode("utf-8", "surrogateescape")
    pkg = {"type": "rpm", "name": "p", "version": "1", "source": "rpmdb", "files": [odd]}
    monkeypatch.setattr(inv_mod, "rpm_packages", lambda: ([pkg], True))
    out = tmp_path / "inventar.json"
    write_inventory(str(out), roots=[], skip=[])
    loaded = json.loads(out.read_text())
    assert loaded["packages"][0]["files"] == [odd]


def test_build_inventory_unsearchable_dir_does_not_crash(tmp_path, rpm_ok):
    if os.geteuid() == 0:
        pytest.skip("root can read everything")
    d = tmp_path / "d"
    d.mkdir()
    (d / "a").write_text("x")
    prog = d / "b"
    make_elf(prog, strings=[ZSTD])
    os.chmod(str(prog), 0o755)
    os.chmod(str(d), 0o444)  # listable, not searchable: lstat of the entries fails
    try:
        inv = build_inventory(roots=[str(tmp_path)], skip=[])
    finally:
        os.chmod(str(d), 0o755)
    assert str(d / "a") in inv["unreadable"]
    assert str(d / "b") in inv["unreadable"]
    assert inv["unscanned"] == []
