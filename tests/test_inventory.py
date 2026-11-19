import os
import subprocess

import pytest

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
    out = FILES_OUT if "[" in argv[-1] else LIST_OUT
    return _result(out.encode("utf-8"))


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
    assert rpm_packages(run=raise_file_not_found) == ([], False)


def test_rpm_nonzero_exit_is_incomplete():
    assert rpm_packages(run=fake_rpm_exit_1) == ([], False)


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
