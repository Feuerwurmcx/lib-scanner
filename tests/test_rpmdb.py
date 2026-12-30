import os
import struct
import zlib

import pytest

from helpers.make_rpmdb import make_header, make_rpmdb, make_rpmdb_from_headers
from libscanner.pod.rpmdb import RPM_DB_DIRS, RpmDbError, RpmPackage, choose_db, parse_packages, read_db

PKGS = [
    {"name": "libcurl4", "version": "8.22.0", "release": "150700.7.33.1",
     "files": ["/usr/lib64/libcurl.so.4", "/usr/lib64/libcurl.so.4.8.0"]},
    {"name": "bash", "version": "5.2", "release": "1.1", "epoch": 2, "files": ["/bin/bash", "/etc/bash.bashrc"]},
    {"name": "meta", "version": "1", "release": "1"},
    {"name": "gpg-pubkey", "version": "1234abcd", "release": "5678"},
]
ONE = {"name": "a", "version": "1", "release": "1"}


def test_reads_packages_sorted_with_files():
    got = parse_packages(make_rpmdb(PKGS))
    assert [p.name for p in got] == ["bash", "libcurl4", "meta"]
    assert got[0] == RpmPackage("bash", "5.2", "1.1", 2, ("/bin/bash", "/etc/bash.bashrc"))
    assert got[1].epoch is None and got[1].files == tuple(PKGS[0]["files"])
    assert got[2].files == ()


def test_more_packages_than_one_slot_page():
    many = [{"name": "p%04d" % i, "version": "1", "release": "1"} for i in range(400)]
    assert len(parse_packages(make_rpmdb(many, slot_pages=2))) == 400


def test_non_utf8_file_name_is_kept():
    got = parse_packages(make_rpmdb([dict(ONE, files=[b"/x/\xff"])]))
    assert got[0].files == ("/x/\udcff",)


def _strings(tag, *values):
    return (tag, 8, len(values), b"".join(v + b"\0" for v in values))


def _ints(tag, *values):
    return (tag, 4, len(values), struct.pack(">%dI" % len(values), *values))


NVR = [(1000, 6, 1, b"a\0"), (1001, 6, 1, b"1\0"), (1002, 6, 1, b"1\0")]


def _parse_header(*extra, base=NVR):
    return parse_packages(make_rpmdb_from_headers([make_header(list(base) + list(extra))]))


def test_old_file_names_without_basenames():
    got = _parse_header(_strings(1027, b"/x/y", b"/z"))
    assert got[0].files == ("/x/y", "/z")


def test_last_entry_of_a_tag_wins():
    assert _parse_header((1000, 6, 1, b"b\0"))[0].name == "b"


@pytest.mark.parametrize("cut", [1, 16, 4096])
def test_truncated_file_raises(cut):
    with pytest.raises(RpmDbError):
        parse_packages(make_rpmdb(PKGS)[:-cut])


def test_every_shorter_file_raises():
    data = make_rpmdb(PKGS)
    for size in range(len(data)):
        with pytest.raises(RpmDbError):
            parse_packages(data[:size])


def test_every_flipped_byte_in_a_blob_raises():
    data = make_rpmdb(PKGS[:1])
    for pos in range(4096, len(data)):
        bad = bytearray(data)
        bad[pos] ^= 0xFF
        with pytest.raises(RpmDbError):
            parse_packages(bytes(bad))


@pytest.mark.parametrize("data", [b"", b"SQLite format 3\x00" + b"\0" * 4080, b"\0" * 4096])
def test_other_formats_raise(data):
    with pytest.raises(RpmDbError):
        parse_packages(data)


def _patched(data, offset, value):
    bad = bytearray(data)
    bad[offset:offset + len(value)] = value
    return bytes(bad)


def _u32(value):
    return struct.pack("<I", value)


# the slot of the first package starts at byte 32: magic, index, offset, blocks
@pytest.mark.parametrize("offset, value", [
    (4, _u32(1)),                # unknown version
    (12, _u32(0)),               # no slot page
    (12, _u32(0xFFFFFFFF)),      # more slot pages than the file holds
    (32 + 16 * 200, b"Slop"),    # wrong magic in a free slot
    (32 + 4, _u32(0)),           # used slot without index
    (32 + 4, _u32(7)),           # index differs from the blob
    (32 + 8, _u32(1)),           # blob inside the slot pages
    (32 + 12, _u32(0)),          # used slot without blocks
    (32 + 12, _u32(0xFFFFFFFF)),  # blob beyond the end of the file
    (32 + 8, _u32(0)),           # used slot looks free, but keeps index and blocks
    (32 + 16 * 200 + 4, _u32(9)),  # free slot with an index
])
def test_damaged_header_or_slot_raises(offset, value):
    with pytest.raises(RpmDbError):
        parse_packages(_patched(make_rpmdb(PKGS), offset, value))


def test_duplicate_package_index_raises():
    data = make_rpmdb([ONE])
    with pytest.raises(RpmDbError, match="twice"):
        parse_packages(_patched(data, 48, data[32:48]))


def test_too_small_slot_page_count_raises():
    many = [{"name": "p%04d" % i, "version": "1", "release": "1"} for i in range(400)]
    with pytest.raises(RpmDbError):
        parse_packages(_patched(make_rpmdb(many, slot_pages=2), 12, _u32(1)))


# rpm zeroes what it frees: anything outside the blobs of the used slots is damage
@pytest.mark.parametrize("number", range(len(PKGS)))
def test_cleared_slot_with_its_blob_still_there_raises(number):
    data = make_rpmdb(PKGS)
    with pytest.raises(RpmDbError):
        parse_packages(_patched(data, 32 + 16 * number, b"Slot" + b"\0" * 12))


def test_erased_package_and_trailing_zero_blocks_are_accepted():
    data = make_rpmdb(PKGS)
    _, _, offset, blocks = struct.unpack_from("<4sIII", data, 32)  # libcurl4, the first blob
    data = _patched(data, 32, b"Slot" + b"\0" * 12)
    data = _patched(data, offset * 16, b"\0" * (blocks * 16))
    got = parse_packages(data + b"\0" * 4096)
    assert [p.name for p in got] == ["bash", "meta"]


def test_overlapping_blobs_raise():
    # a second, complete blob inside the data of the first one, with its own slot
    inner = make_rpmdb_from_headers([make_header(NVR)])[4096:]
    inner = _patched(inner, 4, _u32(2))
    body_end = len(inner) - 12
    inner = _patched(inner, body_end, _u32(zlib.adler32(inner[:body_end])))
    # two bytes of padding put it on a block boundary
    outer = make_header(NVR + [(5000, 7, len(inner) + 2, b"\0\0" + inner)])
    data = make_rpmdb_from_headers([outer])
    start = data.index(b"BlbS", 4096 + 16)
    assert start % 16 == 0
    data = _patched(data, 48, struct.pack("<4sIII", b"Slot", 2, start // 16, len(inner) // 16))
    with pytest.raises(RpmDbError, match="overlap"):
        parse_packages(data)


@pytest.mark.parametrize("extra", [
    [_strings(1117, b"f"), _strings(1118, b"/x/"), _ints(1116, 1)],     # index behind DIRNAMES
    [_strings(1117, b"f", b"g"), _strings(1118, b"/x/"), _ints(1116, 0)],  # lengths differ
    [_strings(1117, b"f")],                                              # no DIRINDEXES
    [_ints(1116, 0)],                                                    # no BASENAMES
    [(1117, 8, 0xFFFFFFFF, b"f\0")],                                     # huge count
    [(1116, 4, 0xFFFFFFFF, b"\0\0\0\0")],                                # huge count
    [(1027, 8, 2, b"/x\0")],                                             # fewer strings than counted
    [(1003, 6, 1, b"1\0")],                                              # wrong type
    [(1003, 4, 0, b"")],                                                 # empty EPOCH
])
def test_damaged_header_blob_raises(extra):
    with pytest.raises(RpmDbError):
        _parse_header(*extra)


@pytest.mark.parametrize("missing", [0, 1, 2])
def test_package_without_name_version_or_release_raises(missing):
    with pytest.raises(RpmDbError):
        _parse_header(base=NVR[:missing] + NVR[missing + 1:])


@pytest.mark.parametrize("header", [
    b"",
    struct.pack(">II", 0xFFFFFFFF, 0),
    make_header(NVR) + b"\0",                       # longer than il and dl say
    struct.pack(">IIIIII", 1, 1, 1000, 6, 9, 1) + b"\0",  # offset behind the data
    struct.pack(">IIIIII", 1, 1, 1000, 6, 0, 1) + b"a",   # string without NUL
])
def test_malformed_header_blob_raises(header):
    with pytest.raises(RpmDbError):
        parse_packages(make_rpmdb_from_headers([header]))


@pytest.mark.parametrize("packages", [[], [PKGS[3]]])
def test_database_without_packages_raises(packages):
    with pytest.raises(RpmDbError):
        parse_packages(make_rpmdb(packages))


def test_choose_db():
    a, b = RPM_DB_DIRS
    assert choose_db([(a, ["Index.db", "Packages.db"]), (b, None)]) == a + "/Packages.db"
    assert choose_db([(a, None), (b, ["Packages.db"])]) == b + "/Packages.db"
    assert choose_db([(a, []), (b, ["Packages.db"])]) == b + "/Packages.db"


@pytest.mark.parametrize("first", [["rpmdb.sqlite"], ["Packages"], ["Packages.db", "rpmdb.sqlite"]])
def test_choose_db_never_skips_another_format(first):
    with pytest.raises(RpmDbError):
        choose_db([(RPM_DB_DIRS[0], first), (RPM_DB_DIRS[1], ["Packages.db"])])


def test_choose_db_index_without_packages_raises():
    # the database belongs here but is gone: one further down would be stale
    with pytest.raises(RpmDbError):
        choose_db([(RPM_DB_DIRS[0], ["Index.db"]), (RPM_DB_DIRS[1], ["Packages.db"])])


def test_choose_db_without_any_database_raises():
    with pytest.raises(RpmDbError):
        choose_db([(d, None) for d in RPM_DB_DIRS])


def test_read_db_uses_the_first_directory_with_a_database(tmp_path):
    (tmp_path / "Packages.db").write_bytes(make_rpmdb([ONE]))
    got = read_db([str(tmp_path / "missing"), str(tmp_path)])
    assert [p.name for p in got] == ["a"]


def test_read_db_does_not_pass_another_format_for_an_older_database(tmp_path):
    first, second = tmp_path / "first", tmp_path / "second"
    first.mkdir()
    second.mkdir()
    (first / "rpmdb.sqlite").write_bytes(b"SQLite format 3\0")
    (second / "Packages.db").write_bytes(make_rpmdb([ONE]))
    with pytest.raises(RpmDbError):
        read_db([str(first), str(second)])


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads everything")
@pytest.mark.parametrize("target", ["Packages.db", "."])
def test_read_db_unreadable_raises(tmp_path, target):
    (tmp_path / "Packages.db").write_bytes(make_rpmdb([ONE]))
    path = tmp_path / target
    mode = path.stat().st_mode
    path.chmod(0)
    try:
        with pytest.raises(RpmDbError):
            read_db([str(tmp_path)])
    finally:
        path.chmod(mode)
