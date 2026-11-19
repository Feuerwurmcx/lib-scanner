import errno
import mmap
import struct
import zlib

import pytest

from helpers.make_elf import make_elf
from libscanner.pod.elfcrates import crates_in_elf

PATH_ZSTD = b"/root/.cargo/registry/src/index.crates.io-6f17d22bba15001f/zstd-safe-8.0.0/src/lib.rs"


def test_auditable_section(tmp_path):
    make_elf(tmp_path / "a", dep_v0={"packages": [{"name": "zstd-safe", "version": "8.0.0"},
                                                    {"name": "cc", "version": "1.0.0", "kind": "build"}]})
    assert crates_in_elf(str(tmp_path / "a")) == ([("zstd-safe", "8.0.0")], "auditable")


def test_auditable_wins_over_path_strings(tmp_path):
    make_elf(tmp_path / "a", dep_v0={"packages": [{"name": "foo", "version": "1.0.0"}]}, strings=[PATH_ZSTD])
    assert crates_in_elf(str(tmp_path / "a")) == ([("foo", "1.0.0")], "auditable")


def test_auditable_sorted_and_deduplicated(tmp_path):
    make_elf(tmp_path / "a", dep_v0={"packages": [{"name": "b", "version": "1.0.0"},
                                                    {"name": "a", "version": "2.0.0", "kind": "runtime"},
                                                    {"name": "b", "version": "1.0.0"}]})
    assert crates_in_elf(str(tmp_path / "a")) == ([("a", "2.0.0"), ("b", "1.0.0")], "auditable")


def test_pathtrace(tmp_path):
    make_elf(tmp_path / "b", strings=[PATH_ZSTD, b"/x/registry/src/idx/constant_time_eq-0.4.2/src/lib.rs"])
    assert crates_in_elf(str(tmp_path / "b")) == (
        [("constant_time_eq", "0.4.2"), ("zstd-safe", "8.0.0")], "pathtrace")


def test_prerelease_version(tmp_path):
    make_elf(tmp_path / "c", strings=[b"/x/registry/src/idx/foo-1.2.3-rc.1/src/lib.rs"])
    assert crates_in_elf(str(tmp_path / "c")) == ([("foo", "1.2.3-rc.1")], "pathtrace")


def test_non_elf_and_plain_elf(tmp_path):
    (tmp_path / "t").write_text("registry/src/idx/foo-1.2.3/src/")
    make_elf(tmp_path / "e")
    assert crates_in_elf(str(tmp_path / "t")) == ([], "")
    assert crates_in_elf(str(tmp_path / "e")) == ([], "")


def test_truncated_elf_does_not_raise(tmp_path):
    (tmp_path / "x").write_bytes(b"\x7fELF" + b"\x02\x01\x01\x00" + b"\x00\x00")
    assert crates_in_elf(str(tmp_path / "x")) == ([], "")


def test_empty_file(tmp_path):
    (tmp_path / "x").write_bytes(b"")
    assert crates_in_elf(str(tmp_path / "x")) == ([], "")


def test_bad_zlib_falls_back_to_pathtrace(tmp_path):
    make_elf(tmp_path / "x", raw_dep_v0=b"not zlib", strings=[PATH_ZSTD])
    assert crates_in_elf(str(tmp_path / "x")) == ([("zstd-safe", "8.0.0")], "pathtrace")


def test_bad_json_falls_back_to_pathtrace(tmp_path):
    make_elf(tmp_path / "x", raw_dep_v0=zlib.compress(b"{nope"), strings=[PATH_ZSTD])
    assert crates_in_elf(str(tmp_path / "x")) == ([("zstd-safe", "8.0.0")], "pathtrace")


def test_wrong_json_shape_falls_back_to_pathtrace(tmp_path):
    make_elf(tmp_path / "x", dep_v0={"packages": [{"name": "a"}]}, strings=[PATH_ZSTD])
    assert crates_in_elf(str(tmp_path / "x")) == ([("zstd-safe", "8.0.0")], "pathtrace")
    make_elf(tmp_path / "y", dep_v0={"packages": "x"}, strings=[PATH_ZSTD])
    assert crates_in_elf(str(tmp_path / "y")) == ([("zstd-safe", "8.0.0")], "pathtrace")


def test_malformed_section_table_falls_back_to_pathtrace(tmp_path):
    p = tmp_path / "x"
    make_elf(p, dep_v0={"packages": [{"name": "foo", "version": "1.0.0"}]}, strings=[PATH_ZSTD])
    data = bytearray(p.read_bytes())
    struct.pack_into("<Q", data, 40, 10 ** 12)  # e_shoff far beyond the file
    p.write_bytes(bytes(data))
    assert crates_in_elf(str(p)) == ([("zstd-safe", "8.0.0")], "pathtrace")


def test_non_elf64_goes_straight_to_pathtrace(tmp_path):
    p = tmp_path / "x"
    p.write_bytes(b"\x7fELF\x01\x01\x01" + b"\x00" * 40 + PATH_ZSTD + b"\x00")
    assert crates_in_elf(str(p)) == ([("zstd-safe", "8.0.0")], "pathtrace")


def _patched(tmp_path, offset, value, fmt="<Q"):
    p = tmp_path / "x"
    make_elf(p, dep_v0={"packages": [{"name": "foo", "version": "1.0.0"}]}, strings=[PATH_ZSTD])
    data = bytearray(p.read_bytes())
    shoff = struct.unpack_from("<Q", data, 40)[0]
    struct.pack_into(fmt, data, shoff + offset, value)
    p.write_bytes(bytes(data))
    return str(p)


def test_oversized_section_size_falls_back(tmp_path):
    # section 1 (.dep-v0): sh_size at +32 within the header
    path = _patched(tmp_path, 64 + 32, 2 ** 63 + 5)
    assert crates_in_elf(path) == ([("zstd-safe", "8.0.0")], "pathtrace")


def test_section_beyond_file_falls_back(tmp_path):
    path = _patched(tmp_path, 64 + 24, 10 ** 6)  # sh_offset beyond the file
    assert crates_in_elf(path) == ([("zstd-safe", "8.0.0")], "pathtrace")


def test_deeply_nested_json_falls_back(tmp_path):
    make_elf(tmp_path / "x", raw_dep_v0=zlib.compress(b"[" * 200000), strings=[PATH_ZSTD])
    assert crates_in_elf(str(tmp_path / "x")) == ([("zstd-safe", "8.0.0")], "pathtrace")


def test_mmap_failure_is_not_swallowed(tmp_path, monkeypatch):
    make_elf(tmp_path / "x", strings=[PATH_ZSTD])

    def failing(*args, **kwargs):
        raise OSError(errno.ENOMEM, "Cannot allocate memory")

    monkeypatch.setattr(mmap, "mmap", failing)
    with pytest.raises(OSError):
        crates_in_elf(str(tmp_path / "x"))
