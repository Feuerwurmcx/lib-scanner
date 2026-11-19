"""Find Rust crates inside ELF binaries.

Two sources: the ``.dep-v0`` section written by cargo-auditable ("auditable",
ELF64 little-endian only) and, if that is missing or damaged, crate source
paths left in the binary by the compiler ("pathtrace").

Stdlib only, Python 3.8 compatible (runs inside the pod).
"""
import json
import mmap
import os
import re
import struct
import zlib
from typing import List, Optional, Set, Tuple

_PATHTRACE = re.compile(
    rb"registry/src/[^/\x00]{1,80}/([A-Za-z0-9_][A-Za-z0-9_-]*?)-(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?)/"
)
_MAX_SECTION = 256 * 1024 * 1024  # upper bound for a decompressed .dep-v0


class _Malformed(Exception):
    pass


def _read_at(fh, offset, size):
    # type: (object, int, int) -> bytes
    if offset < 0 or size < 0 or size > _MAX_SECTION:
        raise _Malformed()
    if offset + size > os.fstat(fh.fileno()).st_size:  # type: ignore
        raise _Malformed()
    fh.seek(offset)  # type: ignore
    data = fh.read(size)  # type: ignore
    if len(data) != size:
        raise _Malformed()
    return data


def _section_header(fh, shoff, index):
    # type: (object, int, int) -> Tuple[int, int, int]
    """(name offset, file offset, size) of section ``index``."""
    raw = _read_at(fh, shoff + 64 * index, 64)
    name, _type, _flags, _addr, offset, size = struct.unpack_from("<IIQQQQ", raw)
    return name, offset, size


def _dep_v0(fh):
    # type: (object) -> Optional[bytes]
    """Raw .dep-v0 bytes of an ELF64-LE file; None if the section is absent."""
    head = _read_at(fh, 0, 64)
    if head[4] != 2 or head[5] != 1:
        return None
    shoff, = struct.unpack_from("<Q", head, 40)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", head, 58)
    if shoff == 0 or shnum == 0:
        return None
    if shentsize != 64 or shstrndx >= shnum:
        raise _Malformed()
    _n, stroff, strsize = _section_header(fh, shoff, shstrndx)
    if strsize > 16 * 1024 * 1024:
        raise _Malformed()
    names = _read_at(fh, stroff, strsize)
    for i in range(shnum):
        name_off, offset, size = _section_header(fh, shoff, i)
        end = names.find(b"\x00", name_off)
        if name_off < len(names) and end != -1 and names[name_off:end] == b".dep-v0":
            return _read_at(fh, offset, size)
    return None


def _parse_dep_v0(raw):
    # type: (bytes) -> List[Tuple[str, str]]
    try:
        dec = zlib.decompressobj()
        text = dec.decompress(raw, _MAX_SECTION)
        if dec.unconsumed_tail:
            raise _Malformed()
        doc = json.loads(text.decode("utf-8"))
        packages = doc["packages"]
        if not isinstance(packages, list):
            raise _Malformed()
        crates = set()  # type: Set[Tuple[str, str]]
        for entry in packages:
            name, version = entry["name"], entry["version"]
            if not isinstance(name, str) or not isinstance(version, str) or not name or not version:
                raise _Malformed()
            if entry.get("kind") == "build":
                continue
            crates.add((name, version))
        return sorted(crates)
    except (zlib.error, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise _Malformed()


def _pathtrace(fh):
    # type: (object) -> List[Tuple[str, str]]
    try:
        mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)  # type: ignore
    except ValueError:  # empty file
        return []
    # any other failure (OSError) propagates: the file was not scanned
    try:
        found = {
            (m.group(1).decode("ascii"), m.group(2).decode("ascii"))
            for m in _PATHTRACE.finditer(mm)
        }
    finally:
        mm.close()
    return sorted(found)


def crates_in_elf(path):
    # type: (str) -> Tuple[List[Tuple[str, str]], str]
    """Crates compiled into an ELF file and where they were found.

    Second value: ``"auditable"``, ``"pathtrace"`` or ``""`` (nothing found, or
    not an ELF file). Raises OSError if the file cannot be opened, read or
    mapped: it was not scanned.
    """
    with open(path, "rb") as fh:
        if fh.read(4) != b"\x7fELF":
            return [], ""
        try:
            raw = _dep_v0(fh)
            if raw is not None:
                return _parse_dep_v0(raw), "auditable"
        except OSError:
            raise
        except Exception:  # noqa: BLE001 - any damage in untrusted bytes: path trace
            pass
        found = _pathtrace(fh)
    return (found, "pathtrace") if found else ([], "")
