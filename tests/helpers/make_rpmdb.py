"""Build a small ndb ``Packages.db`` from the format description.

Deliberately independent of the reader under test (no import from libscanner).
"""
import struct
import zlib
from typing import List, Sequence, Tuple

_STRING, _INT32, _STRING_ARRAY = 6, 4, 8
_NAME, _VERSION, _RELEASE, _EPOCH = 1000, 1001, 1002, 1003
_DIRINDEXES, _BASENAMES, _DIRNAMES = 1116, 1117, 1118


def _bytes(value):
    return value if isinstance(value, bytes) else value.encode("utf-8")


def make_header(entries: Sequence[Tuple[int, int, int, bytes]]) -> bytes:
    """A header blob from (tag, type, count, raw data) entries."""
    index = b""
    store = b""
    for tag, type_, count, raw in entries:
        if type_ == _INT32:
            store += b"\0" * (-len(store) % 4)
        index += struct.pack(">IIII", tag, type_, len(store), count)
        store += raw
    return struct.pack(">II", len(entries), len(store)) + index + store


def _package_header(package):
    entries = []
    for tag, key in ((_NAME, "name"), (_VERSION, "version"), (_RELEASE, "release")):
        if key in package:
            entries.append((tag, _STRING, 1, _bytes(package[key]) + b"\0"))
    if "epoch" in package:
        entries.append((_EPOCH, _INT32, 1, struct.pack(">I", package["epoch"])))
    files = [_bytes(f) for f in package.get("files", ())]
    if files:
        dirs = []  # type: List[bytes]
        bases = []
        indexes = []
        for path in files:
            cut = path.rindex(b"/") + 1
            if path[:cut] not in dirs:
                dirs.append(path[:cut])
            indexes.append(dirs.index(path[:cut]))
            bases.append(path[cut:])
        entries.append((_DIRINDEXES, _INT32, len(indexes), struct.pack(">%dI" % len(indexes), *indexes)))
        entries.append((_BASENAMES, _STRING_ARRAY, len(bases), b"".join(b + b"\0" for b in bases)))
        entries.append((_DIRNAMES, _STRING_ARRAY, len(dirs), b"".join(d + b"\0" for d in dirs)))
    return make_header(entries)


def make_rpmdb_from_headers(headers: Sequence[bytes], slot_pages: int = 1) -> bytes:
    """A database holding the given header blobs, package index 1, 2, ..."""
    slot_count = slot_pages * 256 - 2  # the file header takes the first two
    assert len(headers) <= slot_count
    slots = []
    blobs = b""
    offset = slot_pages * 256
    for index, header in enumerate(headers, 1):
        blocks = (16 + len(header) + 12 + 15) // 16
        body = struct.pack("<4sIII", b"BlbS", index, 1, len(header)) + header
        body += b"\0" * (blocks * 16 - 12 - len(body))
        blobs += body + struct.pack("<II4s", zlib.adler32(body), len(header), b"BlbE")
        slots.append(struct.pack("<4sIII", b"Slot", index, offset, blocks))
        offset += blocks
    slots += [struct.pack("<4sIII", b"Slot", 0, 0, 0)] * (slot_count - len(slots))
    head = struct.pack("<4sIIII12x", b"RpmP", 0, 1, slot_pages, len(headers) + 1)
    return head + b"".join(slots) + blobs


def make_rpmdb(packages: Sequence[dict], slot_pages: int = 1) -> bytes:
    return make_rpmdb_from_headers([_package_header(p) for p in packages], slot_pages)
