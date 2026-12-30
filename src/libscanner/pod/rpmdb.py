"""Reader for the rpm package database ``Packages.db`` (ndb format).

For images without the ``rpm`` program. A damaged, truncated or foreign file
raises :class:`RpmDbError` and never yields a shorter package list: a missing
package would later allow a finding to be closed.

Stdlib only, Python 3.8 compatible (runs inside the pod).
"""
import os
import struct
import zlib
from typing import Dict, List, NamedTuple, Optional, Sequence, Tuple

RPM_DB_DIRS = ("/usr/lib/sysimage/rpm", "/var/lib/rpm")

_DB_NAME = "Packages.db"
_OTHER_FORMATS = ("Packages", "rpmdb.sqlite")  # bdb, sqlite
_INDEX_NAME = "Index.db"  # ndb: the index that belongs to Packages.db
_IGNORED = {"gpg-pubkey"}

# the file is little-endian, a header blob inside it big-endian
_FILE_HEADER = struct.Struct("<4sIIII12x")  # magic, version, generation, slot pages, next index
_SLOT = struct.Struct("<4sIII")  # magic, package index, block offset, block count
_BLOB_HEAD = struct.Struct("<4sIII")  # magic, package index, generation, length
_BLOB_TAIL = struct.Struct("<II4s")  # adler32, length, magic
_BLOCK = 16
_PAGE = 4096

_HEADER_INTRO = struct.Struct(">II")  # entry count, data length
_HEADER_ENTRY = struct.Struct(">IIII")  # tag, type, offset, count
_INT32, _STRING, _STRING_ARRAY = 4, 6, 8
_NAME, _VERSION, _RELEASE, _EPOCH = 1000, 1001, 1002, 1003
_OLDFILENAMES, _DIRINDEXES, _BASENAMES, _DIRNAMES = 1027, 1116, 1117, 1118


class RpmDbError(ValueError):
    """The package database cannot be read completely."""


class RpmPackage(NamedTuple):
    name: str
    version: str
    release: str
    epoch: Optional[int]
    files: Tuple[str, ...]


def _blobs(data):
    # type: (bytes) -> List[bytes]
    """The header blob of every used slot, each one verified."""
    if len(data) < _FILE_HEADER.size or len(data) % _BLOCK:
        raise RpmDbError("truncated package database")
    magic, version, _, pages, _ = _FILE_HEADER.unpack_from(data)
    if magic != b"RpmP" or version != 0:
        raise RpmDbError("not an ndb package database")
    slot_end = pages * _PAGE
    if not pages or slot_end > len(data):
        raise RpmDbError("slot pages do not fit in the file")

    blobs = []  # type: List[bytes]
    spans = []  # type: List[Tuple[int, int]]
    seen = set()  # type: set
    for pos in range(_FILE_HEADER.size, slot_end, _SLOT.size):
        magic, index, offset, count = _SLOT.unpack_from(data, pos)
        if magic != b"Slot":
            raise RpmDbError("bad slot magic at byte %d" % pos)
        if not offset:
            if index or count:  # rpm clears all three when it frees a slot
                raise RpmDbError("damaged free slot at byte %d" % pos)
            continue
        if not index or not count or offset < pages * (_PAGE // _BLOCK) or (offset + count) * _BLOCK > len(data):
            raise RpmDbError("bad slot at byte %d" % pos)
        if index in seen:
            raise RpmDbError("package index %d used twice" % index)
        seen.add(index)
        blobs.append(_blob(data, index, offset * _BLOCK, count))
        spans.append((offset * _BLOCK, (offset + count) * _BLOCK))
    _check_free_space(data, slot_end, spans)
    return blobs


def _check_free_space(data, slot_end, spans):
    # type: (bytes, int, List[Tuple[int, int]]) -> None
    """Blobs must not overlap, and all space between and behind them is zero.

    rpm zeroes what it frees. Anything else there belongs to a package that no
    slot points to any more (a cleared slot, a slot page count that is too
    small).
    """
    free = slot_end
    for start, end in sorted(spans) + [(len(data), len(data))]:
        if start < free:
            raise RpmDbError("blobs overlap at byte %d" % start)
        if any(data[free:start]):
            raise RpmDbError("data outside the used slots behind byte %d" % free)
        free = end


def _blob(data, index, start, count):
    # type: (bytes, int, int, int) -> bytes
    tail = start + count * _BLOCK - _BLOB_TAIL.size
    magic, blob_index, _, length = _BLOB_HEAD.unpack_from(data, start)
    if magic != b"BlbS" or blob_index != index:
        raise RpmDbError("bad blob head for package index %d" % index)
    if count != (_BLOB_HEAD.size + length + _BLOB_TAIL.size + _BLOCK - 1) // _BLOCK:
        raise RpmDbError("blob length does not match its slot (package index %d)" % index)
    checksum, tail_length, tail_magic = _BLOB_TAIL.unpack_from(data, tail)
    if tail_magic != b"BlbE" or tail_length != length:
        raise RpmDbError("bad blob tail for package index %d" % index)
    if checksum != zlib.adler32(data[start:tail]):
        raise RpmDbError("checksum error for package index %d" % index)
    end = start + _BLOB_HEAD.size + length
    if any(data[end:tail]):
        raise RpmDbError("bad blob padding for package index %d" % index)
    return data[start + _BLOB_HEAD.size:end]


class _Header:
    """The tags of one header blob."""

    def __init__(self, blob):
        # type: (bytes) -> None
        entries, size = _HEADER_INTRO.unpack_from(blob)
        start = _HEADER_INTRO.size + _HEADER_ENTRY.size * entries
        if len(blob) != start + size:
            raise RpmDbError("header length does not match its contents")
        self._store = blob[start:]
        self._tags = {}  # type: Dict[int, Tuple[int, int, int]]
        for pos in range(_HEADER_INTRO.size, start, _HEADER_ENTRY.size):
            tag, type_, offset, count = _HEADER_ENTRY.unpack_from(blob, pos)
            self._tags[tag] = (type_, offset, count)  # the last entry wins

    def __contains__(self, tag):
        # type: (int) -> bool
        return tag in self._tags

    def _entry(self, tag, wanted):
        # type: (int, int) -> Tuple[int, int]
        """Offset and count of a tag; every value needs at least one byte."""
        type_, offset, count = self._tags[tag]
        if type_ != wanted or offset > len(self._store) or count > len(self._store) - offset:
            raise RpmDbError("bad header entry for tag %d" % tag)
        return offset, count

    def _split(self, tag, offset, count):
        # type: (int, int, int) -> List[str]
        parts = self._store[offset:].split(b"\0", count)
        if len(parts) <= count:
            raise RpmDbError("unterminated text in tag %d" % tag)
        return [p.decode("utf-8", errors="surrogateescape") for p in parts[:count]]

    def strings(self, tag):
        # type: (int) -> List[str]
        """A string array; empty if the tag is missing."""
        if tag not in self:
            return []
        offset, count = self._entry(tag, _STRING_ARRAY)
        return self._split(tag, offset, count)

    def numbers(self, tag):
        # type: (int) -> List[int]
        """A u32 list; empty if the tag is missing."""
        if tag not in self:
            return []
        offset, count = self._entry(tag, _INT32)
        # struct.error if the list runs past the data
        return list(struct.unpack_from(">%dI" % count, self._store, offset))

    def text(self, tag):
        # type: (int) -> str
        """A required, non-empty string."""
        if tag not in self:
            raise RpmDbError("package without tag %d" % tag)
        offset, _ = self._entry(tag, _STRING)
        value = self._split(tag, offset, 1)[0]
        if not value:
            raise RpmDbError("package with empty tag %d" % tag)
        return value


def _files(header):
    # type: (_Header) -> Tuple[str, ...]
    names = header.strings(_BASENAMES)
    dirs = header.strings(_DIRNAMES)
    indexes = header.numbers(_DIRINDEXES)
    if len(names) != len(indexes):
        raise RpmDbError("BASENAMES and DIRINDEXES differ in length")
    if _BASENAMES not in header:
        return tuple(header.strings(_OLDFILENAMES))  # very old packages
    return tuple(dirs[i] + name for i, name in zip(indexes, names))


def _package(blob):
    # type: (bytes) -> RpmPackage
    header = _Header(blob)
    epoch = None  # type: Optional[int]
    if _EPOCH in header:
        epoch = header.numbers(_EPOCH)[0]
    return RpmPackage(header.text(_NAME), header.text(_VERSION), header.text(_RELEASE),
                      epoch, _files(header))


def parse_packages(data):
    # type: (bytes) -> List[RpmPackage]
    """All packages of a ``Packages.db``, sorted by name, version, release."""
    try:
        packages = [_package(blob) for blob in _blobs(data)]
    except (struct.error, IndexError) as exc:
        raise RpmDbError("damaged package database: %s" % exc)
    packages = [p for p in packages if p.name not in _IGNORED]
    if not packages:
        raise RpmDbError("package database without a single package")
    return sorted(packages, key=lambda p: (p.name, p.version, p.release))


def choose_db(listings):
    # type: (Sequence[Tuple[str, Optional[Sequence[str]]]]) -> str
    """Path of the ``Packages.db``; ``listings`` holds (directory, file names or None).

    A directory with a database of another format, or with the index of a
    missing ``Packages.db``, ends the search: a ``Packages.db`` further down
    would be a stale leftover.
    """
    for directory, names in listings:
        if names is None:
            continue
        other = sorted(set(names).intersection(_OTHER_FORMATS))
        if other:
            raise RpmDbError("unsupported package database: %s/%s" % (directory, other[0]))
        if _DB_NAME in names:
            return "%s/%s" % (directory, _DB_NAME)
        if _INDEX_NAME in names:
            raise RpmDbError("%s/%s is missing" % (directory, _DB_NAME))
    raise RpmDbError("no package database found")


def read_db(dirs=RPM_DB_DIRS):
    # type: (Sequence[str]) -> List[RpmPackage]
    """The packages of the first database below ``dirs``."""
    try:
        listings = []  # type: List[Tuple[str, Optional[List[str]]]]
        for directory in dirs:
            try:
                listings.append((directory, os.listdir(directory)))
            except FileNotFoundError:
                listings.append((directory, None))
        with open(choose_db(listings), "rb") as fh:
            data = fh.read()
    except OSError as exc:
        raise RpmDbError("cannot read the package database: %s" % exc)
    return parse_packages(data)
