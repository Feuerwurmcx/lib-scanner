"""Write minimal ELF64 little-endian files for tests."""
import json
import struct
import zlib
from typing import Optional, Sequence


def make_elf(path, dep_v0=None, strings=(), raw_dep_v0=None):
    # type: (object, Optional[dict], Sequence[bytes], Optional[bytes]) -> None
    """ELF64-LE with a section table: .shstrtab, optionally .dep-v0 and .rodata.

    ``dep_v0`` is stored zlib-compressed JSON; ``raw_dep_v0`` is stored as given
    (to build damaged sections).
    """
    sections = []  # (name, bytes)
    if raw_dep_v0 is not None:
        sections.append((b".dep-v0", raw_dep_v0))
    elif dep_v0 is not None:
        sections.append((b".dep-v0", zlib.compress(json.dumps(dep_v0).encode("utf-8"))))
    if strings:
        sections.append((b".rodata", b"\x00".join(strings) + b"\x00"))

    shstrtab = b"\x00"
    name_off = {}
    for name, _ in sections + [(b".shstrtab", b"")]:
        name_off[name] = len(shstrtab)
        shstrtab += name + b"\x00"
    sections.append((b".shstrtab", shstrtab))

    body = b""
    headers = [struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)]
    for name, data in sections:
        offset = 64 + len(body)
        headers.append(struct.pack("<IIQQQQIIQQ", name_off[name], 3 if name == b".shstrtab" else 1,
                                   0, 0, offset, len(data), 0, 0, 1, 0))
        body += data
    shoff = 64 + len(body)
    ident = b"\x7fELF" + bytes([2, 1, 1]) + b"\x00" * 9
    header = ident + struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, 0, shoff, 0, 64, 0, 0, 64,
                                 len(headers), len(headers) - 1)
    with open(str(path), "wb") as fh:
        fh.write(header + body + b"".join(headers))
