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


PT_LOAD = 1
PT_INTERP = 3


def make_elf_interp(path, interp=b"/lib64/ld-linux-x86-64.so.2", elfclass=64, little=True):
    # type: (object, Optional[bytes], int, bool) -> None
    """ELF executable with a program header table: one PT_LOAD and, unless
    ``interp`` is None, a PT_INTERP pointing at ``interp`` (NUL-terminated)."""
    e = "<" if little else ">"
    if elfclass == 64:
        ehsize, phentsize = 64, 56
    else:
        ehsize, phentsize = 52, 32
    phdrs = [(PT_LOAD, 0, 0)]
    data = b""
    if interp is not None:
        data = interp + b"\x00"
    phnum = len(phdrs) + (1 if interp is not None else 0)
    data_off = ehsize + phnum * phentsize
    if interp is not None:
        phdrs.append((PT_INTERP, data_off, len(data)))

    ident = b"\x7fELF" + bytes([2 if elfclass == 64 else 1, 1 if little else 2, 1]) + b"\x00" * 9
    machine = 62 if elfclass == 64 else 3
    if elfclass == 64:
        header = ident + struct.pack(e + "HHIQQQIHHHHHH", 2, machine, 1, 0, ehsize, 0, 0, ehsize,
                                     phentsize, phnum, 64, 0, 0)
        table = b"".join(struct.pack(e + "IIQQQQQQ", t, 4, off, 0, 0, size, size, 1)
                         for t, off, size in phdrs)
    else:
        header = ident + struct.pack(e + "HHIIIIIHHHHHH", 2, machine, 1, 0, ehsize, 0, 0, ehsize,
                                     phentsize, phnum, 40, 0, 0)
        table = b"".join(struct.pack(e + "IIIIIIII", t, off, 0, 0, size, size, 4, 1)
                         for t, off, size in phdrs)
    with open(str(path), "wb") as fh:
        fh.write(header + table + data)
