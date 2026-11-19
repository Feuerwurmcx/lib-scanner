"""Sub-commands of ``lsrec.py``: run, probe, snapshot, inventory.

The kit directory is the directory that holds ``lsrec.py`` (``/lsrec`` in the
pod); this file lives at ``<kit>/libscanner/pod/main.py``. Stdlib only,
Python 3.8 compatible.
"""
import json
import os
import signal
import struct
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

from .inventory import write_inventory
from .run import log, run_traced

SNAPSHOT_TIMEOUT = 30.0
EXIT_USAGE = 2
EXIT_UNHEALTHY = 3
_PT_INTERP = 3

USAGE = ("usage: lsrec.py run -- CMD... | probe --out FILE -- CMD... | snapshot | "
         "inventory --out FILE")


def default_kit_dir():
    # type: () -> str
    return os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def read_interp(path):
    # type: (str) -> Optional[str]
    """Program interpreter from the PT_INTERP header of an ELF file (None: static).

    Raises ValueError for files that are not well-formed ELF.
    """
    with open(path, "rb") as f:
        data = f.read()
    if len(data) < 16 or data[:4] != b"\x7fELF":
        raise ValueError("%s: not an ELF file" % path)
    elfclass, order = data[4], data[5]
    if order not in (1, 2) or elfclass not in (1, 2):
        raise ValueError("%s: unknown ELF class or byte order" % path)
    e = "<" if order == 1 else ">"
    try:
        if elfclass == 2:
            phoff, = struct.unpack_from(e + "Q", data, 32)
            phentsize, phnum = struct.unpack_from(e + "HH", data, 54)
            ph_fmt, need = e + "IIQ8x8xQ", 40
        else:
            phoff, = struct.unpack_from(e + "I", data, 28)
            phentsize, phnum = struct.unpack_from(e + "HH", data, 42)
            ph_fmt, need = e + "II8xI", 20
    except struct.error:
        raise ValueError("%s: truncated ELF header" % path)
    if phnum == 0:
        return None
    if phentsize < need:
        raise ValueError("%s: bad program header size" % path)
    for i in range(phnum):
        off = phoff + i * phentsize
        if off + need > len(data):
            raise ValueError("%s: program header table outside the file" % path)
        if elfclass == 2:
            p_type, _flags, p_offset, p_filesz = struct.unpack_from(ph_fmt, data, off)
        else:
            p_type, p_offset, p_filesz = struct.unpack_from(ph_fmt, data, off)
        if p_type != _PT_INTERP:
            continue
        if p_filesz == 0 or p_offset + p_filesz > len(data):
            raise ValueError("%s: PT_INTERP outside the file" % path)
        raw = data[p_offset:p_offset + p_filesz].split(b"\x00", 1)[0]
        if not raw:
            raise ValueError("%s: empty PT_INTERP" % path)
        return os.fsdecode(raw)
    return None


def strace_command(kit_dir):
    # type: (str) -> List[str]
    """How to start the kit's strace: through the loader when the kit brings libraries."""
    strace = os.path.join(kit_dir, "bin", "strace")
    lib = os.path.join(kit_dir, "lib")
    try:
        has_libs = bool(os.listdir(lib))
    except OSError:
        has_libs = False
    if not has_libs:
        return [strace]
    interp = read_interp(strace)
    if interp is None:
        return [strace]
    return [interp, "--library-path", lib, strace]


def _strace_or_direct(kit_dir):
    # type: (str) -> List[str]
    try:
        return strace_command(kit_dir)
    except (OSError, ValueError) as e:
        # Starting it directly fails visibly (strace_exit != 0) if it cannot run.
        log("cannot read program interpreter of strace (%s); starting it directly" % e)
        return [os.path.join(kit_dir, "bin", "strace")]


def _write_pid(path):
    # type: (str) -> None
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.write("%d\n" % os.getpid())
    os.replace(tmp, path)


def observation_path(kit_dir):
    # type: (str) -> str
    """The observation file ``run`` writes and ``snapshot`` waits for."""
    return os.path.join(kit_dir, "run", "beobachtet.json")


def cmd_run(kit_dir, cmd):
    # type: (str, List[str]) -> int
    run_dir = os.path.join(kit_dir, "run")
    try:
        os.makedirs(run_dir, exist_ok=True)
        _write_pid(os.path.join(run_dir, "recorder.pid"))
    except OSError as e:
        log("cannot write recorder.pid: %s" % e)
    return run_traced(cmd, observation_path(kit_dir), _strace_or_direct(kit_dir))


def _healthy(path):
    # type: (str) -> bool
    try:
        with open(path) as f:
            data = json.load(f)
        h = data["health"]
        return (h["unparsed"] == 0 and h["unresolved"] == 0 and h["pipe_broken"] is False
                and len(data["events"]) > 0)
    except (OSError, ValueError, KeyError, TypeError):
        return False


def cmd_probe(kit_dir, out, cmd):
    # type: (str, str, List[str]) -> int
    run_traced(cmd, out, _strace_or_direct(kit_dir), source="probe")
    if _healthy(out):
        return 0
    log("probe trace %s is not healthy" % out)
    return EXIT_UNHEALTHY


def _stamp(path):
    # type: (str) -> Optional[tuple]
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (st.st_ino, st.st_mtime_ns)


def cmd_snapshot(kit_dir):
    # type: (str) -> int
    run_dir = os.path.join(kit_dir, "run")
    try:
        with open(os.path.join(run_dir, "recorder.pid")) as f:
            pid = int(f.read().strip())
        if pid <= 0:
            raise ValueError("not a PID: %d" % pid)
    except (OSError, ValueError) as e:
        log("cannot read recorder.pid: %s" % e)
        return EXIT_UNHEALTHY
    out = observation_path(kit_dir)
    before = _stamp(out)
    try:
        os.kill(pid, signal.SIGUSR1)
    except OSError as e:
        log("cannot signal recorder %d: %s" % (pid, e))
        return EXIT_UNHEALTHY
    deadline = time.monotonic() + SNAPSHOT_TIMEOUT
    while time.monotonic() < deadline:
        now = _stamp(out)
        if now is not None and now != before:
            return 0
        time.sleep(0.05)
    log("no new snapshot within %g s" % SNAPSHOT_TIMEOUT)
    return EXIT_UNHEALTHY


def cmd_inventory(out):
    # type: (str) -> int
    try:
        write_inventory(out)
    except Exception as e:  # report every failure, never a traceback without exit code
        log("inventory failed: %r" % (e,))
        return 1
    return 0


def _after_dashdash(args):
    # type: (List[str]) -> Optional[List[str]]
    if len(args) < 2 or args[0] != "--":
        return None
    return args[1:]


def parse_args(args):
    # type: (List[str]) -> Optional[Tuple[str, Dict[str, Any]]]
    """(sub-command, parameters) of an ``lsrec.py`` command line; None if invalid."""
    sub, rest = (args[0], args[1:]) if args else ("", [])
    if sub == "run":
        cmd = _after_dashdash(rest)
        if cmd is not None:
            return "run", {"cmd": cmd}
    elif sub == "probe":
        if len(rest) >= 2 and rest[0] == "--out":
            cmd = _after_dashdash(rest[2:])
            if cmd is not None:
                return "probe", {"out": rest[1], "cmd": cmd}
    elif sub == "snapshot":
        if not rest:
            return "snapshot", {}
    elif sub == "inventory":
        if len(rest) == 2 and rest[0] == "--out":
            return "inventory", {"out": rest[1]}
    return None


def main(argv=None, kit_dir=None):
    # type: (Optional[List[str]], Optional[str]) -> int
    args = list(sys.argv[1:] if argv is None else argv)
    kit = kit_dir if kit_dir is not None else default_kit_dir()
    parsed = parse_args(args)
    if parsed is None:
        log(USAGE)
        return EXIT_USAGE
    sub, params = parsed
    if sub == "run":
        return cmd_run(kit, params["cmd"])
    if sub == "probe":
        return cmd_probe(kit, params["out"], params["cmd"])
    if sub == "snapshot":
        return cmd_snapshot(kit)
    return cmd_inventory(params["out"])
