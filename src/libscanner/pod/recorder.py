"""Condense trace events into ``beobachtet.json``.

Stdlib only, Python 3.8 compatible (runs inside the pod).
"""
import json
import os
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from .straceparse import Event

SCHEMA = 1
MAX_SHEBANG_DEPTH = 4
_SHEBANG_READ = 256
_SELF_PREFIXES = ("/proc/self/", "/proc/thread-self/")
# pseudo file systems: no package lives there; open events are not recorded
_PSEUDO_ROOTS = ("/proc", "/sys", "/dev")


def current_ident() -> Dict[str, Any]:
    """Who this process is: uid, gid and sorted supplementary groups."""
    return {"uid": os.getuid(), "gid": os.getgid(), "groups": sorted(os.getgroups())}


def _pseudo(path: str) -> bool:
    return any(path == root or path.startswith(root + "/") for root in _PSEUDO_ROOTS)


class Recorder:
    def __init__(
        self,
        out_path: str,
        source: str = "app",
        proc_root: str = "/proc",
        now: Callable[[], float] = time.time,
        ident: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.out_path = out_path
        self.source = source
        self._proc = proc_root
        self._now = now
        # taken once: the starter runs as the app's user and hands its identity on
        self._ident = dict(ident) if ident is not None else current_ident()
        self.first_exec_pid = None  # type: Optional[int]
        self._entries = {}  # type: Dict[Tuple[str, str], Dict[str, Any]]
        # raw (cwd-or-None, path, kind) -> entries to bump; [] means "skip"
        self._cache = {}  # type: Dict[Tuple[Optional[str], str, str], List[Dict[str, Any]]]
        self._started = self._iso(self._now())
        self._restarts = 0
        self._lines = 0
        self._unparsed = 0
        self._unresolved = 0
        self._pipe_broken = False
        # sticky: an earlier container start ended without a final snapshot
        self._lost_tail = False
        self._load_existing()

    # -- persistence -------------------------------------------------------

    def _iso(self, ts: float) -> str:
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))

    def _load_existing(self) -> None:
        try:
            with open(self.out_path) as f:
                data = json.load(f)
        except FileNotFoundError:
            return
        except (OSError, ValueError):
            self._pipe_broken = True
            return
        try:
            if data["schema"] != SCHEMA:
                raise ValueError("schema")
            events = data["events"]
            health = data["health"]
            entries = {}
            for e in events:
                entries[(e["path"], e["kind"])] = {
                    "path": e["path"],
                    "kind": e["kind"],
                    "first": e["first"],
                    "count": int(e["count"]),
                    "by": e["by"],
                    "source": e["source"],
                }
            started = str(data["started"])
            restarts = int(data["restarts"])
            lines = int(health["lines"])
            unparsed = int(health["unparsed"])
            unresolved = int(health["unresolved"])
            broken = bool(health["pipe_broken"])
            lost_tail = bool(health.get("lost_tail", False)) or data["complete"] is not True
        except (KeyError, TypeError, ValueError, AttributeError):
            self._pipe_broken = True
            return
        self._entries = entries
        self._started = started
        self._restarts = restarts + 1
        self._lines = lines
        self._unparsed = unparsed
        self._unresolved = unresolved
        self._pipe_broken = broken
        self._lost_tail = lost_tail

    def snapshot(
        self,
        complete: bool = False,
        strace_exit: Optional[int] = None,
        pipe_broken: bool = False,
    ) -> None:
        if pipe_broken:
            self._pipe_broken = True
        doc = {
            "schema": SCHEMA,
            "source": self.source,
            "started": self._started,
            "updated": self._iso(self._now()),
            "complete": bool(complete),
            "restarts": self._restarts,
            "health": {
                "lines": self._lines,
                "unparsed": self._unparsed,
                "unresolved": self._unresolved,
                "pipe_broken": self._pipe_broken,
                "lost_tail": self._lost_tail,
                "strace_exit": strace_exit,
            },
            "ident": self._ident,
            "events": list(self._entries.values()),
        }
        tmp = self.out_path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(doc, f)
        os.replace(tmp, self.out_path)

    def note_lines(self, lines: int, unparsed: int) -> None:
        self._lines += lines
        self._unparsed += unparsed

    # -- events ------------------------------------------------------------

    def handle(self, ev: Event) -> None:
        if ev.kind == "exec" and self.first_exec_pid is None:
            self.first_exec_pid = ev.pid
        raw = ev.path
        if ev.resolved:
            cwd = None  # type: Optional[str]
            raw = self._map_self(raw, ev.pid)
        else:
            # cwd can change (chdir, PID reuse): read it on every relative event
            cwd = self._cwd(ev.pid)
            if cwd is None:
                self._unresolved += 1
                return
        # /proc/self/... names a different file for every process: never cached
        cacheable = raw == ev.path
        ckey = (cwd, raw, ev.kind)
        cached = self._cache.get(ckey)
        if cached is not None:
            for entry in cached:
                entry["count"] += 1
            return
        path = self._absolute(raw, cwd)
        if path is None:
            self._unresolved += 1
            return
        if ev.kind == "open" and _pseudo(path):
            # no package lives there; not cached, the names are unbounded
            return
        if os.path.isdir(path):
            if cacheable:
                self._cache[ckey] = []
            return
        touched = [self._touch(path, ev.kind, ev.pid)]
        if ev.kind == "exec":
            seen = {path}
            current = path
            for _ in range(MAX_SHEBANG_DEPTH):
                interp = self._shebang(current)
                if interp is None:
                    break
                if not interp.startswith("/"):
                    # the kernel resolves a relative interpreter against the cwd
                    cacheable = False
                    interp_cwd = self._cwd(ev.pid)
                    interp = self._absolute(interp, interp_cwd) if interp_cwd else None
                    if interp is None:
                        self._unresolved += 1
                        break
                interp = os.path.realpath(interp)
                if interp in seen:
                    break
                seen.add(interp)
                touched.append(self._touch(interp, "exec", ev.pid))
                current = interp
        if cacheable:
            self._cache[ckey] = touched

    def _cwd(self, pid: int) -> Optional[str]:
        try:
            return os.readlink("%s/%d/cwd" % (self._proc, pid))
        except OSError:
            return None

    def _map_self(self, path: str, pid: int) -> str:
        """``/proc/self/…`` of the traced process, not of the recorder."""
        for prefix in _SELF_PREFIXES:
            if path.startswith(prefix):
                return "%s/%d/%s" % (self._proc, pid, path[len(prefix):])
        return path

    @staticmethod
    def _absolute(path: str, cwd: Optional[str]) -> Optional[str]:
        if cwd is None:
            return os.path.realpath(path)
        joined = os.path.join(cwd, path)
        if not os.path.exists(joined):
            return None
        return os.path.realpath(joined)

    def _touch(self, path: str, kind: str, pid: int) -> Dict[str, Any]:
        key = (path, kind)
        entry = self._entries.get(key)
        if entry is None:
            try:
                by = os.readlink("%s/%d/exe" % (self._proc, pid))
            except OSError:
                by = "?"
            entry = {
                "path": path,
                "kind": kind,
                "first": self._iso(self._now()),
                "count": 0,
                "by": by,
                "source": self.source,
            }
            self._entries[key] = entry
        entry["count"] += 1
        return entry

    @staticmethod
    def _shebang(path: str) -> Optional[str]:
        try:
            with open(path, "rb") as f:
                head = f.read(_SHEBANG_READ)
        except OSError:
            return None
        if not head.startswith(b"#!"):
            return None
        line = head[2:].split(b"\n", 1)[0].decode("utf-8", "surrogateescape").split()
        if not line:
            return None
        return line[0]
