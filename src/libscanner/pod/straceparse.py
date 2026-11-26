"""Parse lines of ``strace -f -y`` output into exec/open events.

Stdlib only, Python 3.8 compatible (runs inside the pod).
"""
import re
from typing import Dict, List, NamedTuple, Optional, Set, Tuple

Event = NamedTuple("Event", [("pid", int), ("kind", str), ("path", str), ("resolved", bool)])

_PID_RE = re.compile(r"^(\d+)\s+(.*)$")
_CALL_RE = re.compile(r"^(\w+)\(")
_RESUMED_RE = re.compile(r"^<\.\.\. (\w+) resumed>(.*)$")
_UNFINISHED = "<unfinished ...>"
# an exec from a non-main thread: the call line ends with this marker, the
# leader then reports "superseded" under the new (leader's) pid
_PID_CHANGED_RE = re.compile(r"\s*<pid changed to (\d+) \.\.\.>$")
_SUPERSEDED_RE = re.compile(r"^\+\+\+ superseded by execve in pid (\d+) \+\+\+$")

# syscall -> (kind, index of the path argument)
_TRACKED = {
    "execve": ("exec", 0),
    "execveat": ("exec", 1),
    "open": ("open", 0),
    "openat": ("open", 1),
    "openat2": ("open", 1),
}

_SIMPLE_ESCAPES = {"n": 10, "t": 9, "r": 13, "v": 11, "f": 12, "a": 7, "b": 8}


def _skip_string(s: str, i: int) -> Tuple[int, bool]:
    """s[i] is an opening quote. Return (index after closing quote, terminated)."""
    n = len(s)
    j = i + 1
    while j < n:
        c = s[j]
        if c == "\\":
            j += 2
        elif c == '"':
            return j + 1, True
        else:
            j += 1
    return n, False


def _skip_decoration(s: str, i: int) -> int:
    """s[i] is '<' of an fd decoration. Return index after its closing '>'.

    The closing '>' is the first one followed by ',' or ')' (or end of line),
    so paths containing '>' do not end the decoration early.
    """
    n = len(s)
    j = i + 1
    while j < n:
        if s[j] == ">" and (j + 1 == n or s[j + 1] in ",)"):
            return j + 1
        j += 1
    return n


def _scan_args(s: str, i: int) -> Tuple[List[str], int, bool]:
    """Split call arguments starting after '('. Return (args, end index, closed)."""
    args = []  # type: List[str]
    n = len(s)
    start = i
    depth = 0
    while i < n:
        c = s[i]
        if c == '"':
            i, _ = _skip_string(s, i)
            continue
        if c == "/" and s.startswith("/*", i):
            j = s.find("*/", i + 2)
            i = n if j < 0 else j + 2
            continue
        if c == "<" and i > start and (s[i - 1].isalnum() or s[i - 1] == "_"):
            i = _skip_decoration(s, i)
            continue
        if c in "[{(":
            depth += 1
        elif c in "]}":
            depth -= 1
        elif c == ")":
            if depth == 0:
                args.append(s[start:i])
                return args, i + 1, True
            depth -= 1
        elif c == "," and depth == 0:
            args.append(s[start:i])
            start = i + 1
        i += 1
    args.append(s[start:])
    return args, n, False


def _unescape(raw: str) -> str:
    out = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        c = raw[i]
        if c != "\\" or i + 1 >= n:
            out += c.encode("utf-8", "surrogateescape")
            i += 1
            continue
        d = raw[i + 1]
        if d in _SIMPLE_ESCAPES:
            out.append(_SIMPLE_ESCAPES[d])
            i += 2
        elif d in "01234567":
            j = i + 1
            while j < n and j < i + 4 and raw[j] in "01234567":
                j += 1
            out.append(int(raw[i + 1:j], 8) & 0xFF)
            i = j
        elif d == "x":
            j = i + 2
            while j < n and j < i + 4 and raw[j] in "0123456789abcdefABCDEF":
                j += 1
            if j == i + 2:
                out += b"x"
                i += 2
            else:
                out.append(int(raw[i + 2:j], 16))
                i = j
        else:  # \\ \" and anything unknown: the character itself
            out += d.encode("utf-8", "surrogateescape")
            i += 2
    return out.decode("utf-8", "surrogateescape")


def _quoted(arg: str) -> Optional[Tuple[str, bool]]:
    """Decode a quoted string argument. Return (value, complete) or None if not a string."""
    a = arg.strip()
    if not a.startswith('"'):
        return None
    end, terminated = _skip_string(a, 0)
    if not terminated:
        return a[1:], False
    value = _unescape(a[1:end - 1])
    return value, not a[end:].startswith("...")


def _decoration(text: str) -> Optional[str]:
    """Path inside ``<...>`` of an fd argument or return value, if it is a file path."""
    t = text.strip()
    lt = t.find("<")
    gt = t.rfind(">")
    if lt < 0 or gt <= lt:
        return None
    inner = _unescape(t[lt + 1:gt])
    if inner.endswith(" (deleted)"):
        inner = inner[: -len(" (deleted)")]
    return inner if inner.startswith("/") else None


class LineParser:
    def __init__(self) -> None:
        self.lines = 0
        self.unparsed = 0
        self._pending = {}  # type: Dict[int, str]
        # exec calls of a thread, by the pid they continue under
        self._changed = {}  # type: Dict[int, str]
        # pids whose next "<... execve resumed>" belongs to a superseded exec
        self._swallow = set()  # type: Set[int]

    def feed(self, line: str) -> Optional[Event]:
        self.lines += 1
        line = line.strip()
        if not line:
            return None
        m = _PID_RE.match(line)
        if not m:
            self.unparsed += 1
            return None
        pid = int(m.group(1))
        rest = m.group(2)
        if rest.startswith("+++"):
            s = _SUPERSEDED_RE.match(rest)
            return self._superseded(pid, int(s.group(1))) if s else None
        if rest.startswith("---"):
            return None
        r = _RESUMED_RE.match(rest)
        if r:
            if r.group(1) not in _TRACKED:
                return None
            if pid in self._swallow and _TRACKED[r.group(1)][0] == "exec":
                # result of an exec already taken from "superseded" (strace
                # prints a garbage error number here)
                self._swallow.discard(pid)
                return None
            prefix = self._pending.pop(pid, None)
            if prefix is None:
                self.unparsed += 1
                return None
            rest = prefix + r.group(2)
        else:
            self._swallow.discard(pid)
        c = _CALL_RE.match(rest)
        if not c:
            self.unparsed += 1
            return None
        name = c.group(1)
        if name not in _TRACKED:
            return None
        if rest.endswith(_UNFINISHED):
            self._pending[pid] = rest[: -len(_UNFINISHED)]
            return None
        changed = _PID_CHANGED_RE.search(rest)
        if changed and _TRACKED[name][0] == "exec":
            self._changed[int(changed.group(1))] = rest[:changed.start()]
            return None
        return self._call(pid, name, rest, c.end())

    def pending_execs(self) -> int:
        """Exec calls of a thread still waiting for their "superseded" line.

        At the end of the stream each one is a program that ran but was never
        confirmed. Calls that simply never returned are not counted.
        """
        return len(self._changed)

    def _superseded(self, pid: int, thread: int) -> Optional[Event]:
        """Thread ``thread`` exec'd successfully and continues as ``pid``."""
        text = self._changed.pop(pid, None)
        if text is None:
            pending = self._pending.get(thread)
            c = _CALL_RE.match(pending) if pending is not None else None
            if c and _TRACKED[c.group(1)][0] == "exec":
                text = self._pending.pop(thread)
        if text is None:
            # A program was started, but the trace does not say which one
            # (strace with -z prints no line for an exec from a thread).
            self.unparsed += 1
            return None
        self._swallow.add(pid)
        c = _CALL_RE.match(text)
        return self._call(pid, c.group(1), text + ") = 0", c.end())

    def _call(self, pid: int, name: str, text: str, argstart: int) -> Optional[Event]:
        args, end, closed = _scan_args(text, argstart)
        if not closed:
            self.unparsed += 1
            return None
        tail = text[end:].strip()
        if not tail.startswith("="):
            self.unparsed += 1
            return None
        ret = tail[1:].strip()
        if not ret[:1].isdigit():  # failed call (-1 ...) or '?' (never returned)
            return None
        kind, idx = _TRACKED[name]
        if len(args) <= idx:
            self.unparsed += 1
            return None
        if kind == "open" and any("O_DIRECTORY" in a for a in args[idx + 1:]):
            return None
        q = _quoted(args[idx])
        if q is None or not q[1]:
            self.unparsed += 1
            return None
        path = q[0]
        if kind == "open":
            fdpath = _decoration(ret)
            if fdpath is not None:
                return Event(pid, kind, fdpath, True)
        elif path == "" and name == "execveat":
            fdpath = _decoration(args[0])
            if fdpath is None:
                # a program was started, but we cannot tell which one
                self.unparsed += 1
                return None
            return Event(pid, kind, fdpath, True)
        elif name == "execveat" and not path.startswith("/"):
            dirpath = _decoration(args[0])
            if dirpath is not None:
                return Event(pid, kind, dirpath.rstrip("/") + "/" + path, True)
        return Event(pid, kind, path, path.startswith("/"))
