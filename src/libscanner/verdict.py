"""Runtime verdict per finding: was the vulnerable package's code ever used?

Doubtful cases end up as ``nicht_zuordenbar``, never as an all-clear.
"""
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from libscanner.findings import KNOWN_TYPES, Finding

VERDICTS = ("geladen", "nur_gelesen", "nicht_zuordenbar", "nie_angefasst", "nicht_im_image")
SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
MAX_EVIDENCE = 3

_SO_RE = re.compile(r"\.so(\.\d+)*$")
_PYC_RE = re.compile(r"^(.*)/__pycache__/([^/]+)\.cpython-\d+(\.opt-\d+)?\.pyc$")
# zipimport loads code straight from these archives
_ARCHIVE_SUFFIXES = (".whl", ".egg")
_PYPI_SEP_RE = re.compile(r"[-_.]+")
_RPM_EPOCH_RE = re.compile(r"^\d+:")
_RPM_ARCH_RE = re.compile(r"\.(x86_64|aarch64|noarch)$")
_PYPI_EPOCH_RE = re.compile(r"^\d+!")
_PYPI_RELEASE_RE = re.compile(r"[0-9.]*")
# no package name of the known types contains a slash or white space
_BAD_NAME_RE = re.compile(r"[/\s]")


@dataclass
class Judged:
    finding: Finding
    verdict: str
    evidence: List[str] = field(default_factory=list)
    grade: str = "sicher"
    note: str = ""


def normalize_name(type: str, name: str) -> str:
    if type == "pypi":
        return _PYPI_SEP_RE.sub("-", name.lower())
    if type == "cargo":
        return name.lower().replace("_", "-")
    return name


def normalize_version(type: str, version: str) -> str:
    if type == "rpm":
        return _RPM_ARCH_RE.sub("", _RPM_EPOCH_RE.sub("", version))
    return version


def _loose_version(type: str, version: str) -> str:
    """A forgiving spelling of a version, only to detect "same version, written differently"."""
    v = version.strip().lower()
    if v.startswith("v"):
        v = v[1:]
    if type == "rpm":
        return normalize_version("rpm", v)
    if type == "pypi":
        return _pypi_release(v)
    return v


def _pypi_release(v: str) -> str:
    """Numeric release part only ("" if there is none): pre/post/dev/local
    suffixes, separators, leading and trailing zeros do not count (a lone
    ``0`` stays, so ``0`` and ``0.0`` still match)."""
    v = _PYPI_EPOCH_RE.sub("", v)
    parts = [int(p) for p in _PYPI_RELEASE_RE.match(v).group(0).split(".") if p]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return ".".join(map(str, parts))


def _same_but_spelled_differently(type: str, finding_version: str, installed: str) -> bool:
    want = _loose_version(type, finding_version)
    have = _loose_version(type, installed)
    if type == "pypi":
        return bool(want) and want == have
    if want == have:
        return True
    # rpm: a finding without release matches every release of that version
    return type == "rpm" and "-" not in want and have.split("-", 1)[0] == want


class _Package:
    def __init__(self) -> None:
        self.files = set()  # type: Set[str]
        self.sources = []  # type: List[str]
        self.versions = set()  # type: Set[str]


def _index_inventory(inventory: dict) -> Tuple[Dict[Tuple[str, str, str], _Package],
                                               Dict[Tuple[str, str], Set[str]]]:
    packages = {}  # type: Dict[Tuple[str, str, str], _Package]
    versions_by_name = {}  # type: Dict[Tuple[str, str], Set[str]]
    for entry in inventory.get("packages", []):
        kind = entry["type"]
        if kind not in KNOWN_TYPES:
            continue
        name = normalize_name(kind, entry["name"])
        version = normalize_version(kind, entry["version"])
        pkg = packages.setdefault((kind, name, version), _Package())
        pkg.files.update(entry.get("files", []))
        pkg.sources.append(entry["source"])
        versions_by_name.setdefault((kind, name), set()).add(entry["version"])
    return packages, versions_by_name


def _pyc_to_py(path: str) -> Optional[str]:
    m = _PYC_RE.match(path)
    return "%s/%s.py" % (m.group(1), m.group(2)) if m else None


class _Events:
    """Paths seen, split by how they count for the verdict."""

    def __init__(self, events: List[dict]) -> None:
        self.code = set()  # type: Set[str]        # python/rpm: used as code
        self.cargo_code = set()  # type: Set[str]  # cargo: exec or .so
        self.opened = set()  # type: Set[str]
        for e in events:
            path, kind = e["path"], e["kind"]
            if kind not in ("exec", "open"):
                raise ValueError("unknown event kind %r for %s" % (kind, path))
            mapped = _pyc_to_py(path)
            is_code = kind == "exec" or bool(_SO_RE.search(path))
            self.opened.add(path)
            if is_code:
                self.cargo_code.add(path)
            if mapped is not None:
                # a pyc being read means its module was imported: code use of
                # the .py (when it belongs to the package) or of the pyc itself
                self.opened.add(mapped)
                self.code.update((mapped, path))
            elif is_code or path.endswith(".py") or path.endswith(_ARCHIVE_SUFFIXES):
                self.code.add(path)


def _sort_key(j: Judged):
    f = j.finding
    sev = SEVERITIES.index(f.severity) if f.severity in SEVERITIES else len(SEVERITIES)
    return (VERDICTS.index(j.verdict), sev, f.epss is None, -(f.epss or 0.0), f.id)


def _evidence(paths: Set[str]) -> List[str]:
    return sorted(paths)[:MAX_EVIDENCE]


def judge(findings: List[Finding], inventory: dict, events: List[dict]) -> List[Judged]:
    packages, versions_by_name = _index_inventory(inventory)
    seen = _Events(events)
    complete = inventory.get("complete") or {}
    out = []  # type: List[Judged]

    for f in findings:
        if f.type not in KNOWN_TYPES:
            out.append(Judged(f, "nicht_zuordenbar", note="Paketart unbekannt"))
            continue
        if f.name is None or f.version is None:
            out.append(Judged(f, "nicht_zuordenbar", note="Paketname oder Version fehlt"))
            continue
        if not f.name or _BAD_NAME_RE.search(f.name):
            # such a name cannot be in any inventory: a miss says nothing
            out.append(Judged(f, "nicht_zuordenbar", note="Paketname nicht lesbar: %r" % f.name))
            continue
        name = normalize_name(f.type, f.name)
        pkg = packages.get((f.type, name, normalize_version(f.type, f.version)))
        if pkg is None:
            notes = []
            installed = versions_by_name.get((f.type, name))
            alike = sorted(i for i in installed or ()
                           if _same_but_spelled_differently(f.type, f.version, i))
            if alike:
                out.append(Judged(f, "nicht_zuordenbar",
                                  note="Version abweichend geschrieben: installiert ist %s"
                                  % ", ".join(alike)))
                continue
            if installed:
                notes.append("Installiert ist Version %s" % ", ".join(sorted(installed)))
            if complete.get(f.type) is True:
                out.append(Judged(f, "nicht_im_image", note="; ".join(notes)))
            else:
                notes.append("Inventar für %s ist nicht vollständig" % f.type)
                out.append(Judged(f, "nicht_zuordenbar", note="; ".join(notes)))
            continue

        grade = "hinweis" if all(s == "pathtrace" for s in pkg.sources) else "sicher"
        if not pkg.files:
            out.append(Judged(f, "nicht_zuordenbar", grade=grade, note="Paket ohne Dateiliste"))
            continue
        code_paths = seen.cargo_code if f.type == "cargo" else seen.code
        used = pkg.files & code_paths
        opened = pkg.files & seen.opened
        if used:
            out.append(Judged(f, "geladen", _evidence(used), grade))
        elif opened:
            out.append(Judged(f, "nur_gelesen", _evidence(opened), grade))
        elif f.type == "cargo" and inventory.get("unscanned"):
            # a program the scan could not read may contain the crate too
            out.append(Judged(f, "nicht_zuordenbar", _evidence(pkg.files), grade,
                              note="Nicht alle Programme konnten nach Crates durchsucht werden"))
        else:
            ev = _evidence(pkg.files) if f.type == "cargo" else []
            out.append(Judged(f, "nie_angefasst", ev, grade))

    out.sort(key=_sort_key)
    return out
