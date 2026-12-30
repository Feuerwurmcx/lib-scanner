"""May a finding be closed as fixed ("Behoben")?

Only if the package is gone or newer in every container of every environment
the finding is tagged with. Whatever cannot be checked locks.
"""
import re
from dataclasses import dataclass
from typing import Collection, Iterable, Mapping, Optional, Sequence, Tuple

from libscanner.ui.cluster import PackageSet
from libscanner.ui.versions import compare_installed
from libscanner.verdict import normalize_name

# what a package of each checkable kind can be called; a name outside of that
# would be "not installed" everywhere without ever having been looked for
_NAME_RES = {
    "rpm": re.compile(r"[A-Za-z0-9._+-]+"),
    "pypi": re.compile(r"[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?"),
}
# an rpm name with the architecture attached is not the name in the database
_RPM_ARCHES = (".x86_64", ".aarch64", ".noarch")
_MAX_CONTAINERS = 3
_NOT_CHECKED = "noch nicht geprüft"


@dataclass(frozen=True)
class EnvResult:
    """What one environment says about a finding.

    ``state`` is "weg", "neuer", "noch_da" or "unklar". ``versions`` are the
    installed versions that are known, ``detail`` names the containers
    (noch_da) or the reason (unklar), ``unreadable`` the directories that
    could not be searched for Python packages.
    """

    state: str
    versions: Tuple[str, ...]
    detail: str
    unreadable: Tuple[str, ...]


def _version_order(version: str) -> list:
    """Numbers by value (without int(), which refuses very long ones)."""
    key = []
    for part in re.findall(r"[0-9]+|[^0-9]+", version):
        number = part.lstrip("0")
        key.append((1, len(number), number) if part[0] in "0123456789" else (0, 0, part))
    key.append((0, 0, version))  # "01" and "1": still a fixed order
    return key


def _containers(labels: Sequence[str]) -> str:
    text = ", ".join(labels[:_MAX_CONTAINERS])
    if len(labels) > _MAX_CONTAINERS:
        text += " und %d weitere" % (len(labels) - _MAX_CONTAINERS)
    return text


def _unclear(reason: str) -> EnvResult:
    return EnvResult("unklar", (), reason, ())


def evaluate(kind: Optional[str], name: Optional[str], version: Optional[str],
             sets: Optional[Sequence[PackageSet]]) -> EnvResult:
    """The result for the containers of one environment; ``sets`` is None if
    the environment was not checked yet.

    One container with the reported or an older version decides ("noch_da"),
    then anything that cannot be checked ("unklar"), then "neuer", then "weg".
    """
    if kind not in _NAME_RES:
        return _unclear("Paketart %s ist nicht prüfbar" % (kind or "unbekannt"))
    if (not name or not _NAME_RES[kind].fullmatch(name)
            or (kind == "rpm" and name.endswith(_RPM_ARCHES))):
        return _unclear("kein eindeutiger Paketname am Finding")
    if not version:
        return _unclear("keine Version am Finding")
    if sets is None:
        return _unclear(_NOT_CHECKED)
    if not sets:
        return _unclear("keine laufenden Pods")

    wanted = normalize_name(kind, name)
    installed = set()
    old = []  # containers with the reported or an older version
    reasons = []
    unreadable = set()
    for container in sets:
        if kind == "pypi":
            unreadable.update(container.unreadable)
        packages = getattr(container, kind)
        if packages is None:
            reasons.append("%s: %s" % (container.label,
                                       container.problems.get(kind) or "nicht prüfbar"))
            continue
        if wanted not in packages:
            continue
        # "" or no version at all: installed, but which one is unknown
        for found in packages[wanted] or [""]:
            if found:
                installed.add(found)
            order = compare_installed(kind, version, found)
            if order == "nicht_neuer":
                old.append(container.label)
            elif order != "neuer":
                reasons.append(
                    "%s: Version %s ist nicht vergleichbar mit %s"
                    % (container.label, found or "(unbekannt)", version))

    if old:
        state, detail = "noch_da", _containers(list(dict.fromkeys(old)))
    elif reasons:
        state, detail = "unklar", reasons[0]
    else:
        state, detail = "neuer" if installed else "weg", ""
    return EnvResult(state, tuple(sorted(installed, key=_version_order)), detail,
                     tuple(sorted(unreadable)))


def lock_reason(tags: Iterable[str], environments: Collection[str],
                plain_tags: Collection[str], results: Mapping[str, EnvResult]) -> str:
    """Why the finding must not be closed as fixed; "" if it may be.

    ``environments`` are the tags that name an environment, ``plain_tags``
    those that are known not to; ``results`` maps environment to its result.
    """
    tags = list(dict.fromkeys(tags))
    unknown = [t for t in tags if t not in environments and t not in plain_tags]
    if unknown:
        if len(unknown) == 1:
            return "Tag %s ist nicht eingeordnet" % unknown[0]
        return "Tags %s sind nicht eingeordnet" % ", ".join(unknown)
    found = [(t, results.get(t) or _unclear(_NOT_CHECKED)) for t in tags if t in environments]
    if not found:
        return "kein Umgebungs-Tag am Finding"
    running = [t for t, result in found if result.state == "noch_da"]
    if running:
        return "läuft noch in %s" % ", ".join(running)
    reasons = {}  # reason -> tags
    for tag, result in found:
        if result.state not in ("weg", "neuer"):
            reasons.setdefault(result.detail, []).append(tag)
    return "; ".join("in %s nicht prüfbar: %s" % (", ".join(names), reason)
                     for reason, names in reasons.items())


def comment_line(name: str, version: str, results: Mapping[str, EnvResult]) -> str:
    """A suggested comment for "Behoben"; "" unless every result allows it."""
    if not results or any(r.state not in ("weg", "neuer") for r in results.values()):
        return ""
    installed = {}  # versions -> environments
    gone = []
    for environment, result in results.items():
        if result.state == "weg":
            gone.append(environment)
        else:
            installed.setdefault(result.versions, []).append(environment)
    parts = ["%s (%s)" % (" und ".join(versions), ", ".join(names))
             for versions, names in installed.items()]
    if parts:
        parts[0] = "installiert ist " + parts[0]
    if gone:
        parts.append("nicht installiert in %s" % ", ".join(gone))
    return "%s: Finding nennt %s, %s." % (name, version, ", ".join(parts))
