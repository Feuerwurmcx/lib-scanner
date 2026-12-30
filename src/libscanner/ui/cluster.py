"""The packages that are installed in the running containers of a target.

Only reads: ``kubectl get``, and ``exec`` with ``ls``, ``cat`` and ``find``.
A package missing here lets a finding be closed although it is still
installed, so whatever cannot be read completely is "not checkable" (None and
a reason), never a shorter list.
"""
import json
import re
import subprocess
from dataclasses import asdict, dataclass
from typing import Callable, Collection, Dict, List, Optional, Set, Tuple

from libscanner.kubectl import CollectError, Kubectl
from libscanner.pod.rpmdb import RPM_DB_DIRS, RpmDbError, choose_db, parse_packages
from libscanner.verdict import normalize_name

_EXEC_TIMEOUT = 600
_MAX_ERROR = 500
_FINISHED = ("Succeeded", "Failed")
_CONTAINER_KINDS = (("init", "initContainers", "initContainerStatuses"),
                    ("container", "containers", "containerStatuses"),
                    ("ephemeral", "ephemeralContainers", "ephemeralContainerStatuses"))

_DIGEST_RE = re.compile(r"sha256:[0-9A-Za-z]+$")
_ENV = ["env", "LC_ALL=C"]
_FIND = _ENV + [
    "find", "/",
    "(", "-path", "/proc", "-o", "-path", "/sys", "-o", "-path", "/dev",
    "-o", "-path", "/lsrec", ")", "-prune", "-o",
    "(", "-name", "*.dist-info", "-o", "-name", "*.egg-info",
    "-o", "-name", "*.whl", "-o", "-name", "*.egg", ")", "-print0",
]
# stderr of find: its paths are chosen by whoever built the image, so only
# whole lines of a known harmless form count
_EXIT_LINE_RE = re.compile(r"command terminated with exit code [0-9]+")
_FIND_HARMLESS_RE = re.compile(r"find: (.+): (Permission denied|No such file or directory)")
_QUOTES = (("'", "'"), ("‘", "’"), ('"', '"'))

_SUFFIXES = (".dist-info", ".egg-info", ".whl", ".egg")
_PYTHON_TAG_RE = re.compile(r"-py[0-9]+(\.(py)?[0-9]+)*(-[A-Za-z].*)?$")
_VERSION_AT_RE = re.compile(r"-(?=v?[0-9])")
_VERSION_RE = re.compile(r"v?[0-9]")
_NAME_RE = re.compile(r"[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?")

Packages = Optional[Dict[str, List[str]]]


@dataclass(frozen=True)
class Target:
    context: str
    namespace: str
    selector: str = ""


@dataclass
class PackageSet:
    """The packages of one container: name to installed versions.

    ``rpm`` or ``pypi`` is None if it cannot be checked; the reason is in
    ``problems`` under the same key. ``unreadable`` lists directories that
    the search for Python packages was not allowed to enter.
    """

    label: str
    rpm: Packages
    pypi: Packages
    problems: Dict[str, str]
    unreadable: List[str]

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "PackageSet":
        return cls(**data)


def dist_name(path: str) -> Optional[Tuple[str, str]]:
    """``(normalized name, version or "")`` of a ``find`` result, from its file
    name; None if the file name does not say for sure which package it is."""
    base = path.rsplit("/", 1)[-1]
    suffix = next((s for s in _SUFFIXES if base.endswith(s)), None)
    if suffix is None:
        return None
    stem = base[:-len(suffix)]
    parts = stem.split("-")
    if suffix == ".whl" and len(parts) in (5, 6) and _VERSION_RE.match(parts[1]):
        name, version = parts[0], parts[1]
    else:
        if suffix != ".dist-info":
            stem = _PYTHON_TAG_RE.sub("", stem)
        cuts = [m.start() for m in _VERSION_AT_RE.finditer(stem)]
        if len(cuts) == 1:
            name, version = stem[:cuts[0]], stem[cuts[0] + 1:]
        elif cuts:
            return None
        elif stem.endswith("-UNKNOWN"):  # written for a project without version
            name, version = stem[:-len("-UNKNOWN")], "UNKNOWN"
        elif "-" in stem:
            return None
        else:
            name, version = stem, ""
    if not _NAME_RE.fullmatch(name):
        return None
    return normalize_name("pypi", name), version


def _trim(text: str) -> str:
    return text[:_MAX_ERROR]


def _failure(code: int, stderr: str) -> CollectError:
    return CollectError("kubectl (Exit %s): %s" % (code, _trim(stderr)))


def _exec(kc: Kubectl, prefix: List[str], command: List[str],
          timeout: int = _EXEC_TIMEOUT) -> Tuple[int, bytes, str]:
    return kc.run(prefix + command, timeout=timeout, check=False)


def _list_dir(kc: Kubectl, prefix: List[str], directory: str) -> Optional[List[str]]:
    """The names in a directory of the container; None if there is none."""
    code, out, err = _exec(kc, prefix, _ENV + ["ls", "-a", directory], timeout=60)
    if code != 0:
        lines = [ln for ln in err.split("\n") if not _EXIT_LINE_RE.fullmatch(ln)]
        if (len(lines) == 1 and lines[0].startswith("ls:")
                and lines[0].endswith("No such file or directory")):
            return None
        raise _failure(code, err)
    names = out.decode("utf-8", errors="surrogateescape").split("\n")
    if names.pop() or "." not in names:
        raise CollectError("unvollständige Ausgabe von ls für %s" % directory)
    return [n for n in names if n not in (".", "..")]


def _read_rpm(kc: Kubectl, prefix: List[str]) -> Dict[str, List[str]]:
    path = choose_db([(d, _list_dir(kc, prefix, d)) for d in RPM_DB_DIRS])
    code, out, err = _exec(kc, prefix, ["cat", path])
    if code != 0:
        raise _failure(code, err)
    versions = {}  # type: Dict[str, Set[str]]
    for package in parse_packages(out):
        version = "%s-%s" % (package.version, package.release)
        if package.epoch is not None:
            version = "%d:%s" % (package.epoch, version)
        versions.setdefault(normalize_name("rpm", package.name), set()).add(version)
    return {name: sorted(found) for name, found in versions.items()}


def _unreadable_paths(code: int, stderr: str) -> List[str]:
    """The directories ``find`` was not allowed to enter; raises if its exit
    code and messages could mean that anything else was left out."""
    if code == 0:
        return []
    lines = [ln for ln in stderr.split("\n") if not _EXIT_LINE_RE.fullmatch(ln)]
    matches = [_FIND_HARMLESS_RE.fullmatch(ln) for ln in lines]
    if code != 1 or not matches or not all(matches):
        # show the lines that block, not the harmless ones before them
        other = [ln for ln, match in zip(lines, matches) if not match]
        raise _failure(code, "\n".join(other) or stderr)
    denied = set()
    for match in matches:
        path, reason = match.groups()
        if reason != "Permission denied":
            continue
        for opening, closing in _QUOTES:
            if len(path) > 1 and path.startswith(opening) and path.endswith(closing):
                path = path[1:-1]
                break
        denied.add(path)
    return sorted(denied)


def _read_pypi(kc: Kubectl, prefix: List[str]) -> Tuple[Dict[str, List[str]], List[str]]:
    code, out, err = _exec(kc, prefix, _FIND)
    unreadable = _unreadable_paths(code, err)
    entries = out.decode("utf-8", errors="replace").split("\0")
    if entries.pop():
        raise CollectError("unvollständige Ausgabe von find")
    versions = {}  # type: Dict[str, Set[str]]
    for entry in entries:
        found = dist_name(entry) if entry.startswith("/") else None
        if found is None:
            raise CollectError("kein Paketname erkennbar in der Ausgabe von find: %r"
                               % _trim(entry))
        versions.setdefault(found[0], set()).add(found[1])
    return {name: sorted(seen) for name, seen in versions.items()}, unreadable


def _copy(packages: Packages) -> Packages:
    if packages is None:
        return None
    return {name: list(versions) for name, versions in packages.items()}


def _not_running(label: str, status: dict) -> PackageSet:
    state = status.get("state") or {}
    words = []
    for key, detail in state.items():
        words += [key, (detail or {}).get("reason")]
    reason = "Container läuft nicht (Zustand: %s)" % (
        ", ".join(w for w in words if w) or "unbekannt")
    return PackageSet(label, None, None, {"rpm": reason, "pypi": reason}, [])


class ClusterReader:
    """Reads each image digest once, also across targets."""

    def __init__(self, kubectl: str, runner: Callable = subprocess.run) -> None:
        self.kubectl = kubectl
        self.runner = runner
        # digest -> (rpm, pypi, unreadable), complete results only
        self._cache = {}  # type: Dict[str, Tuple[Packages, Packages, List[str]]]

    def _kubectl(self, context: str) -> Kubectl:
        return Kubectl([self.kubectl], context, self.runner)

    def contexts(self) -> List[str]:
        code, out, err = self._kubectl("").run(["config", "get-contexts", "-o", "name"],
                                               check=False)
        if code != 0:
            raise _failure(code, err)
        lines = out.decode("utf-8", errors="replace").splitlines()
        return [ln.strip() for ln in lines if ln.strip()]

    def read_target(self, target: Target, ignored: Collection[str]) -> List[PackageSet]:
        """One PackageSet per container of the target whose name is not ignored.

        Raises CollectError if the pods cannot be listed.
        """
        kc = self._kubectl(target.context)
        result = []
        for pod in self._pods(kc, target):
            result.extend(self._read_pod(kc, target.namespace, pod, ignored))
        return result

    def _pods(self, kc: Kubectl, target: Target) -> List[dict]:
        args = ["get", "pods", "-n", target.namespace]
        if target.selector:
            args += ["-l", target.selector]
        code, out, err = kc.run(args + ["-o", "json"], check=False)
        if code != 0:
            raise _failure(code, err)
        try:
            items = json.loads(out.decode("utf-8"))["items"]
            if not isinstance(items, list):
                raise ValueError("items is no list")
            for item in items:
                if not item["metadata"]["name"] or not item["spec"]["containers"]:
                    raise ValueError("pod without name or containers")
        except (ValueError, KeyError, TypeError) as exc:
            raise CollectError("Antwort von 'kubectl get pods' enthält keine Pod-Liste (%r)" % exc)
        return items

    def _read_pod(self, kc: Kubectl, namespace: str, pod: dict,
                  ignored: Collection[str]) -> List[PackageSet]:
        metadata = pod["metadata"]
        status = pod.get("status") or {}
        if metadata.get("deletionTimestamp") or status.get("phase") in _FINISHED:
            return []
        result = []
        for kind, spec_key, status_key in _CONTAINER_KINDS:
            statuses = {s["name"]: s for s in status.get(status_key) or []}
            for spec in pod["spec"].get(spec_key) or []:
                name = spec["name"]
                if name in ignored:
                    continue
                label = "%s/%s" % (metadata["name"], name)
                current = statuses.get(name) or {}
                state = current.get("state") or {}
                if "running" in state:
                    prefix = ["exec", "-n", namespace, metadata["name"], "-c", name, "--"]
                    result.append(self._read_container(kc, prefix, label,
                                                       current.get("imageID")))
                    continue
                if kind == "ephemeral":
                    continue
                # an init step that succeeded is over; a stopped sidecar is not
                if (kind == "init" and spec.get("restartPolicy") != "Always"
                        and (state.get("terminated") or {}).get("exitCode") == 0):
                    continue
                result.append(_not_running(label, current))
        return result

    def _read_container(self, kc: Kubectl, prefix: List[str], label: str,
                        image_id: Optional[str]) -> PackageSet:
        match = _DIGEST_RE.search(image_id or "")
        digest = match.group(0) if match else None
        if digest in self._cache:
            rpm, pypi, unreadable = self._cache[digest]
            return PackageSet(label, _copy(rpm), _copy(pypi), {}, list(unreadable))

        result = PackageSet(label, None, None, {}, [])
        try:
            result.rpm = _read_rpm(kc, prefix)
        except RpmDbError as exc:
            result.problems["rpm"] = "rpm-Datenbank nicht lesbar: %s" % exc
        except CollectError as exc:
            result.problems["rpm"] = str(exc)
        try:
            result.pypi, result.unreadable = _read_pypi(kc, prefix)
        except CollectError as exc:
            result.problems["pypi"] = str(exc)
        if digest and not result.problems:
            self._cache[digest] = (_copy(result.rpm), _copy(result.pypi),
                                   list(result.unreadable))
        return result
