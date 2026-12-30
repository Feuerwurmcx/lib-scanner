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

from libscanner.kubectl import CollectError, Kubectl, KubectlTimeout
from libscanner.pod.rpmdb import RPM_DB_DIRS, RpmDbError, choose_db, parse_packages
from libscanner.verdict import normalize_name

_EXEC_TIMEOUT = 600
_MAX_ERROR = 500
_FINISHED = ("Succeeded", "Failed")
_CONTAINER_KINDS = (("init", "initContainers", "initContainerStatuses"),
                    ("container", "containers", "containerStatuses"),
                    ("ephemeral", "ephemeralContainers", "ephemeralContainerStatuses"))

_SERVICE_ACCOUNT = "/var/run/secrets/kubernetes.io/serviceaccount"
_DIGEST_RE = re.compile(r"sha256:[0-9A-Za-z]+$")
_ENV = ["env", "LC_ALL=C"]
# "kubectl exec" can lose or cut its output and still exit 0. The second start
# point "/." is walked last and only prints itself, so its entry at the end shows
# that the list is whole. It is pruned: nothing below it (/./proc) is walked.
_MARKER = "/."
_FIND = _ENV + [
    "find", "/", _MARKER,
    "(", "-path", "/proc", "-o", "-path", "/sys", "-o", "-path", "/dev",
    "-o", "-path", "/lsrec", ")", "-prune",
    "-o", "-path", _MARKER, "-prune", "-print0",
    "-o", "(", "-name", "*.dist-info", "-o", "-name", "*.egg-info",
    "-o", "-name", "*.whl", "-o", "-name", "*.egg", ")", "-print0",
]
# stderr of find: its paths are chosen by whoever built the image, so only
# whole lines of a known harmless form count
_EXIT_LINE_RE = re.compile(r"command terminated with exit code [0-9]+")
_FIND_HARMLESS_RE = re.compile(
    r"""find: (['‘"]?/.*): (Permission denied|No such file or directory)""")
# GNU find cannot go back to the directory it was started in (a WORKDIR that this
# user may not read). That is no path it searched, so it leaves nothing out, and
# the end marker shows that the search was finished. Harmless, and not a
# directory for "unreadable".
_FIND_CWD_RE = re.compile(
    r"""find: [Ff]ailed to restore initial working directory: (['‘"]?/.*: )?Permission denied""")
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
    return CollectError("kubectl ist fehlgeschlagen (Exit %s): %s" % (code, _trim(stderr)))


def _exec(kc: Kubectl, prefix: List[str], command: List[str],
          timeout: int = _EXEC_TIMEOUT) -> Tuple[int, bytes, str]:
    return kc.run(prefix + command, timeout=timeout, check=False)


def _list_dir(kc: Kubectl, prefix: List[str], directory: str) -> Optional[List[str]]:
    """The names in a directory of the container; None if there is none."""
    code, out, err = _exec(kc, prefix, _ENV + ["ls", "-a", directory], timeout=60)
    if code != 0:
        lines = [ln for ln in err.split("\n") if not _EXIT_LINE_RE.fullmatch(ln)]
        # ls itself exits with 1 (busybox) or 2 (GNU), not with 126 or 127
        if (code in (1, 2) and len(lines) == 1 and lines[0].startswith("ls:")
                and lines[0].endswith("No such file or directory")):
            return None
        raise _failure(code, err)
    names = out.decode("utf-8", errors="surrogateescape").split("\n")
    if names.pop() or "." not in names:
        raise CollectError("Die Ausgabe von ls für %s ist unvollständig." % directory)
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
    paths = [ln for ln in lines if not _FIND_CWD_RE.fullmatch(ln)]
    matches = [_FIND_HARMLESS_RE.fullmatch(ln) for ln in paths]
    if code != 1 or not lines or not all(matches):
        # show the lines that block, not the harmless ones before them
        other = [ln for ln, match in zip(paths, matches) if not match]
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
        if path == "/":  # then nothing at all was searched
            raise _failure(code, stderr)
        denied.add(path)
    return sorted(denied)


def _read_pypi(kc: Kubectl, prefix: List[str]) -> Tuple[Dict[str, List[str]], List[str]]:
    code, out, err = _exec(kc, prefix, _FIND)
    unreadable = _unreadable_paths(code, err)
    entries = out.decode("utf-8", errors="replace").split("\0")
    if entries[-2:] != [_MARKER, ""]:
        raise CollectError("Die Ausgabe von find ist unvollständig: das Ende fehlt.")
    del entries[-2:]
    versions = {}  # type: Dict[str, Set[str]]
    for entry in entries:
        found = dist_name(entry) if entry.startswith("/") else None
        if found is None:
            raise CollectError("In der Ausgabe von find ist kein Paketname erkennbar: %r"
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


def _share_key(spec: dict, pod_user: Optional[int], image_id: Optional[str]) -> Optional[str]:
    """Containers with the same key show the same packages; None: read it itself.

    The image alone does not decide that: mounted volumes, the command and the
    user change what is installed or can be read.
    """
    digest = _DIGEST_RE.search(image_id or "")
    if not digest:
        return None
    mounts = sorted((m.get("mountPath") or "", m.get("subPath") or "")
                    for m in spec.get("volumeMounts") or []
                    if m.get("mountPath") != _SERVICE_ACCOUNT)
    user = (spec.get("securityContext") or {}).get("runAsUser")
    return json.dumps([digest.group(0), mounts, spec.get("command"), spec.get("args"),
                       pod_user if user is None else user])


class ClusterReader:
    """Reads the packages of containers with the same image and settings once,
    also across targets. For one check: what it remembers does not get old."""

    def __init__(self, kubectl: str, runner: Callable = subprocess.run) -> None:
        self.kubectl = kubectl
        self.runner = runner
        # share key -> result, each kind for itself and only if complete
        self._rpm = {}  # type: Dict[str, Dict[str, List[str]]]
        self._pypi = {}  # type: Dict[str, Tuple[Dict[str, List[str]], List[str]]]
        # (kind, share key) -> why: equal containers would hang for as long again
        self._timeouts = {}  # type: Dict[Tuple[str, str], str]

    def _kubectl(self, context: str) -> Kubectl:
        return Kubectl([self.kubectl], context, self.runner)

    def contexts(self) -> List[str]:
        code, out, err = self._kubectl("").run(["config", "get-contexts", "-o", "name"],
                                               check=False)
        if code != 0:
            raise _failure(code, err)
        lines = out.decode("utf-8", errors="replace").splitlines()
        return [ln.strip() for ln in lines if ln.strip()]

    def read_target(self, target: Target, ignored: Collection[str],
                    progress: Optional[Callable[[int, int, str], None]] = None
                    ) -> List[PackageSet]:
        """One PackageSet per container of the target whose name is not ignored.

        ``progress(number, total, pod name)`` is called before each pod. Raises
        CollectError if the pods cannot be listed.
        """
        kc = self._kubectl(target.context)
        result = []
        pods = self._pods(kc, target)
        for number, pod in enumerate(pods, 1):
            if progress:
                progress(number, len(pods), pod["metadata"]["name"])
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
        pod_user = (pod["spec"].get("securityContext") or {}).get("runAsUser")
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
                    key = _share_key(spec, pod_user, current.get("imageID"))
                    result.append(self._read_container(kc, prefix, label, key))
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
                        key: Optional[str]) -> PackageSet:
        result = PackageSet(label, None, None, {}, [])
        if key in self._rpm:
            result.rpm = _copy(self._rpm[key])
        elif ("rpm", key) in self._timeouts:
            result.problems["rpm"] = self._timeouts["rpm", key]
        else:
            try:
                result.rpm = _read_rpm(kc, prefix)
                if key:
                    self._rpm[key] = _copy(result.rpm)
            except RpmDbError as exc:
                result.problems["rpm"] = (
                    "Die rpm-Datenbank im Container ist nicht lesbar (%s)." % exc)
            except CollectError as exc:
                result.problems["rpm"] = str(exc)
                self._remember_timeout("rpm", key, exc)
        if key in self._pypi:
            packages, unreadable = self._pypi[key]
            result.pypi, result.unreadable = _copy(packages), list(unreadable)
        elif ("pypi", key) in self._timeouts:
            result.problems["pypi"] = self._timeouts["pypi", key]
        else:
            try:
                result.pypi, result.unreadable = _read_pypi(kc, prefix)
                if key:
                    self._pypi[key] = (_copy(result.pypi), list(result.unreadable))
            except CollectError as exc:
                result.problems["pypi"] = str(exc)
                self._remember_timeout("pypi", key, exc)
        return result

    def _remember_timeout(self, kind: str, key: Optional[str], error: CollectError) -> None:
        if key and isinstance(error, KubectlTimeout):
            self._timeouts[kind, key] = str(error)
