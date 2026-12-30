"""Stand-ins for the outside world, shared by the tests of the web interface."""
import json
import subprocess
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple, Union

from libscanner.pod.rpmdb import RPM_DB_DIRS
from helpers.make_rpmdb import make_rpmdb

SITE = "/usr/lib/python3.13/site-packages"
DEFAULT_RPM = ({"name": "python313", "version": "3.13.18", "release": "1.1"},)
DEFAULT_FOUND = (SITE + "/sqlparse-0.5.3.dist-info",)

_NO_FILE = "No such file or directory"
_STATE_KEYS = {"container": "containerStatuses", "init": "initContainerStatuses",
               "ephemeral": "ephemeralContainerStatuses"}
_SPEC_KEYS = {"container": "containers", "init": "initContainers",
              "ephemeral": "ephemeralContainers"}


@dataclass
class FakeContainer:
    """One container of a :class:`FakePod` and what can be read inside it.

    ``rpm`` (packages as for ``make_rpmdb``; None: no database at all) and
    ``found`` (paths that ``find`` prints, or its raw output) are enough for
    most tests. ``listings`` (directory to file names) and ``files`` (path to
    content) replace what is derived from ``rpm``. Paths given as ``found`` are
    followed by the end marker ``/.``; raw output is printed as it is.
    ``mounts`` (``volumeMounts`` entries), ``command``, ``args`` and
    ``run_as_user`` go into the pod's spec. ``errors`` maps a program
    (``ls``, ``cat``, ``find``) to ``(exit code, stderr)``; a failing ``find``
    still prints its output, the others print nothing.
    """

    name: str = "django"
    digest: str = "sha256:aaa"  # "": the imageID carries no digest
    state: str = "running"  # running, waiting, terminated or none (no status)
    exit_code: int = 0  # of a terminated container
    kind: str = "container"  # container, init or ephemeral
    restart_policy: str = ""  # "Always" makes an init container a sidecar
    rpm: Optional[Sequence[dict]] = DEFAULT_RPM
    found: Union[bytes, Sequence[str]] = DEFAULT_FOUND
    listings: Optional[Dict[str, List[str]]] = None
    files: Optional[Dict[str, bytes]] = None
    errors: Dict[str, Tuple[int, str]] = field(default_factory=dict)
    mounts: Sequence[dict] = ()
    command: Optional[List[str]] = None
    args: Optional[List[str]] = None
    run_as_user: Optional[int] = None

    def __post_init__(self) -> None:
        listings, files = {}, {}
        if self.rpm is not None:
            listings[RPM_DB_DIRS[0]] = ["Index.db", "Packages.db"]
            files[RPM_DB_DIRS[0] + "/Packages.db"] = make_rpmdb(self.rpm)
        if self.listings is None:
            self.listings = listings
        if self.files is None:
            self.files = files

    def find_output(self) -> bytes:
        if isinstance(self.found, bytes):
            return self.found
        return b"".join(path.encode("utf-8") + b"\0" for path in [*self.found, "/."])

    def spec(self) -> dict:
        entry = {"name": self.name}
        if self.restart_policy:
            entry["restartPolicy"] = self.restart_policy
        if self.mounts:
            entry["volumeMounts"] = list(self.mounts)
        if self.command is not None:
            entry["command"] = self.command
        if self.args is not None:
            entry["args"] = self.args
        if self.run_as_user is not None:
            entry["securityContext"] = {"runAsUser": self.run_as_user}
        return entry

    def status(self) -> Optional[dict]:
        if self.state == "none":
            return None
        state = {"running": {"startedAt": "2026-11-19T10:00:00Z"},
                 "waiting": {"reason": "CrashLoopBackOff"},
                 "terminated": {"exitCode": self.exit_code,
                                "reason": "Error" if self.exit_code else "Completed"}}
        image_id = "REGISTRY/app@" + self.digest if self.digest else "REGISTRY/app:latest"
        return {"name": self.name, "imageID": image_id,
                "state": {self.state: state[self.state]}}


@dataclass
class FakePod:
    name: str
    containers: Sequence[FakeContainer] = field(default_factory=lambda: [FakeContainer()])
    namespace: str = "NAMESPACE"
    labels: Dict[str, str] = field(default_factory=dict)
    phase: str = "Running"
    deleting: bool = False
    run_as_user: Optional[int] = None  # of the pod's securityContext

    def item(self) -> dict:
        meta = {"name": self.name, "namespace": self.namespace, "labels": dict(self.labels)}
        if self.deleting:
            meta["deletionTimestamp"] = "2026-11-19T12:00:00Z"
        spec, status = {}, {"phase": self.phase}
        if self.run_as_user is not None:
            spec["securityContext"] = {"runAsUser": self.run_as_user}
        for c in self.containers:
            spec.setdefault(_SPEC_KEYS[c.kind], []).append(c.spec())
            if c.status() is not None:
                status.setdefault(_STATE_KEYS[c.kind], []).append(c.status())
        return {"metadata": meta, "spec": spec, "status": status}


class FakeCluster:
    """A cluster behind ``kubectl``, to be passed as ``runner`` (``subprocess.run``).

    ``FakeCluster([FakePod("web-1", [FakeContainer("django")])])``

    ``get pods`` answers with the pods of the namespace, narrowed by a
    selector of the form ``key=value[,key=value]``; ``exec`` answers ``ls``,
    ``cat`` and ``find`` from the container. ``contexts`` are the names that
    ``config get-contexts`` prints; all contexts see the same pods.
    ``get_error`` makes ``get pods`` fail with that text. ``pods`` may be
    changed between calls. Every argv is kept in ``calls``.
    """

    def __init__(self, pods: Sequence[FakePod] = (), contexts: Sequence[str] = ("kontext",),
                 get_error: str = "") -> None:
        self.pods = list(pods)
        self.contexts = list(contexts)
        self.get_error = get_error
        self.calls = []  # type: List[List[str]]

    def exec_calls(self, pod: str = "") -> List[List[str]]:
        """The argv of every ``exec``, of one pod if given."""
        return [a for a in self.calls if "exec" in a and (not pod or pod in a)]

    def __call__(self, argv, **kwargs) -> subprocess.CompletedProcess:
        assert isinstance(argv, list) and "timeout" in kwargs
        self.calls.append(argv)

        def done(out=b"", rc=0, err=""):
            return subprocess.CompletedProcess(argv, rc, out, err.encode("utf-8"))

        args = argv[1:]
        if args[:1] == ["--context"]:
            args = args[2:]
        if args == ["config", "get-contexts", "-o", "name"]:
            return done("".join(c + "\n" for c in self.contexts).encode("utf-8"))
        if args[:2] == ["get", "pods"]:
            if self.get_error:
                return done(rc=1, err=self.get_error)
            return done(json.dumps({"items": self._pods(args)}).encode("utf-8"))
        if args[0] == "exec":
            return self._exec(args, done)
        raise AssertionError("unexpected call: %s" % " ".join(argv))

    def _pods(self, args: List[str]) -> List[dict]:
        namespace = args[args.index("-n") + 1]
        wanted = {}
        if "-l" in args:
            wanted = dict(part.split("=", 1) for part in args[args.index("-l") + 1].split(","))
        return [p.item() for p in self.pods
                if p.namespace == namespace and wanted.items() <= p.labels.items()]

    def _exec(self, args, done):
        assert args[1] == "-n" and args[4] == "-c" and args[6] == "--"
        namespace, pod_name, name, cmd = args[2], args[3], args[5], args[7:]
        container = next(c for p in self.pods
                         if (p.namespace, p.name) == (namespace, pod_name)
                         for c in p.containers if c.name == name)
        if container.state != "running":
            return done(rc=1, err="error: unable to upgrade connection: container not found")
        if cmd[:2] == ["env", "LC_ALL=C"]:
            cmd = cmd[2:]
        program = cmd[0]
        if program in container.errors:
            rc, err = container.errors[program]
            return done(container.find_output() if program == "find" else b"", rc, err)
        if program == "ls":
            directory = cmd[-1]
            if directory not in container.listings:
                return done(rc=2, err="ls: cannot access '%s': %s\n"
                            "command terminated with exit code 2" % (directory, _NO_FILE))
            names = [".", ".."] + container.listings[directory]
            return done("".join(n + "\n" for n in names).encode("utf-8"))
        if program == "cat":
            if cmd[1] not in container.files:
                return done(rc=1, err="cat: %s: %s" % (cmd[1], _NO_FILE))
            return done(container.files[cmd[1]])
        if program == "find":
            return done(container.find_output())
        raise AssertionError("unexpected program: %s" % " ".join(cmd))
