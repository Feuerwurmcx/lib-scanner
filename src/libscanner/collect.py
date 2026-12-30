"""``lib-scanner collect``: fetch measurement data from pods via ``kubectl exec``.

Talks to the cluster only through the ``kubectl`` command line. Anything
doubtful raises ``CollectError``; ``lauf.json`` is written last, only after
every pod was collected.
"""
import json
import os
import subprocess
from typing import Any, Callable, List, Optional, Sequence, Tuple

from libscanner.kubectl import CollectError, Kubectl
from libscanner.rundir import write_lauf, write_pod

_LSREC = "/lsrec/lsrec.py"
_RUN = "/lsrec/run"
_EXEC_TIMEOUT = 600
_PROBE_KEYS = ("livenessProbe", "readinessProbe", "startupProbe")
_HOOK_KEYS = ("postStart", "preStop")


def _image_digest(image_id: Any, pod: str) -> str:
    if isinstance(image_id, str) and "sha256:" in image_id:
        return image_id[image_id.index("sha256:"):]
    raise CollectError("Pod %s: imageID enthält keinen sha256-Digest (%r)" % (pod, image_id))


def _exec_command(handler: Any, pod: str, key: str) -> Optional[List[str]]:
    """``exec.command`` of a probe or lifecycle handler; None if it is no exec handler."""
    command = ((handler or {}).get("exec") or {}).get("command")
    if command is None:
        return None
    if not isinstance(command, list) or not all(isinstance(a, str) for a in command):
        raise CollectError("Pod %s: %s hat keinen gültigen exec.command" % (pod, key))
    return list(command)


def _check_permission(kc: Kubectl, namespace: str) -> None:
    """Only a ``no`` is a missing permission; anything else is kubectl failing."""
    rc, out, err = kc.run(["auth", "can-i", "create", "pods/exec", "-n", namespace], check=False)
    answer = out.decode("utf-8", errors="replace").strip()
    if answer == "yes":
        return
    if answer == "no" or answer.startswith("no "):  # "no - <reason>"
        message = ("Keine Berechtigung für 'kubectl exec' in Namespace %s. Der Weg über das "
                   "Container-Log ist noch nicht umgesetzt." % namespace)
        rest = "\n".join(line for line in err.splitlines() if not line.startswith("Warning:"))
        raise CollectError("\n".join(filter(None, (message, rest.strip()))))
    raise CollectError("kubectl konnte die Berechtigung nicht prüfen:\n%s"
                       % (err or "Antwort %r (Exit %s)" % (answer, rc)))


def _describe_pod(item: dict, container: str) -> dict:
    name = (item.get("metadata") or {}).get("name")
    if not isinstance(name, str):
        raise CollectError("Pod ohne Namen in der kubectl-Antwort")
    spec = next((c for c in (item.get("spec") or {}).get("containers") or []
                 if c.get("name") == container), None)
    stat = next((c for c in (item.get("status") or {}).get("containerStatuses") or []
                 if c.get("name") == container), None)
    if spec is None or stat is None:
        raise CollectError("Pod %s hat keinen Container %s" % (name, container))
    running = (stat.get("state") or {}).get("running")
    if not isinstance(running, dict):
        raise CollectError("Pod %s: Container %s läuft nicht" % (name, container))
    probes = []  # type: List[List[str]]
    for key in _PROBE_KEYS:
        command = _exec_command(spec.get(key), name, key)
        if command and command not in probes:
            probes.append(command)
    # Started by the kubelet outside the strace tree like exec probes, but
    # never replayed: hooks have side effects. The report lists them as a gap.
    hooks = []  # type: List[List[str]]
    for key in _HOOK_KEYS:
        command = _exec_command((spec.get("lifecycle") or {}).get(key), name, key)
        if command and command not in hooks:
            hooks.append(command)
    return {"name": name,
            "image_digest": _image_digest(stat.get("imageID"), name),
            "started": running.get("startedAt") or "",
            "exec_probes": probes,
            "lifecycle_hooks": hooks}


def _json_object(raw: bytes, what: str) -> dict:
    try:
        data = json.loads(raw.decode("utf-8"))
    except ValueError as exc:  # includes UnicodeDecodeError
        raise CollectError("%s ist kein gültiges JSON (%s)" % (what, exc))
    if not isinstance(data, dict):
        raise CollectError("%s ist kein JSON-Objekt" % what)
    return data


def _collect_pod(kc: Kubectl, namespace: str, container: str, meta: dict) -> Tuple[dict, dict, List[dict]]:
    name = meta["name"]
    pod_args = ["exec", "-n", namespace, name, "-c", container, "--"]

    def pod_run(*cmd: str) -> bytes:
        return kc.run(pod_args + list(cmd), timeout=_EXEC_TIMEOUT)[1]

    pod_run("python3", _LSREC, "snapshot")
    pod_run("python3", _LSREC, "inventory", "--out", _RUN + "/inventar.json")
    for i, command in enumerate(meta["exec_probes"]):
        pod_run("python3", _LSREC, "probe", "--out", "%s/probe-%d.json" % (_RUN, i),
                "--", *command)

    def fetch(fname: str) -> dict:
        raw = pod_run("cat", "%s/%s" % (_RUN, fname))
        return _json_object(raw, "%s von Pod %s" % (fname, name))

    beobachtet = fetch("beobachtet.json")
    inventar = fetch("inventar.json")
    probes = [fetch("probe-%d.json" % i) for i in range(len(meta["exec_probes"]))]
    return beobachtet, inventar, probes


def collect(namespace: str, selector: str, container: str, out_dir: str,
            kubectl: Sequence[str] = ("kubectl",),
            runner: Optional[Callable] = None, context: Optional[str] = None,
            progress: Optional[Callable[[int, int, str], None]] = None) -> List[str]:
    """Collect measurement data of all matching pods into ``out_dir``.

    Returns the names of the collected pods. ``runner`` defaults to
    ``subprocess.run`` (resolved at call time). ``progress`` is called before
    each pod with its number (from 1), the number of pods and its name.
    """
    if os.path.exists(os.path.join(out_dir, "lauf.json")):
        raise CollectError("%s enthält schon ein lauf.json; Läufe werden nicht vermischt"
                           % out_dir)
    kc = Kubectl(kubectl, context, runner if runner is not None else subprocess.run)

    _check_permission(kc, namespace)

    _, out, _ = kc.run(["get", "pods", "-n", namespace, "-l", selector, "-o", "json"])
    try:
        items = json.loads(out.decode("utf-8")).get("items")
    except (ValueError, AttributeError) as exc:
        raise CollectError("Antwort von 'kubectl get pods' ist kein gültiges JSON (%s)" % exc)
    if not isinstance(items, list):
        raise CollectError("Antwort von 'kubectl get pods' enthält keine Pod-Liste")
    items = [i for i in items
             if isinstance(i, dict) and not (i.get("metadata") or {}).get("deletionTimestamp")]
    if not items:
        raise CollectError("Keine Pods für Selector %s in Namespace %s gefunden"
                           % (selector, namespace))

    metas = [_describe_pod(item, container) for item in items]
    os.makedirs(out_dir, exist_ok=True)
    collected = []  # type: List[str]
    for number, meta in enumerate(metas, 1):
        if progress is not None:
            progress(number, len(metas), meta["name"])
        beobachtet, inventar, probes = _collect_pod(kc, namespace, container, meta)
        try:
            write_pod(out_dir, meta, beobachtet, inventar, probes)
        except ValueError as exc:
            raise CollectError(str(exc))
        collected.append(meta["name"])
    write_lauf(out_dir, selector, collected)
    return collected
