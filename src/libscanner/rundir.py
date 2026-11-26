"""Run directory: written by ``collect``, read and checked by ``report``.

Layout::

    lauf.json
    pods/<pod>/pod.json
    pods/<pod>/beobachtet.json
    pods/<pod>/inventar.json
    pods/<pod>/probe-<n>.json

Anything doubtful makes the run invalid: damaged, missing or empty measurement
data must never be read as "nothing was observed".
"""
import json
import os
import re
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

SCHEMA = 1
EVENT_KINDS = ("exec", "open")
IDENT_MARKER = "<Inventar lief nicht mit den Rechten der App>"
_POD_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


class InvalidRun(Exception):
    def __init__(self, problems: List[str]) -> None:
        self.problems = list(problems)
        super().__init__("; ".join(self.problems))


@dataclass
class Run:
    image_digest: str
    pods: List[dict]
    inventory: dict
    events: List[dict]
    health: dict
    exec_probes: List[List[str]]
    window: Tuple[str, str]
    lifecycle_hooks: List[List[str]] = field(default_factory=list)


def _is_command_list(value: Any) -> bool:
    return isinstance(value, list) and all(
        isinstance(c, list) and all(isinstance(a, str) for a in c) for c in value)


def _check_pod_name(name: Any) -> None:
    if not isinstance(name, str) or not _POD_NAME_RE.match(name) or ".." in name:
        raise ValueError("unsafe pod name: %r" % (name,))


def _write_json(path: str, data: Any) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        # ensure_ascii: non-UTF-8 file names (lone surrogates) must not abort the write
        json.dump(data, fh, ensure_ascii=True, indent=2)
        fh.write("\n")


def write_pod(run_dir: str, pod_meta: dict, beobachtet: dict, inventar: dict,
              probes: List[dict]) -> None:
    name = pod_meta.get("name")
    _check_pod_name(name)
    base = os.path.join(run_dir, "pods", name)
    _write_json(os.path.join(base, "pod.json"), pod_meta)
    _write_json(os.path.join(base, "beobachtet.json"), beobachtet)
    _write_json(os.path.join(base, "inventar.json"), inventar)
    for n, probe in enumerate(probes):
        _write_json(os.path.join(base, "probe-%d.json" % n), probe)


def write_lauf(run_dir: str, selector: str, pods: List[str]) -> None:
    for name in pods:
        _check_pod_name(name)
    collected = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    _write_json(os.path.join(run_dir, "lauf.json"),
                {"schema": SCHEMA, "collected": collected, "selector": selector,
                 "pods": list(pods)})


def _read_json(path: str, label: str, problems: List[str],
               schema: bool = True) -> Optional[dict]:
    if not os.path.exists(path):
        problems.append("%s fehlt" % label)
        return None
    try:
        with open(path, "rb") as fh:
            data = json.loads(fh.read().decode("utf-8"))
    except (OSError, ValueError) as exc:
        problems.append("%s ist nicht lesbar oder kein gültiges JSON (%s)" % (label, exc))
        return None
    if not isinstance(data, dict):
        problems.append("%s ist kein JSON-Objekt" % label)
        return None
    if schema and (data.get("schema") != SCHEMA or isinstance(data.get("schema"), bool)):
        problems.append("%s hat nicht das Schema %d" % (label, SCHEMA))
        return None
    return data


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _check_ident(data: dict, label: str,
                 problems: List[str]) -> Optional[Tuple[int, frozenset]]:
    """The identity of a file as (uid, {gid} | groups); None if absent or invalid.

    Absent is allowed (the caller treats it as "not verifiable"); present but
    malformed is a problem.
    """
    if "ident" not in data:
        return None
    ident = data["ident"]
    if (not isinstance(ident, dict) or not _is_int(ident.get("uid"))
            or not _is_int(ident.get("gid")) or not isinstance(ident.get("groups"), list)
            or not all(_is_int(g) for g in ident["groups"])):
        problems.append("%s: 'ident' ist ungültig (erwartet uid, gid, groups als Zahlen)" % label)
        return None
    return ident["uid"], frozenset([ident["gid"]] + ident["groups"])


def _covers(inv_ident: Optional[Tuple[int, frozenset]],
            app_ident: Optional[Tuple[int, frozenset]]) -> bool:
    """May the inventory user do everything the app user can? Unknown means no."""
    if inv_ident is None or app_ident is None:
        return False
    return inv_ident[0] == 0 or (inv_ident[0] == app_ident[0] and app_ident[1] <= inv_ident[1])


def _check_observation(data: dict, label: str, default_source: str,
                       problems: List[str]) -> Optional[Tuple[List[dict], dict]]:
    """Return (events, health) of an observation/probe file, or None if invalid."""
    start = len(problems)
    events = data.get("events")
    health = data.get("health")
    if not isinstance(events, list):
        problems.append("%s: 'events' fehlt oder ist keine Liste" % label)
    elif not events:
        problems.append("%s enthält keine Ereignisse; die Messung hat nicht funktioniert" % label)
    if not isinstance(health, dict):
        problems.append("%s: 'health' fehlt oder ist kein Objekt" % label)
    if len(problems) > start:
        return None
    for key in ("lines", "unparsed", "unresolved"):
        if not _is_int(health.get(key)):
            problems.append("%s: health.%s fehlt oder ist keine Zahl" % (label, key))
    pipe = health.get("pipe_broken")
    if not isinstance(pipe, bool):
        problems.append("%s: health.pipe_broken fehlt oder ist kein Boolean" % label)
    lost_tail = health.get("lost_tail", False)
    if not isinstance(lost_tail, bool):
        problems.append("%s: health.lost_tail ist kein Boolean" % label)
    restarts = data.get("restarts", 0)
    if not _is_int(restarts) or restarts < 0:
        problems.append("%s: restarts ist keine Zahl" % label)
    if len(problems) > start:
        return None
    if health["unparsed"] > 0:
        problems.append("%s: %d Zeilen der Messung nicht auswertbar" % (label, health["unparsed"]))
    if health["unresolved"] > 0:
        problems.append("%s: %d Pfade der Messung nicht auflösbar" % (label, health["unresolved"]))
    if pipe:
        problems.append("%s: Messkanal abgebrochen (pipe_broken)" % label)
    if lost_tail:
        problems.append("%s: Ein früherer Start des Containers endete ohne abschließenden "
                        "Schnappschuss; bis zu einem Schnappschuss-Intervall an Beobachtungen "
                        "fehlt (lost_tail)" % label)
    clean = []  # type: List[dict]
    for i, ev in enumerate(events):
        if (not isinstance(ev, dict) or not isinstance(ev.get("path"), str)
                or ev.get("kind") not in EVENT_KINDS or not _is_int(ev.get("count"))
                or ev["count"] < 0 or not isinstance(ev.get("first", ""), str)
                or not isinstance(ev.get("by", ""), str)):
            problems.append("%s: Ereignis %d ist ungültig" % (label, i))
            return None
        source = ev.get("source", default_source)
        clean.append({"path": ev["path"], "kind": ev["kind"], "first": ev.get("first", ""),
                      "count": ev["count"], "by": ev.get("by", ""),
                      "source": "app" if source == "app" else "probe"})
    return clean, {"lines": health["lines"], "unparsed": health["unparsed"],
                   "unresolved": health["unresolved"], "pipe_broken": pipe,
                   "lost_tail": lost_tail, "restarts": restarts}


def _check_inventory(data: dict, label: str, problems: List[str]) -> bool:
    start = len(problems)
    packages = data.get("packages")
    complete = data.get("complete")
    unreadable = data.get("unreadable", [])
    if not isinstance(packages, list):
        problems.append("%s: 'packages' fehlt oder ist keine Liste" % label)
    if not isinstance(complete, dict):
        problems.append("%s: 'complete' fehlt oder ist kein Objekt" % label)
    if not isinstance(unreadable, list) or not all(isinstance(p, str) for p in unreadable):
        problems.append("%s: 'unreadable' ist keine Liste von Pfaden" % label)
    unscanned = data.get("unscanned", [])
    if not isinstance(unscanned, list) or not all(isinstance(p, str) for p in unscanned):
        problems.append("%s: 'unscanned' ist keine Liste von Pfaden" % label)
    if len(problems) > start:
        return False
    if not packages:
        problems.append("%s enthält keine Pakete; das Inventar hat nicht funktioniert" % label)
        return False
    for i, pkg in enumerate(packages):
        if (not isinstance(pkg, dict)
                or not all(isinstance(pkg.get(k), str) for k in ("type", "name", "version", "source"))
                or not isinstance(pkg.get("files", []), list)
                or not all(isinstance(f, str) for f in pkg.get("files", []))):
            problems.append("%s: Paketeintrag %d ist ungültig" % (label, i))
            return False
    return True


def _merge_events(sources: List[List[dict]]) -> List[dict]:
    merged = {}  # type: Dict[Tuple[str, str], dict]
    for events in sources:
        for ev in events:
            key = (ev["path"], ev["kind"])
            cur = merged.get(key)
            if cur is None:
                merged[key] = dict(ev)
                continue
            cur["count"] += ev["count"]
            if ev["first"] < cur["first"]:
                cur["first"], cur["by"] = ev["first"], ev["by"]
            if ev["source"] == "app":
                cur["source"] = "app"
    return [merged[k] for k in sorted(merged)]


def _merge_inventories(inventories: List[dict]) -> dict:
    packages = []  # type: List[dict]
    seen = set()
    for inv in inventories:
        for pkg in inv["packages"]:
            key = json.dumps(pkg, sort_keys=True)
            if key not in seen:
                seen.add(key)
                packages.append(pkg)
    kinds = set()
    for inv in inventories:
        kinds.update(inv["complete"])
    complete = {k: all(inv["complete"].get(k) is True for inv in inventories)
                for k in sorted(kinds)}
    unreadable = sorted({p for inv in inventories for p in inv.get("unreadable", [])})
    unscanned = sorted({p for inv in inventories for p in inv.get("unscanned", [])})
    return {"schema": SCHEMA, "os": inventories[0].get("os"), "complete": complete,
            "unreadable": unreadable, "unscanned": unscanned, "packages": packages}


def load_run(run_dir: str, image_digest: Optional[str] = None) -> Run:
    problems = []  # type: List[str]
    lauf = _read_json(os.path.join(run_dir, "lauf.json"), "lauf.json", problems)
    if lauf is None:
        raise InvalidRun(problems)
    names = lauf.get("pods")
    if (not isinstance(names, list) or not names
            or not all(isinstance(n, str) for n in names)):
        raise InvalidRun(problems + ["lauf.json nennt keine Pods"])
    names = sorted(set(names))

    metas = []  # type: List[Tuple[str, str, dict]]
    for name in names:
        if not _POD_NAME_RE.match(name) or ".." in name:
            problems.append("Pod-Name %r ist ungültig" % name)
            continue
        base = os.path.join(run_dir, "pods", name)
        if not os.path.isdir(base):
            problems.append("Verzeichnis für Pod %s fehlt" % name)
            continue
        meta = _read_json(os.path.join(base, "pod.json"), "%s/pod.json" % name, problems,
                          schema=False)
        if meta is None:
            continue
        digest = meta.get("image_digest")
        if not isinstance(digest, str) or not digest:
            problems.append("%s/pod.json hat keinen image_digest" % name)
            continue
        if not _is_command_list(meta.get("exec_probes", [])):
            problems.append("%s/pod.json: exec_probes ist ungültig" % name)
            continue
        if not _is_command_list(meta.get("lifecycle_hooks", [])):
            problems.append("%s/pod.json: lifecycle_hooks ist ungültig" % name)
            continue
        metas.append((name, digest, meta))

    digests = sorted({d for _, d, _ in metas})
    if image_digest is not None:
        used = [m for m in metas if m[1] == image_digest]
        if not used:
            problems.append("Kein Pod im Lauf hat den Image-Digest %s" % image_digest)
        selected = image_digest
    else:
        used = metas
        if len(digests) > 1:
            problems.append("Die Pods haben mehrere Image-Digests (%s); --image-digest wählt einen"
                            % ", ".join(digests))
        selected = digests[0] if digests else ""

    inventories = []  # type: List[dict]
    event_sources = []  # type: List[List[dict]]
    health = {"lines": 0, "unparsed": 0, "unresolved": 0, "pipe_broken": False,
              "lost_tail": False, "restarts": 0}
    starts = []  # type: List[str]
    updates = []  # type: List[str]
    exec_probes = []  # type: List[List[str]]
    lifecycle_hooks = []  # type: List[List[str]]
    for name, _digest, meta in used:
        for hook in meta.get("lifecycle_hooks", []):
            if hook not in lifecycle_hooks:
                lifecycle_hooks.append(hook)
        base = os.path.join(run_dir, "pods", name)
        app_ident = None  # type: Optional[Tuple[int, frozenset]]
        files = [("beobachtet.json", "app")]
        probes = meta.get("exec_probes", [])
        files += [("probe-%d.json" % n, "probe") for n in range(len(probes))]
        for probe in probes:
            if probe not in exec_probes:
                exec_probes.append(probe)
        for fname, default_source in files:
            label = "%s/%s" % (name, fname)
            data = _read_json(os.path.join(base, fname), label, problems)
            if data is None:
                continue
            ident = _check_ident(data, label, problems)
            checked = _check_observation(data, label, default_source, problems)
            if checked is None:
                continue
            events, h = checked
            event_sources.append(events)
            for key in ("lines", "unparsed", "unresolved"):
                health[key] += h[key]
            health["pipe_broken"] = health["pipe_broken"] or h["pipe_broken"]
            health["lost_tail"] = health["lost_tail"] or h["lost_tail"]
            if default_source == "app":
                health["restarts"] += h["restarts"]
                app_ident = ident
            if isinstance(data.get("started"), str):
                starts.append(data["started"])
            if isinstance(data.get("updated"), str):
                updates.append(data["updated"])
        label = "%s/inventar.json" % name
        inv = _read_json(os.path.join(base, "inventar.json"), label, problems)
        if inv is not None and _check_inventory(inv, label, problems):
            inv_ident = _check_ident(inv, label, problems)
            if not _covers(inv_ident, app_ident):
                inv = dict(inv)
                for key in ("unscanned", "unreadable"):
                    inv[key] = list(inv.get(key, [])) + [IDENT_MARKER]
            inventories.append(inv)

    if problems:
        raise InvalidRun(problems)
    return Run(
        image_digest=selected,
        pods=[m for _, _, m in used],
        inventory=_merge_inventories(inventories),
        events=_merge_events(event_sources),
        health=health,
        exec_probes=exec_probes,
        window=(min(starts) if starts else "", max(updates) if updates else ""),
        lifecycle_hooks=lifecycle_hooks,
    )
