"""Shared builders for run-directory tests."""
import os
from typing import List, Optional

from libscanner.rundir import write_lauf, write_pod

DIGEST = "sha256:aaaa"


def ident(uid: int = 1000, gid: int = 1000, groups=(1000,)) -> dict:
    return {"uid": uid, "gid": gid, "groups": list(groups)}


def observation(events: List[dict], source: str = "app", **health) -> dict:
    h = {"lines": 10, "unparsed": 0, "unresolved": 0, "pipe_broken": False, "strace_exit": None}
    h.update(health)
    return {"schema": 1, "source": source, "started": "2026-11-19T10:00:00Z",
            "updated": "2026-11-19T11:00:00Z", "complete": False, "restarts": 0,
            "health": h, "events": events, "ident": ident()}


def event(path: str, kind: str = "open", count: int = 1, first: str = "2026-11-19T10:00:01Z",
          by: str = "/usr/bin/python3.13", source: str = "app") -> dict:
    return {"path": path, "kind": kind, "first": first, "count": count, "by": by,
            "source": source}


def inventory(packages: Optional[List[dict]] = None, **kw) -> dict:
    inv = {"schema": 1, "os": {"id": "sles", "version_id": "15.7"},
           "complete": {"rpm": True, "pypi": True, "cargo": False}, "unreadable": [],
           "ident": ident(),
           "packages": packages if packages is not None else [
               {"type": "rpm", "name": "glibc", "version": "2.38", "source": "rpmdb",
                "files": ["/lib64/libc.so.6"]}]}
    inv.update(kw)
    return inv


def pod(run_dir, name="web-1", digest=DIGEST, events=None, inv=None, probes=None,
        exec_probes=None, lifecycle_hooks=None, obs_extra=None, **health):
    events = events if events is not None else [event("/lib64/libc.so.6", count=2)]
    probes = probes or []
    meta = {"name": name, "image_digest": digest, "started": "2026-11-19T10:00:00Z",
            "exec_probes": exec_probes if exec_probes is not None else [["sh", "-c", "x"]] * len(probes)}
    if lifecycle_hooks is not None:
        meta["lifecycle_hooks"] = lifecycle_hooks
    obs = observation(events, **health)
    if obs_extra:
        obs.update(obs_extra)
    write_pod(str(run_dir), meta, obs,
              inv if inv is not None else inventory(), probes)


def make_run(run_dir, pods=("web-1",), **kw):
    for name in pods:
        pod(run_dir, name=name, **kw)
    write_lauf(str(run_dir), "app=web", list(pods))


def path_of(run_dir, *parts) -> str:
    return os.path.join(str(run_dir), *parts)
