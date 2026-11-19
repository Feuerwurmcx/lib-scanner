"""Contract between ``lib-scanner collect`` and the pod commands of ``lsrec.py``.

``collect`` builds the command lines it runs in the pod; ``libscanner.pod.main``
parses them. This is the one test file that imports both sides, so a rename on
either side fails here. Only the argument handling runs, never strace.
"""
import json
import subprocess

from libscanner.collect import collect
from libscanner.pod import main as pod_main
from rundir_helpers import event, inventory, observation

LSREC = ["python3", "/lsrec/lsrec.py"]


def _pod():
    probes = {"livenessProbe": {"exec": {"command": ["sh", "-c", "check --deep"]}},
              "readinessProbe": {"exec": {"command": ["/bin/ready"]}}}
    return {"metadata": {"name": "web-1"},
            "spec": {"containers": [dict(name="app", **probes)]},
            "status": {"containerStatuses": [
                {"name": "app", "imageID": "REGISTRY/x@sha256:aaa",
                 "state": {"running": {"startedAt": "2026-11-19T10:00:00Z"}}}]}}


def _lsrec_args(tmp_path):
    """The lsrec.py arguments of every pod command collect runs."""
    seen = []
    fetched = []

    def runner(argv, **kwargs):
        done = lambda out="": subprocess.CompletedProcess(argv, 0, out.encode("utf-8"), b"")
        if "can-i" in argv:
            return done("yes\n")
        if "get" in argv:
            return done(json.dumps({"items": [_pod()]}))
        cmd = argv[argv.index("--") + 1:]
        if cmd[:2] == LSREC:
            seen.append(cmd[2:])
            return done()
        assert cmd[0] == "cat", cmd
        fetched.append(cmd[1])
        name = cmd[1].rsplit("/", 1)[1]
        if name == "inventar.json":
            return done(json.dumps(inventory()))
        source = "app" if name == "beobachtet.json" else "probe"
        return done(json.dumps(observation([event("/bin/sh", kind="exec")], source=source)))

    collect("ns", "app=x", "app", str(tmp_path), runner=runner)
    return seen, fetched


def test_every_pod_command_of_collect_parses_in_lsrec(tmp_path):
    args, _ = _lsrec_args(tmp_path)
    parsed = [pod_main.parse_args(a) for a in args]
    assert None not in parsed, args
    assert [p[0] for p in parsed] == ["snapshot", "inventory", "probe", "probe"]
    assert parsed[1][1] == {"out": "/lsrec/run/inventar.json"}
    assert parsed[2][1] == {"out": "/lsrec/run/probe-0.json", "cmd": ["sh", "-c", "check --deep"]}
    assert parsed[3][1] == {"out": "/lsrec/run/probe-1.json", "cmd": ["/bin/ready"]}


def test_the_files_collect_fetches_are_the_ones_lsrec_writes(tmp_path):
    args, fetched = _lsrec_args(tmp_path)
    outs = [pod_main.parse_args(a)[1].get("out") for a in args]
    # the kit sits at /lsrec in the pod; run and snapshot use its observation file
    written = [pod_main.observation_path("/lsrec")] + [o for o in outs if o]
    assert sorted(fetched) == sorted(written)


def test_parse_args_rejects_what_main_rejects():
    for argv in ([], ["run"], ["run", "x"], ["probe", "--out"], ["snapshot", "x"],
                 ["inventory"], ["inventory", "--out", "a", "b"], ["bogus"]):
        assert pod_main.parse_args(argv) is None, argv
    assert pod_main.parse_args(["run", "--", "app", "-x"]) == ("run", {"cmd": ["app", "-x"]})
