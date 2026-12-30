import json
import subprocess

import pytest

from libscanner.cli import main
from libscanner.collect import CollectError, collect
from libscanner.rundir import load_run
from rundir_helpers import event, inventory, observation

DIGEST = "sha256:aaa"


def k8s_pod(name, digest="sha256:aaa", probes=(), running=True, image_id=None,
            deleting=False, container="app", http=False, lifecycle=None):
    spec = {"name": container}
    if lifecycle is not None:
        spec["lifecycle"] = lifecycle
    for kind, cmd in zip(("livenessProbe", "readinessProbe", "startupProbe"), probes):
        spec[kind] = {"exec": {"command": list(cmd)}}
    if http:
        spec["livenessProbe"] = {"httpGet": {"path": "/", "port": 80}}
        spec["readinessProbe"] = {"tcpSocket": {"port": 80}}
        spec["startupProbe"] = {"grpc": {"port": 80}}
    state = ({"running": {"startedAt": "2026-11-19T10:00:00Z"}} if running
             else {"waiting": {"reason": "CrashLoopBackOff"}})
    meta = {"name": name}
    if deleting:
        meta["deletionTimestamp"] = "2026-11-19T12:00:00Z"
    return {"metadata": meta, "spec": {"containers": [spec]},
            "status": {"containerStatuses": [
                {"name": container, "imageID": image_id or ("REGISTRY/x@" + digest),
                 "state": state}]}}


class FakeKubectl:
    def __init__(self, pods, can_i="yes\n", can_i_rc=0, files=None, fail=None):
        self.pods = pods
        self.can_i = can_i
        self.can_i_rc = can_i_rc
        self.files = files or {}
        self.fail = fail  # (substring of command, stderr)
        self.calls = []
        self.kwargs = []

    def __call__(self, argv, **kwargs):
        assert isinstance(argv, list)
        self.calls.append(argv)
        self.kwargs.append(kwargs)
        done = lambda out="", rc=0, err="": subprocess.CompletedProcess(
            argv, rc, out.encode("utf-8"), err.encode("utf-8"))
        line = " ".join(argv)
        if self.fail and self.fail[0] in line:
            return done(rc=1, err=self.fail[1])
        if "auth can-i" in line:
            return done(self.can_i, self.can_i_rc)
        if " get pods" in line:
            return done(json.dumps({"items": self.pods}))
        if "--" in argv and "exec" in argv:
            pod_name = argv[argv.index("exec") + 3 if "-n" in argv else 0]
            cmd = argv[argv.index("--") + 1:]
            if cmd[0] == "cat":
                fname = cmd[1].rsplit("/", 1)[1]
                if fname in self.files:
                    return done(self.files[fname])
                if fname == "beobachtet.json":
                    return done(json.dumps(observation([event("/lib64/libc.so.6")])))
                if fname == "inventar.json":
                    return done(json.dumps(inventory()))
                return done(json.dumps(observation([event("/bin/sh", kind="exec")], source="probe")))
            return done()
        raise AssertionError("unexpected call: %s" % line)

    def exec_calls(self, pod_name):
        out = []
        for argv in self.calls:
            if "exec" in argv and argv[argv.index("exec") + 3] == pod_name:
                cmd = argv[argv.index("--") + 1:]
                if cmd[0] == "cat":
                    out.append("cat " + cmd[1].rsplit("/", 1)[1])
                else:
                    out.append(cmd[2])
        return out

    def exec_argvs(self):
        return [a for a in self.calls if "exec" in a and "--" in a]

    def kubectl_calls(self):
        return [a for a in self.calls if "auth" in a or "get" in a]


def run(tmp_path, k, **kw):
    return collect("ns", "app=x", "app", str(tmp_path), runner=k, **kw)


def test_happy_path_writes_run_dir(tmp_path):
    k = FakeKubectl(pods=[k8s_pod("web-1", digest="sha256:aaa", probes=[["sh", "-c", "true"]])])
    assert run(tmp_path, k) == ["web-1"]
    meta = json.loads((tmp_path / "pods/web-1/pod.json").read_text())
    assert meta["image_digest"] == "sha256:aaa" and meta["exec_probes"] == [["sh", "-c", "true"]]
    assert meta["started"] == "2026-11-19T10:00:00Z"
    assert (tmp_path / "pods/web-1/probe-0.json").exists() and (tmp_path / "lauf.json").exists()


def test_order_of_pod_commands(tmp_path):
    k = FakeKubectl(pods=[k8s_pod("web-1", probes=[["sh", "-c", "true"]])])
    run(tmp_path, k)
    assert k.exec_calls("web-1") == ["snapshot", "inventory", "probe", "cat beobachtet.json",
                                     "cat inventar.json", "cat probe-0.json"]
    argvs = {a[a.index("--") + 1:][2]: a[a.index("--") + 1:] for a in k.exec_argvs()
             if a[a.index("--") + 1] != "cat"}
    assert argvs["snapshot"] == ["python3", "/lsrec/lsrec.py", "snapshot"]
    assert argvs["inventory"][3:] == ["--out", "/lsrec/run/inventar.json"]
    assert argvs["probe"][3:] == ["--out", "/lsrec/run/probe-0.json", "--", "sh", "-c", "true"]


def test_every_exec_names_the_container(tmp_path):
    k = FakeKubectl(pods=[k8s_pod("web-1", probes=[["a"]])])
    run(tmp_path, k)
    assert k.exec_argvs()
    for argv in k.exec_argvs():
        i = argv.index("-c")
        assert argv[i + 1] == "app" and i < argv.index("--")
        assert argv[argv.index("-n") + 1] == "ns"


def test_http_probes_are_ignored(tmp_path):
    k = FakeKubectl(pods=[k8s_pod("web-1", http=True)])
    run(tmp_path, k)
    meta = json.loads((tmp_path / "pods/web-1/pod.json").read_text())
    assert meta["exec_probes"] == []
    assert "probe" not in k.exec_calls("web-1")


def test_probe_command_args_pass_through_unchanged(tmp_path):
    cmd = ["sh", "-c", "echo 'a b'; exit 0", "$HOME"]
    k = FakeKubectl(pods=[k8s_pod("web-1", probes=[cmd])])
    run(tmp_path, k)
    probe = [a for a in k.exec_argvs() if "probe" in a][0]
    assert probe[probe.index("--", probe.index("--") + 1) + 1:] == cmd


def test_preflight_no_raises(tmp_path):
    k = FakeKubectl(pods=[k8s_pod("web-1")], can_i="no\n", can_i_rc=1)
    with pytest.raises(CollectError, match="Container-Log"):
        run(tmp_path, k)
    assert len(k.calls) == 1


def _preflight_error(tmp_path, stdout, rc, stderr):
    k = FakeKubectl(pods=[k8s_pod("web-1")])

    def runner(argv, **kwargs):
        k.calls.append(argv)
        return subprocess.CompletedProcess(argv, rc, stdout.encode(), stderr.encode())

    with pytest.raises(CollectError) as caught:
        run(tmp_path, runner)
    assert len(k.calls) == 1
    return str(caught.value)


@pytest.mark.parametrize("stdout", ["no\n", "no - no RBAC policy matched\n"])
def test_preflight_no_names_the_missing_permission(tmp_path, stdout):
    message = _preflight_error(tmp_path, stdout, 1, "Warning: resource is not namespace "
                                                    "scoped\n")
    assert message.startswith("Keine Berechtigung") and "Warning" not in message


def test_preflight_no_keeps_what_kubectl_says_besides_warnings(tmp_path):
    message = _preflight_error(tmp_path, "no\n", 1, "Warning: x\nerror: webhook denied\n")
    assert message.startswith("Keine Berechtigung")
    assert message.endswith("\nerror: webhook denied") and "Warning" not in message


@pytest.mark.parametrize("stderr", [
    "Unable to connect to the server: dial tcp: no such host",
    "error: You must be logged in to the server (Unauthorized)",
    'error: context "weg" does not exist'])
def test_preflight_failure_shows_what_kubectl_says(tmp_path, stderr):
    message = _preflight_error(tmp_path, "", 1, stderr + "\n")
    assert message == "kubectl konnte die Berechtigung nicht prüfen:\n" + stderr


def test_preflight_failure_without_stderr_names_the_answer(tmp_path):
    message = _preflight_error(tmp_path, "vielleicht\n", 0, "")
    assert message == ("kubectl konnte die Berechtigung nicht prüfen:\n"
                       "Antwort 'vielleicht' (Exit 0)")


def test_preflight_garbage_output_raises(tmp_path):
    k = FakeKubectl(pods=[k8s_pod("web-1")], can_i="", can_i_rc=0)
    with pytest.raises(CollectError):
        run(tmp_path, k)
    assert len(k.calls) == 1


def test_no_pods_raises(tmp_path):
    with pytest.raises(CollectError):
        run(tmp_path, FakeKubectl(pods=[]))


def test_deleting_pod_is_skipped(tmp_path):
    k = FakeKubectl(pods=[k8s_pod("web-1", deleting=True), k8s_pod("web-2")])
    assert run(tmp_path, k) == ["web-2"]
    assert not (tmp_path / "pods/web-1").exists()


def test_only_deleting_pods_raises(tmp_path):
    with pytest.raises(CollectError):
        run(tmp_path, FakeKubectl(pods=[k8s_pod("web-1", deleting=True)]))


def test_container_not_running_raises(tmp_path):
    k = FakeKubectl(pods=[k8s_pod("web-1", running=False)])
    with pytest.raises(CollectError, match="web-1"):
        run(tmp_path, k)
    assert not k.exec_argvs()


def test_missing_container_raises(tmp_path):
    k = FakeKubectl(pods=[k8s_pod("web-1", container="other")])
    with pytest.raises(CollectError, match="app"):
        run(tmp_path, k)


@pytest.mark.parametrize("image_id,expected", [
    ("REGISTRY/x@sha256:abc", "sha256:abc"),
    ("docker-pullable://REGISTRY/x@sha256:abc", "sha256:abc"),
    ("sha256:abc", "sha256:abc"),
])
def test_image_digest_forms(tmp_path, image_id, expected):
    run(tmp_path, FakeKubectl(pods=[k8s_pod("web-1", image_id=image_id)]))
    assert json.loads((tmp_path / "pods/web-1/pod.json").read_text())["image_digest"] == expected


def test_image_id_without_digest_raises(tmp_path):
    with pytest.raises(CollectError, match="sha256"):
        run(tmp_path, FakeKubectl(pods=[k8s_pod("web-1", image_id="REGISTRY/x:latest")]))


def test_failed_exec_raises_with_stderr(tmp_path):
    k = FakeKubectl(pods=[k8s_pod("web-1")], fail=("lsrec.py inventory", "boom: kein rpm"))
    with pytest.raises(CollectError) as exc:
        run(tmp_path, k)
    assert "boom: kein rpm" in str(exc.value) and "inventory" in str(exc.value)
    assert not (tmp_path / "lauf.json").exists()


def test_non_json_output_raises(tmp_path):
    k = FakeKubectl(pods=[k8s_pod("web-1")], files={"beobachtet.json": "Fehler"})
    with pytest.raises(CollectError):
        run(tmp_path, k)
    assert not (tmp_path / "pods" / "web-1").exists()
    assert not (tmp_path / "lauf.json").exists()


def test_non_object_json_raises(tmp_path):
    k = FakeKubectl(pods=[k8s_pod("web-1")], files={"inventar.json": "[1]"})
    with pytest.raises(CollectError):
        run(tmp_path, k)
    assert not (tmp_path / "pods" / "web-1").exists()


def test_undecodable_file_raises(tmp_path):
    k = FakeKubectl(pods=[k8s_pod("web-1")])
    inner = k.__call__

    def runner(argv, **kw):
        res = inner(argv, **kw)
        if argv[-1].endswith("beobachtet.json") and argv[-2] == "cat":
            return subprocess.CompletedProcess(argv, 0, b"\xff\xfe{}", b"")
        return res

    with pytest.raises(CollectError):
        collect("ns", "app=x", "app", str(tmp_path), runner=runner)
    assert not (tmp_path / "pods" / "web-1").exists()


def test_second_pod_failure_writes_no_lauf(tmp_path):
    k = FakeKubectl(pods=[k8s_pod("web-1"), k8s_pod("web-2")],
                    fail=("web-2 -c app -- python3 /lsrec/lsrec.py snapshot", "weg"))
    with pytest.raises(CollectError):
        run(tmp_path, k)
    assert not (tmp_path / "lauf.json").exists()


def test_existing_lauf_json_refuses_before_any_call(tmp_path):
    (tmp_path / "lauf.json").write_text("{}")
    k = FakeKubectl(pods=[k8s_pod("web-1")])
    with pytest.raises(CollectError, match="lauf.json"):
        run(tmp_path, k)
    assert k.calls == []


def test_out_dir_is_created(tmp_path):
    out = tmp_path / "neu" / "lauf"
    collect("ns", "app=x", "app", str(out), runner=FakeKubectl(pods=[k8s_pod("web-1")]))
    assert (out / "lauf.json").exists()


def test_context_and_kubectl_path_are_used(tmp_path):
    k = FakeKubectl(pods=[k8s_pod("web-1", probes=[["a"]])])
    collect("ns", "app=x", "app", str(tmp_path), kubectl=["/opt/kubectl", "--context", "ctx1"],
            runner=k)
    assert k.calls
    for argv in k.calls:
        assert argv[:3] == ["/opt/kubectl", "--context", "ctx1"]


def test_runner_called_with_pipes_and_timeouts(tmp_path):
    k = FakeKubectl(pods=[k8s_pod("web-1")])
    run(tmp_path, k)
    for argv, kw in zip(k.calls, k.kwargs):
        assert kw["stdout"] == subprocess.PIPE and kw["stderr"] == subprocess.PIPE
        assert kw["timeout"] == (600 if "exec" in argv else 60)
    assert any(kw["timeout"] == 600 for kw in k.kwargs)
    assert any(kw["timeout"] == 60 for kw in k.kwargs)


def test_timeout_and_missing_binary_raise(tmp_path):
    def timeout(argv, **kw):
        raise subprocess.TimeoutExpired(argv, 1)

    def missing(argv, **kw):
        raise FileNotFoundError("kubectl")

    for runner in (timeout, missing):
        with pytest.raises(CollectError):
            collect("ns", "app=x", "app", str(tmp_path), runner=runner)


def test_collected_run_loads(tmp_path):
    run(tmp_path, FakeKubectl(pods=[k8s_pod("web-1", probes=[["sh", "-c", "true"]])]))
    assert load_run(str(tmp_path)).image_digest == "sha256:aaa"


def test_cli_collect_prints_and_exits_0(tmp_path, monkeypatch, capsys):
    k = FakeKubectl(pods=[k8s_pod("web-1"), k8s_pod("web-2")])
    monkeypatch.setattr("libscanner.collect.subprocess.run", k)
    out = tmp_path / "r"
    assert main(["collect", "--namespace", "ns", "--selector", "app=x", "--container", "app",
                 "--out", str(out), "--kubectl", "/opt/kubectl", "--context", "c1"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert "web-1" in lines[0] and "web-2" in lines[1] and str(out) in lines[-1]
    assert k.calls[0][:3] == ["/opt/kubectl", "--context", "c1"]


def test_cli_collect_error_exits_1(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("libscanner.collect.subprocess.run", FakeKubectl(pods=[]))
    assert main(["collect", "--namespace", "ns", "--selector", "app=x", "--container", "app",
                 "--out", str(tmp_path / "r")]) == 1
    assert capsys.readouterr().err.strip()


def test_lifecycle_exec_hooks_are_recorded_not_replayed(tmp_path):
    lifecycle = {"postStart": {"exec": {"command": ["sh", "-c", "warm up"]}},
                 "preStop": {"exec": {"command": ["/bin/stop", "--now"]}}}
    k = FakeKubectl(pods=[k8s_pod("web-1", lifecycle=lifecycle)])
    run(tmp_path, k)
    meta = json.loads((tmp_path / "pods/web-1/pod.json").read_text())
    assert meta["lifecycle_hooks"] == [["sh", "-c", "warm up"], ["/bin/stop", "--now"]]
    assert meta["exec_probes"] == []
    assert k.exec_calls("web-1") == ["snapshot", "inventory", "cat beobachtet.json",
                                     "cat inventar.json"]


def test_non_exec_lifecycle_hooks_and_none_give_empty_list(tmp_path):
    lifecycle = {"postStart": {"httpGet": {"path": "/", "port": 80}},
                 "preStop": {"sleep": {"seconds": 5}}}
    run(tmp_path / "a", FakeKubectl(pods=[k8s_pod("web-1", lifecycle=lifecycle)]))
    run(tmp_path / "b", FakeKubectl(pods=[k8s_pod("web-1")]))
    for sub in ("a", "b"):
        meta = json.loads((tmp_path / sub / "pods/web-1/pod.json").read_text())
        assert meta["lifecycle_hooks"] == []


def test_invalid_lifecycle_command_raises(tmp_path):
    lifecycle = {"preStop": {"exec": {"command": "sh -c x"}}}
    with pytest.raises(CollectError, match="preStop"):
        run(tmp_path, FakeKubectl(pods=[k8s_pod("web-1", lifecycle=lifecycle)]))


def test_progress_is_reported_before_each_pod(tmp_path):
    k = FakeKubectl(pods=[k8s_pod("a"), k8s_pod("b")])
    seen = []

    def progress(number, total, name):
        seen.append((number, total, name, len(k.exec_argvs())))

    assert run(tmp_path, k, progress=progress) == ["a", "b"]
    assert [s[:3] for s in seen] == [(1, 2, "a"), (2, 2, "b")]
    assert seen[0][3] == 0 and 0 < seen[1][3] < len(k.exec_argvs())  # before the pod
