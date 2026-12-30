import shutil
import subprocess

import pytest

from libscanner.kubectl import CollectError
from libscanner.pod.rpmdb import RPM_DB_DIRS
from libscanner.ui.cluster import ClusterReader, PackageSet, Target, dist_name
from helpers.make_rpmdb import make_rpmdb
from ui.fakes import DEFAULT_FOUND, FakeCluster, FakeContainer, FakePod

TARGET = Target("kontext", "NAMESPACE")
PYPI = {"sqlparse": ["0.5.3"]}
RPM = {"python313": ["3.13.18-1.1"]}
SITE = "/usr/lib/python3.13/site-packages"


def read(cluster, target=TARGET, ignored=()):
    return ClusterReader("kubectl", runner=cluster).read_target(target, ignored)


def read_one(**container):
    (result,) = read(FakeCluster([FakePod("web-1", [FakeContainer(**container)])]))
    return result


def test_reads_rpm_and_pypi():
    result = read_one()
    assert result.label == "web-1/django"
    assert result.rpm == RPM and result.pypi == PYPI
    assert result.problems == {} and result.unreadable == []


def test_rpm_versions_keep_epoch_and_all_installed_versions():
    result = read_one(rpm=[{"name": "kernel", "version": "6.2", "release": "1"},
                           {"name": "kernel", "version": "6.1", "release": "1"},
                           {"name": "shadow", "version": "4.1", "release": "2", "epoch": 2},
                           {"name": "zlib", "version": "1.3", "release": "1", "epoch": 0}])
    assert result.rpm == {"kernel": ["6.1-1", "6.2-1"], "shadow": ["2:4.1-2"],
                          "zlib": ["0:1.3-1"]}


def test_pypi_collects_names_from_all_kinds_of_entries():
    result = read_one(found=[SITE + "/Django-5.0.dist-info", "/venv/django-4.2.dist-info",
                             "/w/pip-25.0-py3-none-any.whl", "/src/eigenes.egg-info"])
    assert result.pypi == {"django": ["4.2", "5.0"], "pip": ["25.0"], "eigenes": [""]}


def test_all_pods_and_containers_are_read_except_ignored():
    containers = [FakeContainer("django"), FakeContainer("worker"), FakeContainer("istio-proxy")]
    cluster = FakeCluster([FakePod("web-1", containers), FakePod("web-2", containers)])
    result = read(cluster, ignored={"istio-proxy"})
    assert [r.label for r in result] == ["web-1/django", "web-1/worker",
                                         "web-2/django", "web-2/worker"]
    assert not any("istio-proxy" in a for a in cluster.exec_calls())


def test_running_sidecar_init_container_is_read():
    result = read(FakeCluster([FakePod("web-1", [
        FakeContainer("setup", kind="init", state="terminated", exit_code=0),
        FakeContainer("proxy", kind="init", restart_policy="Always"),
        FakeContainer("django")])]))
    assert [r.label for r in result] == ["web-1/proxy", "web-1/django"]
    assert result[0].rpm == RPM


@pytest.mark.parametrize("init", [
    dict(state="waiting"),
    dict(state="none"),
    dict(state="terminated", exit_code=1),
    dict(state="terminated", exit_code=0, restart_policy="Always"),  # a stopped sidecar
])
def test_unfinished_init_container_is_not_checkable(init):
    result = read(FakeCluster([FakePod("web-1", [
        FakeContainer("setup", kind="init", **init), FakeContainer("django")])]))
    assert result[0].label == "web-1/setup"
    assert result[0].rpm is None and result[0].pypi is None
    assert "läuft nicht" in result[0].problems["rpm"]


def test_only_running_ephemeral_containers_are_read():
    result = read(FakeCluster([FakePod("web-1", [
        FakeContainer("django"),
        FakeContainer("debug-1", kind="ephemeral"),
        FakeContainer("debug-2", kind="ephemeral", state="terminated")])]))
    assert [r.label for r in result] == ["web-1/django", "web-1/debug-1"]


def test_same_digest_is_read_once_across_targets():
    cluster = FakeCluster([
        FakePod("web-1", [FakeContainer(errors={"find": (
            1, "find: '/root': Permission denied")})]),
        FakePod("job-1", namespace="NAMESPACE-2")])
    reader = ClusterReader("kubectl", runner=cluster)
    (first,) = reader.read_target(TARGET, ())
    before = len(cluster.exec_calls())
    (second,) = reader.read_target(Target("kontext", "NAMESPACE-2"), ())
    assert len(cluster.exec_calls()) == before
    assert second.label == "job-1/django"
    assert (second.rpm, second.pypi, second.unreadable) == (first.rpm, first.pypi, ["/root"])


def test_cached_result_is_a_copy():
    cluster = FakeCluster([FakePod("web-1"), FakePod("web-2")])
    reader = ClusterReader("kubectl", runner=cluster)
    first, second = reader.read_target(TARGET, ())
    first.pypi["sqlparse"].append("9")
    assert second.pypi == PYPI
    assert reader.read_target(TARGET, ())[0].pypi == PYPI


@pytest.mark.parametrize("program", ["cat", "find"])
def test_failed_read_is_not_cached(program):
    cluster = FakeCluster([
        FakePod("web-1", [FakeContainer(errors={program: (1, "boom")})]),
        FakePod("web-2")])
    first, second = read(cluster)
    assert first.problems
    assert second.rpm == RPM and second.pypi == PYPI and second.problems == {}
    assert cluster.exec_calls("web-2")


def test_image_without_digest_is_read_every_time():
    cluster = FakeCluster([FakePod("web-1", [FakeContainer(digest="")]),
                           FakePod("web-2", [FakeContainer(digest="")])])
    read(cluster)
    assert len(cluster.exec_calls("web-1")) == len(cluster.exec_calls("web-2")) > 0


@pytest.mark.parametrize("state", ["waiting", "terminated", "none"])
def test_waiting_container_is_not_checkable(state):
    cluster = FakeCluster([FakePod("web-1", [FakeContainer(state=state)], phase="Pending")])
    (result,) = read(cluster)
    assert result.rpm is None and result.pypi is None
    assert "läuft nicht" in result.problems["rpm"] and "läuft nicht" in result.problems["pypi"]
    assert not cluster.exec_calls()


def test_finished_and_deleting_pods_are_left_out():
    cluster = FakeCluster([FakePod("a", phase="Succeeded"), FakePod("b", phase="Failed"),
                           FakePod("c", deleting=True), FakePod("d")])
    assert [r.label for r in read(cluster)] == ["d/django"]


def test_missing_database():
    result = read_one(rpm=None)
    assert result.rpm is None and result.pypi == PYPI
    assert "no package database" in result.problems["rpm"]
    assert "pypi" not in result.problems


def test_database_in_the_second_directory_is_found():
    directory = RPM_DB_DIRS[1]
    data = make_rpmdb([{"name": "bash", "version": "5", "release": "1"}])
    result = read_one(listings={directory: ["Packages.db"]},
                      files={directory + "/Packages.db": data})
    assert result.rpm == {"bash": ["5-1"]}


def test_truncated_database():
    data = make_rpmdb([{"name": "bash", "version": "5", "release": "1"}])
    result = read_one(files={RPM_DB_DIRS[0] + "/Packages.db": data[:-16]})
    assert result.rpm is None and result.problems["rpm"]
    assert result.pypi == PYPI


@pytest.mark.parametrize("stderr", [
    "ls: cannot open directory '/usr/lib/sysimage/rpm': Permission denied",
    "ls: cannot access '/x': No such file or directory\nls: reading: Input/output error",
    "env: 'ls': No such file or directory\ncommand terminated with exit code 127",
    "",
])
def test_other_ls_errors_are_not_a_missing_directory(stderr):
    data = make_rpmdb([{"name": "bash", "version": "5", "release": "1"}])
    result = read_one(errors={"ls": (2, stderr)},
                      files={RPM_DB_DIRS[1] + "/Packages.db": data})
    assert result.rpm is None and result.problems["rpm"].startswith("kubectl")


def test_ls_output_without_dot_entry_is_not_checkable():
    cluster = FakeCluster([FakePod("web-1")])

    def runner(argv, **kwargs):
        if "ls" in argv:
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        return cluster(argv, **kwargs)

    (result,) = ClusterReader("kubectl", runner=runner).read_target(TARGET, ())
    assert result.rpm is None and result.problems["rpm"]


def test_container_without_ls_or_find():
    error = (126, 'OCI runtime exec failed: exec: "env": executable file not found in $PATH')
    result = read_one(errors={"ls": error, "find": error})
    assert result.rpm is None and result.pypi is None
    assert "executable file not found" in result.problems["rpm"]
    assert "executable file not found" in result.problems["pypi"]


def test_long_kubectl_error_is_trimmed():
    result = read_one(errors={"find": (1, "A" * 5000)})
    assert "A" * 500 in result.problems["pypi"]
    assert len(result.problems["pypi"]) < 600


def test_timeout_is_not_checkable():
    cluster = FakeCluster([FakePod("web-1")])

    def runner(argv, **kwargs):
        if "find" in argv:
            raise subprocess.TimeoutExpired(argv, kwargs["timeout"])
        return cluster(argv, **kwargs)

    (result,) = ClusterReader("kubectl", runner=runner).read_target(TARGET, ())
    assert result.rpm == RPM and result.pypi is None
    assert "Zeitüberschreitung" in result.problems["pypi"]


class Hanging:
    """A cluster in which ``program`` gets no answer in the pods ``pods``."""

    def __init__(self, cluster, program, *pods):
        self.cluster, self.program, self.pods, self.waited = cluster, program, pods, []

    def __call__(self, argv, **kwargs):
        if self.program in argv and any(p in argv for p in self.pods):
            self.waited.append(argv[argv.index("-n") + 2])
            raise subprocess.TimeoutExpired(argv, kwargs["timeout"])
        return self.cluster(argv, **kwargs)


@pytest.mark.parametrize("program,kind,other,rest", [("find", "pypi", "rpm", RPM),
                                                     ("cat", "rpm", "pypi", PYPI)])
def test_equal_containers_wait_for_a_timeout_only_once(program, kind, other, rest):
    names = ["web-%d" % n for n in range(1, 11)]
    pods = [FakePod(n) for n in names] + [FakePod("job-1", namespace="NAMESPACE-2")]
    runner = Hanging(FakeCluster(pods), program, *names, "job-1")
    reader = ClusterReader("kubectl", runner=runner)
    result = reader.read_target(TARGET, ())
    result += reader.read_target(Target("kontext", "NAMESPACE-2"), ())

    assert runner.waited == ["web-1"] and len(result) == 11
    reason = result[0].problems[kind]
    assert "Zeitüberschreitung (600 s)" in reason and "web-1" in reason
    for one in result:
        assert getattr(one, kind) is None and one.problems == {kind: reason}
        assert getattr(one, other) == rest


@pytest.mark.parametrize("change", [dict(digest="sha256:bbb"), dict(command=["python3"])])
def test_a_timeout_does_not_count_for_other_containers(change):
    cluster = FakeCluster([FakePod("web-1"), FakePod("web-2", [FakeContainer(**change)])])
    first, second = ClusterReader("kubectl", Hanging(cluster, "find", "web-1")).read_target(
        TARGET, ())
    assert first.pypi is None and second.pypi == PYPI


def test_a_timeout_without_a_digest_is_not_remembered():
    pods = [FakePod(n, [FakeContainer(digest="")]) for n in ("web-1", "web-2")]
    runner = Hanging(FakeCluster(pods), "find", "web-1", "web-2")
    ClusterReader("kubectl", runner=runner).read_target(TARGET, ())
    assert runner.waited == ["web-1", "web-2"]


def test_the_next_check_tries_again_after_a_timeout():
    cluster = FakeCluster([FakePod("web-1")])
    (first,) = ClusterReader("kubectl", Hanging(cluster, "find", "web-1")).read_target(TARGET, ())
    assert first.pypi is None and read(cluster)[0].pypi == PYPI


def test_what_was_read_before_a_timeout_stays_read():
    """The timeout is of another container; a complete list is not taken back."""
    pods = [FakePod("web-1"), FakePod("web-2", [FakeContainer(command=["x"])]), FakePod("web-3")]
    first, second, third = ClusterReader(
        "kubectl", Hanging(FakeCluster(pods), "find", "web-2", "web-3")).read_target(TARGET, ())
    assert (first.pypi, second.pypi, third.pypi) == (PYPI, None, PYPI)


@pytest.mark.parametrize("code", [126, 127])
def test_ls_exit_code_of_the_shell_is_not_a_missing_directory(code):
    error = (code, "ls: cannot access '/x': No such file or directory")
    result = read_one(errors={"ls": error})
    assert result.rpm is None
    assert result.problems["rpm"].startswith("kubectl ist fehlgeschlagen (Exit %d)" % code)


def test_rpm_database_reason_is_a_german_sentence():
    result = read_one(rpm=None)
    assert result.problems["rpm"] == (
        "Die rpm-Datenbank im Container ist nicht lesbar (no package database found).")


@pytest.mark.parametrize("line", [
    "find: Failed to restore initial working directory: /root: Permission denied",
    "find: Failed to restore initial working directory: Permission denied",
    "find: failed to restore initial working directory: Permission denied",
    "find: failed to restore initial working directory: /root: Permission denied",
])
def test_find_unable_to_restore_working_directory_is_harmless(line):
    result = read_one(errors=find_error(line))
    assert result.pypi == PYPI and result.problems == {}
    assert result.unreadable == []


def find_error(*lines, rc=1):
    return {"find": (rc, "\n".join(lines + ("command terminated with exit code %d" % rc,)))}


@pytest.mark.parametrize("line", [
    "find: '/root': Permission denied",
    "find: ‘/root’: Permission denied",
    'find: "/root": Permission denied',
    "find: /root: Permission denied",
])
def test_find_permission_denied_is_reported_not_blocking(line):
    result = read_one(errors=find_error(line))
    assert result.pypi == PYPI and result.problems == {}
    assert result.unreadable == ["/root"]


def test_find_vanished_file_is_harmless():
    result = read_one(errors=find_error("find: '/tmp/x': No such file or directory"))
    assert result.pypi == PYPI and result.unreadable == []


@pytest.mark.parametrize("errors", [
    find_error("find: '/root': Permission denied", "find: '/x': Input/output error"),
    find_error("find: '/a\nb': Permission denied"),
    find_error("error: find: '/root': Permission denied"),
    find_error("find: '/root': Permission denied (and more)"),
    find_error("find: '/root': Permission denied\rfind: '/x': Input/output error"),
    find_error(),  # exit 1 without any find message
    find_error("find: something: Permission denied"),
    find_error("find: Failed to restore initial working directory: /root: Input/output error"),
    find_error("find: '/': Permission denied"),  # nothing at all was searched
    find_error("find: '/root': Permission denied", rc=137),
])
def test_find_other_error_blocks(errors):
    result = read_one(errors=errors)
    assert result.pypi is None and result.problems["pypi"]
    assert result.rpm == RPM


@pytest.mark.parametrize("output", [
    b"sqlparse-0.5.3.dist-info\0/.\0",  # not a path
    b"/a/sqlparse-0.5.3.dist-info\0\0/.\0",
    b"/a/sqlparse-0.5.3.dist-info\0/a/.dist-info\0/.\0",
    b"/a/~ip-23.0.dist-info\0/.\0",  # pip's leftover: which package is it?
    b"/a/something.txt\0/.\0",
    b"/.\0/a/sqlparse-0.5.3.dist-info\0",  # the marker is not the end
])
def test_unparsable_find_output_blocks_pypi(output):
    result = read_one(found=output)
    assert result.pypi is None and result.problems["pypi"]
    assert result.rpm == RPM


@pytest.mark.parametrize("output", [
    b"",  # everything lost
    b"/a/sqlparse-0.5.3.dist-info\0",  # cut right behind an entry
    b"/a/sqlparse-0.5.3.dist-info\0/a/dja",  # cut inside a name
    b"/a/sqlparse-0.5.3.dist-info\0/.",  # cut inside the marker
])
def test_find_output_without_end_marker_is_not_checkable_and_not_cached(output):
    cluster = FakeCluster([FakePod("web-1", [FakeContainer(found=output)]), FakePod("web-2")])
    first, second = read(cluster)
    assert first.pypi is None and first.problems["pypi"].startswith("Die Ausgabe von find")
    assert second.pypi == PYPI


def test_image_without_python_packages():
    result = read_one(found=b"/.\0")
    assert result.pypi == {} and result.problems == {}


FIND = ["env", "LC_ALL=C", "find", "/", "/.",
        "(", "-path", "/proc", "-o", "-path", "/sys", "-o", "-path", "/dev",
        "-o", "-path", "/lsrec", ")", "-prune",
        "-o", "-path", "/.", "-prune", "-print0",
        "-o", "(", "-name", "*.dist-info", "-o", "-name", "*.egg-info",
        "-o", "-name", "*.whl", "-o", "-name", "*.egg", ")", "-print0"]


def test_find_command():
    cluster = FakeCluster([FakePod("web-1")])
    read(cluster)
    (argv,) = [a for a in cluster.exec_calls() if "find" in a]
    assert argv[argv.index("--") + 1:] == FIND


@pytest.mark.skipif(shutil.which("find") is None, reason="needs find")
def test_find_expression_on_a_real_tree(tmp_path):
    root = str(tmp_path)
    for directory in ("site/a-1.0.dist-info", "proc/p-1.0.dist-info", "sys/s-1.0.dist-info",
                      "dev/d-1.0.dist-info", "lsrec/l-1.0.dist-info", "deep/proc"):
        (tmp_path / directory).mkdir(parents=True)
    (tmp_path / "deep/proc/b-2.0.egg-info").write_text("")
    (tmp_path / "c-3.0-py3-none-any.whl").write_text("")
    # the same expression with the root replaced by the temporary tree
    argv = [root if a == "/" else root + a if a.startswith("/") else a for a in FIND]
    out = subprocess.run(argv, stdout=subprocess.PIPE, check=True).stdout.decode()
    entries = out.split("\0")
    assert entries[-2:] == [root + "/.", ""]  # the marker comes last
    assert sorted(entries[:-2]) == [root + "/c-3.0-py3-none-any.whl",
                                    root + "/deep/proc/b-2.0.egg-info",
                                    root + "/site/a-1.0.dist-info"]


@pytest.mark.parametrize("change", [
    dict(mounts=[{"name": "plugins", "mountPath": "/opt/plugins"}]),
    dict(command=["python3"]),
    dict(args=["worker"]),
    dict(run_as_user=0),
    dict(digest="sha256:bbb"),
])
def test_other_settings_are_read_again(change):
    cluster = FakeCluster([FakePod("web-1"), FakePod("web-2", [FakeContainer(**change)])])
    read(cluster)
    assert cluster.exec_calls("web-2")


def test_run_as_user_of_the_pod_counts():
    cluster = FakeCluster([
        FakePod("web-1"),
        FakePod("web-2", run_as_user=1000),
        # the container's own value wins: same as web-2
        FakePod("web-3", [FakeContainer(run_as_user=1000)], run_as_user=2000)])
    read(cluster)
    assert cluster.exec_calls("web-2") and not cluster.exec_calls("web-3")


def test_sub_path_counts_but_service_account_mount_does_not():
    def mounted(*mounts):
        return [FakeContainer(mounts=[{"name": n, "mountPath": p, "subPath": s}
                                      for n, p, s in mounts])]

    token = "/var/run/secrets/kubernetes.io/serviceaccount"
    cluster = FakeCluster([
        FakePod("web-1", mounted(("a", "/data", "one"), ("kube-api-access-1", token, ""))),
        FakePod("web-2", mounted(("a", "/data", "one"))),
        FakePod("web-3", mounted(("a", "/data", "two")))])
    read(cluster)
    assert not cluster.exec_calls("web-2")
    assert cluster.exec_calls("web-3")


def test_identical_settings_in_another_target_are_not_read():
    def pod(name, namespace):
        return FakePod(name, [FakeContainer(
            mounts=[{"name": name, "mountPath": "/data"}], command=["python3"],
            args=["worker"], run_as_user=1000)], namespace=namespace)

    cluster = FakeCluster([pod("web-1", "NAMESPACE"), pod("job-1", "NAMESPACE-2")])
    reader = ClusterReader("kubectl", runner=cluster)
    reader.read_target(TARGET, ())
    (second,) = reader.read_target(Target("kontext", "NAMESPACE-2"), ())
    assert not cluster.exec_calls("job-1")
    assert second.rpm == RPM and second.pypi == PYPI


@pytest.mark.parametrize("broken,program", [("find", "cat"), ("cat", "find")])
def test_complete_half_is_reused(broken, program):
    cluster = FakeCluster([
        FakePod("web-1", [FakeContainer(errors={broken: (1, "boom")})]),
        FakePod("web-2")])
    first, second = read(cluster)
    assert first.problems
    assert second.rpm == RPM and second.pypi == PYPI and second.problems == {}
    again = cluster.exec_calls("web-2")
    assert any(broken in a for a in again)
    assert not any(program in a for a in again)


def test_no_pods():
    assert read(FakeCluster([])) == []


def test_selector_is_passed_to_kubectl():
    cluster = FakeCluster([FakePod("web-1", labels={"app": "web"}), FakePod("other")])
    assert [r.label for r in read(cluster, Target("kontext", "NAMESPACE", "app=web"))] == [
        "web-1/django"]
    assert cluster.calls[0][-4:] == ["-l", "app=web", "-o", "json"]


def test_failing_pod_list_raises():
    cluster = FakeCluster([FakePod("web-1")], get_error="Unauthorized " + "x" * 5000)
    with pytest.raises(CollectError, match="Unauthorized") as exc:
        read(cluster)
    assert len(str(exc.value)) < 600


@pytest.mark.parametrize("output", [
    b"nonsense", b"[]", b'{"items": null}', b'{"items": [1]}',
    b'{"items": [{"metadata": {}}]}',
    b'{"items": [{"metadata": {"name": "a"}, "spec": {}, "status": {}}]}',
])
def test_doubtful_pod_list_raises(output):
    def runner(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 0, output, b"")

    with pytest.raises(CollectError):
        ClusterReader("kubectl", runner=runner).read_target(TARGET, ())


def test_only_reading_commands():
    cluster = FakeCluster([FakePod("web-1")])
    read(cluster)
    for argv in cluster.calls:
        assert argv[:3] == ["kubectl", "--context", "kontext"]
        assert argv[3] in ("get", "exec")
        if argv[3] == "exec":
            cmd = argv[argv.index("--") + 1:]
            if cmd[:2] == ["env", "LC_ALL=C"]:
                cmd = cmd[2:]
            assert cmd[0] in ("ls", "cat", "find")
    assert {a[a.index("--") + 1:][-1] for a in cluster.exec_calls() if "find" in a} == {"-print0"}


def test_no_context_leaves_option_out():
    cluster = FakeCluster([FakePod("web-1")])
    read(cluster, Target("", "NAMESPACE"))
    assert cluster.calls
    assert not any("--context" in argv for argv in cluster.calls)


def test_contexts():
    cluster = FakeCluster(contexts=["eins", "zwei"])
    assert ClusterReader("kubectl", runner=cluster).contexts() == ["eins", "zwei"]
    assert cluster.calls == [["kubectl", "config", "get-contexts", "-o", "name"]]


def test_package_set_round_trip():
    result = PackageSet("web-1/django", None, {"a": ["1"]}, {"rpm": "Grund"}, ["/root"])
    assert PackageSet.from_dict(result.to_dict()) == result


@pytest.mark.parametrize("path,expected", [
    ("/a/sqlparse-0.5.3.dist-info", ("sqlparse", "0.5.3")),
    ("/a/ruamel.yaml-0.18.dist-info", ("ruamel-yaml", "0.18")),
    ("/a/PyYAML-6.0-py3.13.egg-info", ("pyyaml", "6.0")),
    ("/a/entwicklung.egg-info", ("entwicklung", "")),
    ("/a/pip-25.0-py3-none-any.whl", ("pip", "25.0")),
    ("/a/foo-1.0-py3.13.egg", ("foo", "1.0")),
])
def test_dist_name(path, expected):
    assert dist_name(path) == expected


@pytest.mark.parametrize("path,expected", [
    # hyphens that the installer should have escaped
    ("/a/python-dateutil-2.8.dist-info", ("python-dateutil", "2.8")),
    ("/a/python-dateutil-2.8-py3-none-any.whl", ("python-dateutil", "2.8")),
    # a version that is no version
    ("/a/foo-UNKNOWN-py3.13.egg-info", ("foo", "UNKNOWN")),
    ("/a/foo-py3.13.egg-info", ("foo", "")),
    ("/a/foo-1.0-py3.13-linux-x86_64.egg", ("foo", "1.0")),
    ("/a/foo-1.0-1-py2.py3-none-any.whl", ("foo", "1.0")),
    # where the name ends is a guess: no name
    ("/a/python-dateutil.egg-info", None),
    ("/a/python-dateutil.dist-info", None),
    ("/a/oauth-2-1.0.dist-info", None),
    ("/a/-1.0.dist-info", None),
    ("/a/.egg", None),
])
def test_dist_name_in_doubt(path, expected):
    assert dist_name(path) == expected


def test_found_paths_of_the_default_container():
    assert [dist_name(p) for p in DEFAULT_FOUND] == [("sqlparse", "0.5.3")]
