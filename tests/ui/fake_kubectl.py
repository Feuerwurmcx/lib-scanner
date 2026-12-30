"""A ``kubectl`` for the demo program: it answers from an invented cluster.

It is run by its path, as a program of its own, and never calls anything.
Understood is what ``collect`` and the checks of the web interface ask for.
"""
import json
import os
import sys
import time
from pathlib import Path

_HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(_HERE.parents[1] / "src"), str(_HERE.parent), str(_HERE)]

from fakes import SITE, FakeCluster, FakeContainer, FakePod  # noqa: E402
from rundir_helpers import event, inventory, observation  # noqa: E402

CONTEXT = "beispiel-cluster"
CONTEXTS = (CONTEXT, "beispiel-zweitcluster")
ENVIRONMENTS = ("dev", "preprod", "prod")
SELECTOR = "app=beispiel"
BROKEN_SELECTOR = "app=beispiel-worker"  # its measurement lost its end: invalid
CONTAINER = "app"
_DIGESTS = {"dev": "sha256:" + "d1" * 32, "preprod": "sha256:" + "b2" * 32,
            "prod": "sha256:" + "c3" * 32}

# name -> (version, release, files); what all three environments have installed
_PACKAGES = {
    "python313": ("3.13.18", "1.1", ["/usr/bin/python3.13", "/usr/lib64/libpython3.13.so.1.0"]),
    "libopenssl3": ("3.2.6", "1.1", ["/usr/lib64/libssl.so.3"]),
    "libcurl4": ("8.22.0", "1.1", ["/usr/lib64/libcurl.so.4"]),
    "libtiff6": ("4.7.2", "1.1", ["/usr/lib64/libtiff.so.6"]),
    "graphviz": ("2.48.0", "1.1", ["/usr/bin/dot"]),
    "less": ("643", "1.1", ["/usr/bin/less"]),
    "mariadb-client": ("10.11.9", "1.1", ["/usr/bin/mariadb"]),
    "libexpat1": ("2.7.1", "1.1", ["/usr/lib64/libexpat.so.1"]),
    "timezone": ("2026a", "1.1", ["/usr/share/zoneinfo/Europe/Berlin"]),
    "libblkid1": ("2.40.4", "1.1", ["/usr/lib64/libblkid.so.1"]),
    "libxml2-2": ("2.12.10", "1.1", ["/usr/lib64/libxml2.so.2"]),
    "libz1": ("1.3.1", "1.1", ["/usr/lib64/libz.so.1"]),
    "libsqlite3-0": ("3.50.4", "1.1", ["/usr/lib64/libsqlite3.so.0"]),
    "libzstd1": ("1.5.7", "1.1", ["/usr/lib64/libzstd.so.1"]),
    "libssh4": ("0.11.3", "1.1", ["/usr/lib64/libssh.so.4"]),
}
# prod runs an older image
_OTHER = {"prod": {"libcurl4": "8.14.1"}}
_PYPI = {"sqlparse": "0.5.3", "urllib3": "2.5.0"}
# what the app opened in the tests
_OPENED = ("/usr/bin/python3.13", "/usr/lib64/libpython3.13.so.1.0", "/usr/lib64/libssl.so.3",
           "/usr/lib64/libexpat.so.1", "/usr/lib64/libz.so.1", SITE + "/sqlparse/__init__.py",
           "/usr/share/zoneinfo/Europe/Berlin")


def _rpm(environment):
    for name, (version, release, files) in _PACKAGES.items():
        version = _OTHER.get(environment, {}).get(name, version)
        yield {"name": name, "version": version, "release": release, "files": files}


def _container(environment):
    found = ["%s/%s-%s.dist-info" % (SITE, name, version) for name, version in _PYPI.items()]
    # one directory the user of the app may not read
    return FakeContainer(CONTAINER, _DIGESTS[environment], rpm=list(_rpm(environment)),
                         found=found,
                         errors={"find": (1, "find: '/root': Permission denied\n")})


def _cluster():
    pods = []
    for environment in ENVIRONMENTS:
        names = ["beispiel-web-1", "beispiel-web-2"] if environment == "dev" else ["beispiel-web-1"]
        for name in names:
            pods.append(FakePod(name, [_container(environment)], "beispiel-" + environment,
                                {"app": "beispiel"}))
    pods.append(FakePod("beispiel-worker-1", [_container("dev")], "beispiel-dev",
                        {"app": "beispiel-worker"}))
    return FakeCluster(pods, contexts=CONTEXTS)


def _inventory():
    packages = [{"type": "rpm", "name": p["name"], "source": "rpmdb", "files": p["files"],
                 "version": "%s-%s" % (p["version"], p["release"])} for p in _rpm("dev")]
    packages += [{"type": "pypi", "name": name, "version": version, "source": "dist-info",
                  "files": ["%s/%s/__init__.py" % (SITE, name)]}
                 for name, version in _PYPI.items()]
    return inventory(packages)


def _collect(pod, command):
    """What ``collect`` runs in the measured pod."""
    if command[0] == "cat":
        if command[1].endswith("/inventar.json"):
            data = _inventory()
        else:
            lost = {"lost_tail": True} if pod.startswith("beispiel-worker") else {}
            data = observation([event(path) for path in _OPENED], **lost)
        sys.stdout.write(json.dumps(data))
    elif command[2] == "snapshot":
        # slow enough that the progress of a run can be seen
        time.sleep(float(os.environ.get("LIB_SCANNER_DEMO_DELAY") or 0))


def main(args):
    if "KUBECONFIG" in os.environ:
        sys.stderr.write("fake_kubectl: KUBECONFIG must not be passed on\n")
        return 1
    plain = args[2:] if args[:1] == ["--context"] else args
    if plain[:2] == ["auth", "can-i"]:
        sys.stdout.write("yes\n")
        return 0
    if plain[:1] == ["exec"]:
        command = plain[plain.index("--") + 1:]
        if command[0] == "python3" or command[-1].startswith("/lsrec/run/"):
            _collect(plain[3], command)
            return 0
    done = _cluster()(["kubectl", *args], timeout=1)
    sys.stdout.buffer.write(done.stdout)
    sys.stderr.buffer.write(done.stderr)
    return done.returncode


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
