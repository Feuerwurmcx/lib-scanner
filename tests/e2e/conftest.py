"""Fixtures for tests that need a container runtime (all marked ``e2e``)."""
import json
import pathlib
import subprocess

import pytest

from helpers.docker import TIMEOUT, docker, docker_available, remove_containers, restricted_run_argv
from libscanner.findings import Finding
from libscanner.report import build_report, write_reports
from libscanner.rundir import load_run, write_lauf, write_pod
from libscanner.verdict import judge

ROOT = pathlib.Path(__file__).resolve().parents[2]
E2E = pathlib.Path(__file__).resolve().parent
KIT_IMAGE = "lib-scanner-kit:e2e"
APP_IMAGE = "lib-scanner-app:e2e"


@pytest.fixture(scope="session")
def kit_image():
    """Builds kit/Dockerfile (context: repository root); skips without docker."""
    if not docker_available():
        pytest.skip("docker info failed: no container runtime")
    docker("build", "-f", ROOT / "kit" / "Dockerfile", "-t", KIT_IMAGE, ROOT, timeout=1800)
    return KIT_IMAGE


@pytest.fixture(scope="session")
def app_image(kit_image):
    """tests/e2e/Dockerfile.app: bci/python with the kit at /lsrec and workloads at /app."""
    docker("build", "-f", E2E / "Dockerfile.app", "--build-arg", "KIT_IMAGE=%s" % kit_image,
           "-t", APP_IMAGE, E2E, timeout=1800)
    return APP_IMAGE


@pytest.fixture(autouse=True)
def _remove_test_containers():
    """Removes every lib-scanner-e2e-* container the test started, by name."""
    yield
    remove_containers()


def _run_in_kit(image, args, run_dir, detach=False, workdir=None):
    argv = restricted_run_argv(image, run_dir)
    argv[2:2] = ["-d"] if detach else ["--rm"]
    if workdir is not None:
        argv[2:2] = ["--workdir", workdir]
    argv += ["python3", "/lsrec/lsrec.py"] + [str(a) for a in args]
    if detach:
        return subprocess.run(argv, stdout=subprocess.PIPE, universal_newlines=True,
                              timeout=TIMEOUT, check=True).stdout.strip()
    return subprocess.run(argv, timeout=TIMEOUT).returncode


@pytest.fixture
def run_in_kit():
    """run_in_kit(image, args, run_dir, detach=False, workdir=None):
    ``python3 /lsrec/lsrec.py ARGS`` in a restricted container. Returns the exit
    code, or the container id when detached."""
    return _run_in_kit


# -- the whole chain: measurement and inventory in the container, report here --

POD = "e2e"
DIGEST = "sha256:e2e"


def finding_specs(inventory):
    """(type, name, version) of the test findings, taken from the real inventory:
    rpm libsqlite3-0 and coreutils, pypi sqlparse 0.5.3, the first cargo package,
    and one rpm and one cargo package that are not in the image."""
    def installed(kind, name):
        versions = [p["version"] for p in inventory["packages"]
                    if p["type"] == kind and p["name"] == name]
        assert len(versions) == 1, (kind, name, versions)
        return versions[0]

    cargo = [p for p in inventory["packages"] if p["type"] == "cargo"]
    assert cargo, "no cargo package in the inventory"
    return [
        ("rpm", "libsqlite3-0", installed("rpm", "libsqlite3-0")),
        ("rpm", "coreutils", installed("rpm", "coreutils")),
        ("pypi", "sqlparse", "0.5.3"),
        ("cargo", cargo[0]["name"], cargo[0]["version"]),
        ("rpm", "gibtsnicht", "1-1"),
        ("cargo", "gibtsnicht", "1.0.0"),
    ]


def finding_title(n, kind, name, version):
    """A DefectDojo title as the scanner writes it (rpm with distribution)."""
    component = "rpm/sles/%s:%s" % (name, version) if kind == "rpm" else "%s/%s:%s" % (
        kind, name, version)
    return "CVE-2026-%06d | FK%d | %s" % (n, n, component)


@pytest.fixture(scope="session")
def flow_inventory(app_image, tmp_path_factory):
    """``lsrec.py inventory`` of the app image, once per session (restricted user)."""
    out = tmp_path_factory.mktemp("inventory")
    try:
        assert _run_in_kit(app_image, ["inventory", "--out", "/lsrec/run/inventar.json"], out) == 0
    finally:
        remove_containers()
    return json.loads((out / "inventar.json").read_text())


class Flow:
    """flow(workload, coverage): the app under the starter, the run directory
    from its files, load_run, judge, build_report and write_reports. Returns the
    report; ``last`` keeps the run, the run directory and the report directory."""

    def __init__(self, image, inventory, base):
        self.image, self._inventory, self.base = image, inventory, base
        self.last = None

    def inventory(self):
        return self._inventory

    def findings(self):
        return [Finding(id=str(n), title=finding_title(n, *spec), severity="High",
                        vuln_id="CVE-2026-%06d" % n, epss=None, tags=(), type=spec[0],
                        name=spec[1], version=spec[2])
                for n, spec in enumerate(finding_specs(self._inventory), 1)]

    def export(self):
        """The same findings as a DefectDojo API v2 export (``results`` page)."""
        results = [{"id": n, "title": finding_title(n, *spec), "severity": "High",
                    "vulnerability_ids": [{"vulnerability_id": "CVE-2026-%06d" % n}],
                    "epss_score": 0.01 * n, "tags": ["e2e"],
                    "component_name": None, "component_version": None}
                   for n, spec in enumerate(finding_specs(self._inventory), 1)]
        return {"count": len(results), "next": None, "previous": None, "results": results}

    def measure(self, workload):
        """The app run and the run directory; returns (beobachtet, run_dir)."""
        stem = workload.split(".")[0]
        measure_dir = self.base / ("messung-" + stem)
        run_dir = self.base / ("lauf-" + stem)
        measure_dir.mkdir()
        assert _run_in_kit(self.image, ["run", "--", "python3", "/app/" + workload],
                           measure_dir) == 0
        beobachtet = json.loads((measure_dir / "beobachtet.json").read_text())
        write_pod(str(run_dir), {"name": POD, "image_digest": DIGEST}, beobachtet,
                  self._inventory, [])
        write_lauf(str(run_dir), "app=e2e", [POD])
        return beobachtet, run_dir

    def __call__(self, workload, coverage):
        beobachtet, run_dir = self.measure(workload)
        run = load_run(str(run_dir))
        judged = judge(self.findings(), run.inventory, run.events)
        report = build_report(run, judged, coverage, 80.0, [], 0)
        out = self.base / ("bericht-" + workload.split(".")[0])
        write_reports(report, str(out))
        self.last = {"beobachtet": beobachtet, "run": run, "run_dir": run_dir, "out": out}
        return report


@pytest.fixture
def flow(app_image, flow_inventory, tmp_path):
    return Flow(app_image, flow_inventory, tmp_path)
