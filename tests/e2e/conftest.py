"""Fixtures for tests that need a container runtime (all marked ``e2e``)."""
import pathlib
import subprocess

import pytest

from helpers.docker import TIMEOUT, docker, docker_available, restricted_run_argv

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


@pytest.fixture
def run_in_kit():
    """run_in_kit(image, args, run_dir, detach=False, workdir=None):
    ``python3 /lsrec/lsrec.py ARGS`` in a restricted container. Returns the exit
    code, or the container id when detached."""
    containers = []

    def run(image, args, run_dir, detach=False, workdir=None):
        argv = restricted_run_argv(image, run_dir)
        if detach:
            argv[2:2] = ["-d"]
        else:
            argv[2:2] = ["--rm"]
        if workdir is not None:
            argv[2:2] = ["--workdir", workdir]
        argv += ["python3", "/lsrec/lsrec.py"] + [str(a) for a in args]
        if detach:
            cid = subprocess.run(argv, stdout=subprocess.PIPE, universal_newlines=True,
                                 timeout=TIMEOUT, check=True).stdout.strip()
            containers.append(cid)
            return cid
        return subprocess.run(argv, timeout=TIMEOUT).returncode

    yield run
    for cid in containers:
        subprocess.run(["docker", "rm", "-f", cid], stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=TIMEOUT)
