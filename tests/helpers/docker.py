"""Small docker helpers for the e2e tests (tests/e2e)."""
import os
import subprocess
import time
import uuid

TIMEOUT = 120


def docker(*args, timeout=TIMEOUT):
    """Run ``docker ARGS``; return stdout (stripped). Raises on failure."""
    proc = subprocess.run(["docker"] + [str(a) for a in args], stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, universal_newlines=True, timeout=timeout)
    if proc.returncode != 0:
        raise AssertionError("docker %s failed (%d): %s" % (" ".join(map(str, args)), proc.returncode,
                                                            proc.stderr))
    return proc.stdout.strip()


def docker_available():
    try:
        return subprocess.run(["docker", "info"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              timeout=60).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


# Every container the tests start is named lib-scanner-e2e-<uuid> and listed
# here; remove_containers() removes them by name (also after a timeout, when a
# --rm container may still be running).
started = []


def container_name():
    name = "lib-scanner-e2e-%s" % uuid.uuid4().hex
    started.append(name)
    return name


def remove_containers():
    while started:
        subprocess.run(["docker", "rm", "-f", started.pop()], stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=TIMEOUT)


def docker_run(*args, timeout=TIMEOUT):
    """``docker run --rm --name lib-scanner-e2e-<uuid> ARGS``; returns stdout."""
    return docker("run", "--rm", "--name", container_name(), *args, timeout=timeout)


def restricted_run_argv(image, run_dir):
    """``docker run`` prefix with the pod's restrictions, a unique name and the
    run directory at /lsrec/run."""
    os.chmod(str(run_dir), 0o777)  # the container user (1000) writes there
    return ["docker", "run", "--name", container_name(), "--user", "1000:1000", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--read-only",
            "-v", "%s:/lsrec/run" % run_dir, image]


def docker_exit_code(cid):
    docker("wait", cid)
    return int(docker("inspect", "-f", "{{.State.ExitCode}}", cid))


def wait_for(path, timeout=60):
    deadline = time.monotonic() + timeout
    while not os.path.exists(str(path)):
        if time.monotonic() > deadline:
            raise AssertionError("timed out waiting for %s" % path)
        time.sleep(0.1)
