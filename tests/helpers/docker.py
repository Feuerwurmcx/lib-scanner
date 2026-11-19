"""Small docker helpers for the e2e tests (tests/e2e)."""
import os
import subprocess
import time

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


def restricted_run_argv(image, run_dir):
    """``docker run`` prefix with the pod's restrictions and the run directory at /lsrec/run."""
    os.chmod(str(run_dir), 0o777)  # the container user (1000) writes there
    return ["docker", "run", "--user", "1000:1000", "--cap-drop", "ALL",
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
