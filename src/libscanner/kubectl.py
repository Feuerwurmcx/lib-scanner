"""Calls of the ``kubectl`` command line.

Stdlib only, Python 3.8 compatible.
"""
import subprocess
from typing import Callable, Optional, Sequence, Tuple

TIMEOUT = 60


class CollectError(Exception):
    pass


class KubectlTimeout(CollectError):
    """kubectl gave no answer in time."""


class Kubectl:
    def __init__(self, base: Sequence[str], context: Optional[str],
                 runner: Callable) -> None:
        self.base = list(base)
        if context:
            self.base += ["--context", context]
        self.runner = runner

    def run(self, args: Sequence[str], timeout: int = TIMEOUT,
            check: bool = True) -> Tuple[int, bytes, str]:
        argv = self.base + list(args)
        try:
            res = self.runner(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=timeout)
        except subprocess.TimeoutExpired:
            raise KubectlTimeout("Zeitüberschreitung (%d s): %s" % (timeout, " ".join(argv)))
        except OSError as exc:
            raise CollectError("kubectl nicht ausführbar (%s): %s" % (exc, " ".join(argv)))
        stderr = (res.stderr or b"").decode("utf-8", errors="replace").strip()
        if check and res.returncode != 0:
            raise CollectError("Befehl fehlgeschlagen (Exit %s): %s\n%s"
                               % (res.returncode, " ".join(argv), stderr))
        return res.returncode, res.stdout or b"", stderr
