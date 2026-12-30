"""Django settings for the tests: a throw-away data directory, never ~/.lib-scanner."""
import atexit
import os
import shutil
import tempfile

_TMP = tempfile.mkdtemp(prefix="lib-scanner-ui-test-")
atexit.register(shutil.rmtree, _TMP, True)
os.environ["LIB_SCANNER_UI_DATA"] = _TMP
os.environ.pop("LIB_SCANNER_UI_KUBECTL", None)

from libscanner.ui.settings import *  # noqa: E402,F401,F403
from libscanner.ui.settings import DATABASES  # noqa: E402

# A file, not :memory:, because the background thread and the token test read it.
DATABASES["default"]["TEST"] = {"NAME": os.path.join(_TMP, "test.db")}
