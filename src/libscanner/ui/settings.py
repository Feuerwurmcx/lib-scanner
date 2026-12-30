"""Django settings of the local web interface. Importing them creates nothing."""
import os
import secrets
from pathlib import Path

UI_DATA_DIR = Path(os.environ.get("LIB_SCANNER_UI_DATA") or "~/.lib-scanner").expanduser().absolute()
UI_KUBECTL = os.environ.get("LIB_SCANNER_UI_KUBECTL") or "kubectl"


def _secret_key() -> str:
    try:
        key = (UI_DATA_DIR / "secret.key").read_text(encoding="ascii").strip()
    except (OSError, UnicodeError):
        key = ""
    return key or secrets.token_urlsafe(50)


SECRET_KEY = _secret_key()
DEBUG = False
ALLOWED_HOSTS = ["localhost", "127.0.0.1"]

INSTALLED_APPS = ["django.contrib.staticfiles", "libscanner.ui.apps.UiConfig"]
MIDDLEWARE = [
    # first, so that error responses of the others carry the policy too
    "libscanner.ui.middleware.content_security_policy",
    "django.middleware.security.SecurityMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]
X_FRAME_OPTIONS = "DENY"
# Browsers share cookies between the ports of a host: with the default name another
# local Django app would replace ours, and every form would be refused.
CSRF_COOKIE_NAME = "lib_scanner_csrftoken"
ROOT_URLCONF = "libscanner.ui.urls"
TEMPLATES = [{
    "BACKEND": "django.template.backends.django.DjangoTemplates",
    "APP_DIRS": True,
    "OPTIONS": {"context_processors": ["django.template.context_processors.request"]},
}]
STATIC_URL = "/static/"

# a form carries a field per finding on the page and one more per ticked one; the
# default of 1000 can be too few
DATA_UPLOAD_MAX_NUMBER_FIELDS = 40000

DATABASES = {"default": {
    "ENGINE": "django.db.backends.sqlite3",
    "NAME": UI_DATA_DIR / "ui.db",
    "OPTIONS": {"timeout": 20, "transaction_mode": "IMMEDIATE"},
}}
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

LANGUAGE_CODE = "de"
TIME_ZONE = "Europe/Berlin"
USE_TZ = True

# Without DEBUG, Django would drop the traceback of a failed request.
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "handlers": {"stderr": {"class": "logging.StreamHandler"}},
    "loggers": {"django.request": {"handlers": ["stderr"], "level": "ERROR", "propagate": False}},
}
