"""
Django settings for the PyZTNA control plane.

Deliberately minimal Django usage -- this is the management/control
plane, NOT a rewrite of the PDP or Gateway. It talks to the rest of the
project (common/, pdp/, idp/) by importing those modules directly and
reading/writing the SAME shared storage backend (common/storage.py) they
use, so there is exactly one source of truth for devices, sessions,
policies, and the audit log. See docs/CONTROL_PLANE.md.

Run:
    python manage.py migrate
    python manage.py createsuperuser   (control-plane login, separate
                                         from PyZTNA's own users_db.py)
    python manage.py runserver 127.0.0.1:9300
"""
import os
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

# So `import common.config`, `import pdp.policy_engine`, `import
# idp.device_registry` resolve to the SAME modules the rest of PyZTNA
# uses, whether Django is started via manage.py from the repo root or
# from anywhere else.
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

SECRET_KEY = os.environ.get(
    "ZTNA_CONTROLPLANE_SECRET_KEY",
    "dev-only-secret-key-change-me-before-any-real-deployment-see-docs",
)

DEBUG = os.environ.get("ZTNA_CONTROLPLANE_DEBUG", "1") not in ("0", "false", "False")

ALLOWED_HOSTS = ["127.0.0.1", "localhost", "testserver"]

INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "django.contrib.admin",
    "controlplane",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "controlplane_site.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.debug",
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

WSGI_APPLICATION = "controlplane_site.wsgi.application"

# Django's OWN database. Holds ONLY control-plane-native data that has no
# other home in this project: security-event simulation runs and
# Django's built-in auth/session/admin tables (control-plane login is
# separate from PyZTNA's users_db.py on purpose -- an operator managing
# the system is a different identity than a user OF the system).
# Devices, sessions, policies, network context, risk history, and the
# audit trail are NOT modeled here -- they are read live from
# common/storage.py and common/audit_log.py, which see, so there is
# exactly one source of truth instead of two that could drift apart.
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": os.path.join(BASE_DIR, "logs", "controlplane.sqlite3"),
    }
}

AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator"},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

LOGIN_URL = "/login/"
LOGIN_REDIRECT_URL = "/"

LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True

STATIC_URL = "static/"

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
