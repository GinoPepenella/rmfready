"""
RMF Ready settings.

Everything deployment-specific is read from RMFREADY_* environment variables: the container deployment sets them
from .env (deploy/compose), a native installation reads them from /etc/rmfready/rmfready.env
(deploy/rmfready.env.example lists them).
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

from django.core.exceptions import ImproperlyConfigured

BASE_DIR = Path(__file__).resolve().parent.parent  # .../app
REPO_DIR = BASE_DIR.parent


# --------------------------------------------------------------------------- #
# Environment helpers
# --------------------------------------------------------------------------- #
def env(name: str, default: str = "") -> str:
    value = os.environ.get(f"RMFREADY_{name}")
    return default if value is None else value


def env_bool(name: str, default: bool = False) -> bool:
    value = os.environ.get(f"RMFREADY_{name}")
    if value is None or not value.strip():
        return default
    return value.strip().lower() in {"1", "true", "yes", "on", "y"}


def env_int(name: str, default: int) -> int:
    try:
        return int((os.environ.get(f"RMFREADY_{name}") or "").strip() or default)
    except ValueError:
        return default


def env_list(name: str, default: str = "", sep: str = ",") -> list[str]:
    return [part.strip() for part in env(name, default).split(sep) if part.strip()]


def _read_version() -> str:
    for candidate in (REPO_DIR / "VERSION", BASE_DIR / "VERSION"):
        if candidate.is_file():
            return candidate.read_text(encoding="utf-8").strip()
    return "dev"


VERSION = _read_version()
TESTING = len(sys.argv) > 1 and sys.argv[1] == "test"
DEBUG = env_bool("DEBUG", False)

# --------------------------------------------------------------------------- #
# Core
# --------------------------------------------------------------------------- #
SECRET_KEY = env("SECRET_KEY")
if not SECRET_KEY:
    if DEBUG or TESTING:
        SECRET_KEY = "insecure-development-key-do-not-use-in-production"
    else:
        raise ImproperlyConfigured(
            "RMFREADY_SECRET_KEY is not set. deploy.sh puts one in .env; "
            "for local development export RMFREADY_DEBUG=1."
        )

ALLOWED_HOSTS = env_list("ALLOWED_HOSTS", "localhost,127.0.0.1,[::1]")
CSRF_TRUSTED_ORIGINS = env_list("CSRF_TRUSTED_ORIGINS")

INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "django.contrib.humanize",
    "core",
    "accounts",
    "controls",
    "stigs",
    "vulns",
    "poam",
    "risk",
    "software",
    "posture",
    "ingest",
    "review",
    "conmon",
    "collect",
    "epo",
    "readiness",
    "validation",
    "artifacts",
    "deployment",
    "reports",
    "containers",
    "deltas",
    "ports",
    "directory",
    "foreman",          # (5.7) Foreman / Satellite: which hosts take their content from it (New System Certification)
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.auth.middleware.LoginRequiredMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    "core.middleware.SecurityHeadersMiddleware",
    "accounts.middleware.SessionPolicyMiddleware",
    "core.middleware.ScopeMiddleware",
]

if DEBUG or TESTING:
    # runserver and the test client serve static files themselves.
    MIDDLEWARE.remove("whitenoise.middleware.WhiteNoiseMiddleware")

ROOT_URLCONF = "rmfready.urls"
WSGI_APPLICATION = "rmfready.wsgi.application"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
                "core.context.site",
            ],
        },
    },
]

# --------------------------------------------------------------------------- #
# Storage locations
# --------------------------------------------------------------------------- #
DATA_DIR = Path(env("DATA_DIR", str(BASE_DIR / "var")))
if TESTING:
    # Tests write uploads and undo images like the real thing does: into a folder of their own, removed afterwards.
    import atexit
    import shutil
    import tempfile

    DATA_DIR = Path(tempfile.mkdtemp(prefix="rmfready-test-"))
    atexit.register(shutil.rmtree, DATA_DIR, ignore_errors=True)
# Uploaded files wait here until they are imported, then they are removed.
UPLOAD_DIR = DATA_DIR / "uploads"
# Before-images for the undo history (core/undo.py).
UNDO_DIR = DATA_DIR / "undo"
# The evidence repository: the original of every artifact, under the name of its own SHA-256 (artifacts/store.py).
# Nothing is served from here and nothing is run from here.
EVIDENCE_DIR = DATA_DIR / "evidence"
# Certificates (PEM) of the authorities that the servers this program connects to have theirs from (core/outgoing.py)
CA_DIR = env("CA_DIR", "/etc/rmfready/ca")
LOG_DIR = DATA_DIR / "logs"
FILE_UPLOAD_TEMP_DIR = str(DATA_DIR / "tmp")
for _dir in (DATA_DIR, UPLOAD_DIR, UNDO_DIR, EVIDENCE_DIR, DATA_DIR / "tmp"):
    try:
        _dir.mkdir(parents=True, exist_ok=True)
    except OSError:  # read-only filesystem while collecting static files, etc.
        pass
if not os.path.isdir(FILE_UPLOAD_TEMP_DIR):
    FILE_UPLOAD_TEMP_DIR = None

# --------------------------------------------------------------------------- #
# Database: PostgreSQL in production, SQLite for development, the demo and tests
# --------------------------------------------------------------------------- #
if env("DB_HOST"):
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.postgresql",
            "NAME": env("DB_NAME", "rmfready"),
            "USER": env("DB_USER", "rmfready"),
            "PASSWORD": env("DB_PASSWORD"),
            "HOST": env("DB_HOST"),
            "PORT": env("DB_PORT", "5432"),
            "CONN_MAX_AGE": 60,
            "CONN_HEALTH_CHECKS": True,
            "OPTIONS": {"connect_timeout": 5},
        }
    }
    if env("DB_SSLMODE"):
        DATABASES["default"]["OPTIONS"]["sslmode"] = env("DB_SSLMODE")
else:
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.sqlite3",
            "NAME": env("SQLITE_PATH", str(DATA_DIR / "rmfready.sqlite3")),
            "OPTIONS": {
                "timeout": 60,
                "transaction_mode": "IMMEDIATE",
                "init_command": "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;",
            },
        }
    }
    # SQLite has one writer at a time. Keeping sessions out of the database means a page view never
    # waits behind a long import.
    SESSION_ENGINE = "django.contrib.sessions.backends.file"
    SESSION_FILE_PATH = str(DATA_DIR / "sessions")
    try:
        Path(SESSION_FILE_PATH).mkdir(parents=True, exist_ok=True)
    except OSError:
        pass

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

FILE_UPLOAD_MAX_MEMORY_SIZE = 5 * 1024 * 1024
DATA_UPLOAD_MAX_NUMBER_FILES = 2000
# A capability's page posts one box per control it answers and per STIG rule it holds: more than Django's 1,000 fields
# for the widest entries (an operating system STIG on an ATO with many open findings).
DATA_UPLOAD_MAX_NUMBER_FIELDS = 5000
MAX_UPLOAD_MB = env_int("MAX_UPLOAD_MB", 2048)
# Importing from a folder (ingest/folders.py) reads with the access of the account the service runs under, and whoever
# may import could otherwise have the server read whatever that account can: so it is switched off until an
# administrator names the folders it may be done from (several are separated the way PATH is).
IMPORT_ROOTS = [part for part in env("IMPORT_ROOTS").split(os.pathsep) if part.strip()]
# Tests (and anything that sets this) work the job queue in the calling thread instead of in the background.
RUNNER_INLINE = TESTING or env_bool("RUNNER_INLINE", False)
# How many entries of the undo history keep their before-image, and the disk they may use together.
UNDO_KEEP = max(1, env_int("UNDO_KEEP", 25))
UNDO_MAX_MB = max(50, env_int("UNDO_MAX_MB", 4096))
STATIC_URL = "static/"
STATIC_ROOT = env("STATIC_ROOT", str(BASE_DIR / "staticfiles"))
STATICFILES_DIRS = [BASE_DIR / "static"]
_PLAIN_STATIC = DEBUG or TESTING
WHITENOISE_USE_FINDERS = False
STORAGES = {
    "default": {"BACKEND": "django.core.files.storage.FileSystemStorage"},
    "staticfiles": {
        "BACKEND": (
            "django.contrib.staticfiles.storage.StaticFilesStorage"
            if _PLAIN_STATIC
            else "whitenoise.storage.CompressedManifestStaticFilesStorage"
        )
    },
}

# --------------------------------------------------------------------------- #
# Authentication, sessions and account policy
# --------------------------------------------------------------------------- #
AUTH_USER_MODEL = "accounts.User"
AUTHENTICATION_BACKENDS = [
    # The directory first, then this application's own accounts. (A name that is a local account here is never asked of the
    # directory: the break-glass administrator signs in while the directory is down, and nobody takes its name over there.)
    "accounts.backends.LDAPBackend",
    "accounts.backends.LocalBackend",
]
LOGIN_URL = "login"
LOGIN_REDIRECT_URL = "overview"  # the program the person last worked in
LOGOUT_REDIRECT_URL = "login"

# PBKDF2-HMAC-SHA256 only: FIPS 140 approved, works on FIPS-mode hosts.
PASSWORD_HASHERS = ["django.contrib.auth.hashers.PBKDF2PasswordHasher"]
PASSWORD_MIN_LENGTH = env_int("PASSWORD_MIN_LENGTH", 15)
PASSWORD_REQUIRE_COMPLEXITY = env_bool("PASSWORD_REQUIRE_COMPLEXITY", True)
PASSWORD_MAX_AGE_DAYS = max(0, env_int("PASSWORD_MAX_AGE_DAYS", 0))  # 0 = passwords never expire
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {
        "NAME": "django.contrib.auth.password_validation.MinimumLengthValidator",
        "OPTIONS": {"min_length": PASSWORD_MIN_LENGTH},
    },
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
]
if PASSWORD_REQUIRE_COMPLEXITY:
    AUTH_PASSWORD_VALIDATORS.append({"NAME": "accounts.validators.ComplexityValidator"})

LOGIN_MAX_FAILURES = env_int("LOGIN_MAX_FAILURES", 3)
LOGIN_FAILURE_WINDOW_MINUTES = env_int("LOGIN_FAILURE_WINDOW_MINUTES", 15)
LOGIN_LOCKOUT_MINUTES = env_int("LOGIN_LOCKOUT_MINUTES", 15)

SESSION_IDLE_MINUTES = env_int("SESSION_IDLE_MINUTES", 30)
SESSION_ABSOLUTE_HOURS = env_int("SESSION_ABSOLUTE_HOURS", 10)
SESSION_COOKIE_AGE = SESSION_IDLE_MINUTES * 60
SESSION_SAVE_EVERY_REQUEST = True  # sliding idle timeout
SESSION_EXPIRE_AT_BROWSER_CLOSE = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_NAME = "rmfready_session"
CSRF_COOKIE_NAME = "rmfready_csrf"
CSRF_COOKIE_HTTPONLY = True
CSRF_COOKIE_SAMESITE = "Lax"

# --------------------------------------------------------------------------- #
# Transport security
#   proxy: nginx ends TLS and hands each request on over the containers' own network (the default)
#   off:   plain HTTP, for development and the tests only
# --------------------------------------------------------------------------- #
TLS_MODE = env("TLS_MODE", "off" if (DEBUG or TESTING) else "proxy").lower()
if TLS_MODE not in {"proxy", "off"}:
    raise ImproperlyConfigured(f"RMFREADY_TLS_MODE is {TLS_MODE!r}: it is proxy, or off for development")
_SECURE = TLS_MODE == "proxy"
SESSION_COOKIE_SECURE = _SECURE
CSRF_COOKIE_SECURE = _SECURE
if _SECURE:
    SECURE_HSTS_SECONDS = 31536000
    SECURE_HSTS_INCLUDE_SUBDOMAINS = False
if TLS_MODE == "proxy":
    SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
    USE_X_FORWARDED_HOST = True
SECURE_CONTENT_TYPE_NOSNIFF = True
# `manage.py check --deploy` advisories that do not apply to this deployment model:
#   W005/W021  HSTS for all sub-domains / browser preload list: wrong for an internal host name
#   W008       HTTP->HTTPS redirect: nginx serves only HTTPS; its HTTP port answers with a redirect
SILENCED_SYSTEM_CHECKS = ["security.W005", "security.W008", "security.W021"]
SECURE_REFERRER_POLICY = "same-origin"
X_FRAME_OPTIONS = "DENY"

CONTENT_SECURITY_POLICY = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; "
    "base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
)

# --------------------------------------------------------------------------- #
# Directory (LDAP / Active Directory) — see accounts/ldap.py
# --------------------------------------------------------------------------- #
LDAP = {
    "ENABLED": env_bool("LDAP_ENABLED", False),
    # One or more URIs, space or comma separated; tried in order.
    "URIS": [u for part in env_list("LDAP_URI") for u in part.split()],
    "START_TLS": env_bool("LDAP_START_TLS", False),
    "CA_CERT_FILE": env("LDAP_CA_CERT_FILE"),
    "TIMEOUT": env_int("LDAP_TIMEOUT", 8),
    # Service account used to look users up. Leave blank for direct bind.
    "BIND_DN": env("LDAP_BIND_DN"),
    "BIND_PASSWORD": env("LDAP_BIND_PASSWORD"),
    # Direct-bind template, e.g. "{username}@corp.example.com".
    "USER_BIND_TEMPLATE": env("LDAP_USER_BIND_TEMPLATE"),
    "USER_BASE": env("LDAP_USER_BASE"),
    "USER_FILTER": env(
        "LDAP_USER_FILTER",
        "(&(objectCategory=person)(objectClass=user)(sAMAccountName={username}))",
    ),
    "GROUP_BASE": env("LDAP_GROUP_BASE"),
    "NESTED_GROUPS": env_bool("LDAP_NESTED_GROUPS", True),
    # Group DNs or plain CNs, separated by ';' (DNs contain commas).
    "ADMIN_GROUPS": env_list("LDAP_ADMIN_GROUPS", sep=";"),
    "ISSM_GROUPS": env_list("LDAP_ISSM_GROUPS", sep=";"),
    "ANALYST_GROUPS": env_list("LDAP_ANALYST_GROUPS", sep=";"),
    "VALIDATOR_GROUPS": env_list("LDAP_VALIDATOR_GROUPS", sep=";"),
    "SCA_GROUPS": env_list("LDAP_SCA_GROUPS", sep=";"),
    "VIEWER_GROUPS": env_list("LDAP_VIEWER_GROUPS", sep=";"),
    # Role for directory users in none of the groups above: viewer|analyst|"" (deny).
    "DEFAULT_ROLE": env("LDAP_DEFAULT_ROLE").strip().lower(),
}

# --------------------------------------------------------------------------- #
# Branding and banners
# --------------------------------------------------------------------------- #
APP_NAME = env("APP_NAME", "RMF Ready")
ORG_NAME = env("ORG_NAME", "")
CLASSIFICATION = env("CLASSIFICATION", "").strip()
CLASSIFICATION_COLOR = env("CLASSIFICATION_COLOR", "").strip()
LOGIN_BANNER = env(
    "LOGIN_BANNER",
    "This information system is for authorized use only. Activity on this system is "
    "monitored and recorded. By signing in you consent to that monitoring and agree to "
    "handle the security data presented here in accordance with your organization's "
    "information-protection requirements.",
).replace("\\n", "\n")  # env files are single-line: write \n for a line break

# --------------------------------------------------------------------------- #
# Internationalisation
# --------------------------------------------------------------------------- #
LANGUAGE_CODE = "en-us"
TIME_ZONE = env("TIME_ZONE", "UTC") or "UTC"
USE_I18N = False
USE_TZ = True

# --------------------------------------------------------------------------- #
# Caching / logging
# --------------------------------------------------------------------------- #
CACHES = {"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache", "LOCATION": "rmfready"}}
# 5.4: where several web workers serve one installation (the containers), what one of them worked out (an ATO's
# scorecard, its control evaluation, the network map) is kept where the others find it. Each used to work it out again
# for itself, so the same page was slow once for every worker after every change of the data.
_CACHE_DIR = env("CACHE_DIR", "")
if _CACHE_DIR:
    CACHES = {"default": {"BACKEND": "django.core.cache.backends.filebased.FileBasedCache", "LOCATION": _CACHE_DIR, "TIMEOUT": 3600,
                          "OPTIONS": {"MAX_ENTRIES": 4000}}}

LOG_LEVEL = env("LOG_LEVEL", "INFO").upper()
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "plain": {"format": "%(asctime)s %(levelname)s %(name)s: %(message)s"},
        "audit": {"format": "%(asctime)s AUDIT %(message)s"},
    },
    "handlers": {
        "console": {"class": "logging.StreamHandler", "formatter": "plain"},
        "audit": {"class": "logging.StreamHandler", "formatter": "audit"},
    },
    "root": {"handlers": ["console"], "level": LOG_LEVEL},
    "loggers": {
        "django": {"handlers": ["console"], "level": "WARNING" if not DEBUG else "INFO", "propagate": False},
        "rmfready.audit": {"handlers": ["audit"], "level": "INFO", "propagate": False},
    },
}
if TESTING:
    # Tests reuse primary keys across rolled-back transactions; never serve one test's cached scorecard to another.
    CACHES = {"default": {"BACKEND": "django.core.cache.backends.dummy.DummyCache"}}
    LOGGING["root"]["level"] = "ERROR"
    LOGGING["loggers"]["django"]["level"] = "ERROR"
    LOGGING["loggers"]["rmfready.audit"]["level"] = "CRITICAL"
    PASSWORD_HASHERS = ["tests.hashers.FastPBKDF2PasswordHasher"]  # the production algorithm with one iteration: fast unit tests only
    TEST_RUNNER = "tests.runner.Runner"
