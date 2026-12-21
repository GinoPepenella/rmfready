#!/bin/sh
# RMF Ready in its container: one image, run as the web service or as the worker.
#
#   web                   wait for the database, bring it up to this release (migrations, reference data), make the
#                         first administrator while there is no account at all, then serve (gunicorn, plain HTTP:
#                         nginx in front of it terminates TLS)
#   worker                wait until the web service has brought the database up to date, then work the job queue and
#                         the schedules (imports, watched folders, host scans, Splunk, Tenable.sc, ePO)
#   manage <args...>      a Django management command (docker compose exec app rmfready-entrypoint manage ...)
#   healthcheck [worker]  exit 0 when the service is doing its work
#   version
set -eu
umask 027

APP=/opt/rmfready/app
STATE="${RMFREADY_DATA_DIR:-/var/lib/rmfready}"
VERSION="$(cat /opt/rmfready/VERSION 2>/dev/null || echo dev)"
ROLE=init

log() { printf '%s rmfready[%s]: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$ROLE" "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }
indent() { sed -e '/GENERATED_PASSWORD/d' -e 's/^/  /'; }

prepare() {
    { [ -d "$STATE" ] && [ -w "$STATE" ]; } || die "$STATE is not writable by uid $(id -u): mount the data volume there"
    mkdir -p "$STATE/home" "$STATE/tmp"
    # A secret given as a file (a container secret) is read into the variable the application looks for.
    for name in RMFREADY_SECRET_KEY RMFREADY_DB_PASSWORD RMFREADY_SECRETS_KEY RMFREADY_LDAP_BIND_PASSWORD RMFREADY_ADMIN_PASSWORD; do
        value="$(printenv "$name" || true)"; file="$(printenv "${name}_FILE" || true)"
        if [ -z "$value" ] && [ -n "$file" ] && [ -r "$file" ]; then export "$name=$(cat "$file")"; fi
    done
    cd "$APP"
}

wait_for_database() {
    tries=0
    until python - <<'PY' 2>/dev/null
import os, sys
import psycopg
try:
    psycopg.connect(host=os.environ["RMFREADY_DB_HOST"], port=os.environ.get("RMFREADY_DB_PORT", "5432"), dbname=os.environ.get("RMFREADY_DB_NAME", "rmfready"),
                    user=os.environ.get("RMFREADY_DB_USER", "rmfready"), password=os.environ.get("RMFREADY_DB_PASSWORD", ""), connect_timeout=3).close()
except Exception as exc:
    print(exc, file=sys.stderr)
    sys.exit(1)
PY
    do
        tries=$((tries + 1))
        [ "$tries" -lt 90 ] || die "the database at ${RMFREADY_DB_HOST:-?} did not accept a connection in three minutes (its address, name, user or password)"
        [ $((tries % 10)) -ne 1 ] || log "waiting for the database at ${RMFREADY_DB_HOST:-?}"
        sleep 2
    done
}

web() {
    ROLE=web
    prepare
    [ -n "${RMFREADY_DB_HOST:-}" ] || die "RMFREADY_DB_HOST is not set: this image runs against PostgreSQL"
    wait_for_database
    log "bringing the database up to release $VERSION"
    python manage.py migrate --noinput -v 0 || die "the database migration failed; the data is as it was"
    python manage.py bootstrap 2>&1 | indent >&2
    python manage.py reseal_secrets 2>&1 | indent >&2 || true
    # The first administrator: a local account, which signs in with its own password whether or not a directory answers.
    # Made only while there is no account at all, so removing or renaming it later stays in effect.
    accounts="$(python manage.py shell -c 'from accounts.models import User; print("accounts=%d" % User.objects.count())' 2>/dev/null | sed -n 's/^accounts=//p' || true)"
    if [ "$accounts" = 0 ] && [ -n "${RMFREADY_ADMIN_PASSWORD:-}" ]; then
        python manage.py ensure_admin --username "${RMFREADY_ADMIN_USER:-admin}" 2>&1 | indent >&2 \
            || log "ERROR: the first administrator was not created (the reason is above): RMFREADY_ADMIN_PASSWORD has to meet the password policy"
    fi
    printf '%s\n' "$VERSION" > "$STATE/VERSION"
    log "serving release $VERSION on ${RMFREADY_BIND:-0.0.0.0:8000} (plain HTTP behind nginx)"
    exec gunicorn --config /opt/rmfready/gunicorn.conf.py rmfready.wsgi:application
}

worker() {
    ROLE=worker
    prepare
    wait_for_database
    tries=0
    until python manage.py migrate --check >/dev/null 2>&1; do
        tries=$((tries + 1))
        [ "$tries" -lt 150 ] || die "the database was not brought up to release $VERSION in five minutes: look at the web service's log"
        [ $((tries % 15)) -ne 1 ] || log "waiting for the web service to bring the database up to release $VERSION"
        sleep 2
    done
    log "working the job queue and the schedules (release $VERSION)"
    exec python manage.py runworker
}

healthcheck() {
    cd "$APP"
    if [ "${1:-web}" = worker ]; then
        exec python - <<'PY'
import json, subprocess, sys
out = subprocess.run([sys.executable, "manage.py", "health", "--json"], capture_output=True, text=True, timeout=25)
try:
    info = json.loads(out.stdout.strip().splitlines()[-1])
except Exception:
    print(out.stdout, out.stderr, file=sys.stderr); sys.exit(1)
age = info.get("worker_heartbeat_age")
ok = info.get("database") == "ok" and info.get("migrations_pending") == 0 and age is not None and age < 90
print(json.dumps(info))
sys.exit(0 if ok else 1)
PY
    fi
    exec python - <<'PY'
import os, sys, urllib.request
port = (os.environ.get("RMFREADY_BIND") or "0.0.0.0:8000").rsplit(":", 1)[-1]
try:
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=4) as reply:
        sys.exit(0 if reply.status == 200 else 1)
except Exception as exc:
    print(exc, file=sys.stderr)
    sys.exit(1)
PY
}

case "${1:-web}" in
    web) web ;;
    worker) worker ;;
    manage) shift; ROLE=manage; prepare; exec python manage.py "$@" ;;
    healthcheck) shift; healthcheck "${1:-web}" ;;
    version) printf 'rmfready %s\n' "$VERSION" ;;
    *) die "unknown command '$1' (web, worker, manage, healthcheck, version)" ;;
esac
