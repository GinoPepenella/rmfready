#!/bin/bash
# deploy.sh - sets RMF Ready up and starts it. Safe to run again: the settings and the data are kept.
#
#   sudo ./deploy.sh                     load the images, write the settings (.env), start, and wait until it answers
#   sudo ./deploy.sh build               only build the images from this folder (needs internet access); what runs is left
#                                        alone until the next  sudo ./deploy.sh
#   sudo ./deploy.sh bundle              write rmfready-<version>.zip: all that a machine without a network needs
#   sudo ./deploy.sh status              what runs, and whether it answers
#   sudo ./deploy.sh stop                turn it off (the data stays)
#   sudo ./deploy.sh manage COMMAND...   a management command of the application, e.g.
#                                          ./deploy.sh manage stig_library /import/U_SRG-STIG_Library.zip
#                                        (a file it reads goes into the folder import/ first)
#
#   --hostname NAME                      the name or address people type in the browser
#   --port 8443                          the HTTPS port
#   --ad-domain DOMAIN                   sign in with Active Directory first, then with local accounts. Found by itself
#                                        on a machine that was joined with `realm join`
#   --ad-domain none                     local accounts only
#   --cert FILE --key FILE               serve this certificate instead of the self-signed one
#
# Needs podman (or Docker) and a compose command: podman-compose (dnf install podman-compose) or Docker Compose.
# An installation of 5.x is taken over where it is: its data, its settings and its certificate stay.
set -euo pipefail
umask 077
cd "$(dirname "${BASH_SOURCE[0]}")"
VERSION="$(cat VERSION)"
PROJECT=rmfready                       # the compose project: its containers are rmfready-*, its volumes rmfready_*
say() { printf '%s\n' "$*"; }
warn() { printf '  ! %s\n' "$*" >&2; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

ACTION=deploy
case "${1:-}" in build|bundle|status|stop) ACTION="$1"; shift ;; manage) ACTION=manage; shift ;; esac
HOSTNAME_GIVEN=""; PORT_GIVEN=""; AD_GIVEN=""; CERT=""; KEY=""
while [ "$ACTION" != manage ] && [ $# -gt 0 ]; do
    case "$1" in
        --hostname) HOSTNAME_GIVEN="${2:?--hostname needs a name}"; shift 2 ;;
        --port) PORT_GIVEN="${2:?--port needs a number}"; shift 2 ;;
        --ad-domain) AD_GIVEN="${2:?--ad-domain needs a domain, or none}"; shift 2 ;;
        --cert) CERT="${2:?--cert needs a file}"; shift 2 ;;
        --key) KEY="${2:?--key needs a file}"; shift 2 ;;
        -h|--help) sed -n '2,/^set /p' "$0" | sed '/^set /d; s/^# \{0,1\}//'; exit 0 ;;
        *) die "unknown option $1 (see ./deploy.sh --help)" ;;
    esac
done
case "$HOSTNAME_GIVEN$AD_GIVEN" in *[!A-Za-z0-9.-]*) die "a host name or domain has letters, digits, dots and hyphens only" ;; esac
case "$PORT_GIVEN" in *[!0-9]*) die "--port needs a number" ;; esac

# ---- podman or Docker, and a compose command ------------------------------------------------------------------------
ENGINE=""
for candidate in podman docker; do if "$candidate" info >/dev/null 2>&1; then ENGINE=$candidate; break; fi; done
[ -n "$ENGINE" ] || die "neither podman nor docker can be used by $(id -un). Install podman (dnf install podman), or run this with sudo."
PODMAN=""; if "$ENGINE" --version 2>/dev/null | grep -qi podman; then PODMAN=1; ENGINE=podman; fi
COMPOSE=""; export PODMAN_COMPOSE_WARNING_LOGS=false
for candidate in "$ENGINE compose" podman-compose docker-compose; do
    if $candidate version >/dev/null 2>&1; then COMPOSE="$candidate"; break; fi
done

# ---- helpers ---------------------------------------------------------------------------------------------------------
get() {  # KEY -> its value in .env
    [ -f .env ] || return 0
    local value; value="$(sed -n "s/^$1=//p" .env | head -n 1)"
    case "$value" in \'*\') value="${value#\'}"; value="${value%\'}" ;; esac
    printf '%s' "$value"
}
put() {  # KEY VALUE: change its line in .env, or add one
    case "$2" in *"'"*) die "$1 cannot hold a single quote" ;; esac
    if grep -q "^$1=" .env; then
        KEY="$1" VALUE="$2" awk 'index($0, ENVIRON["KEY"] "=") == 1 && !done { print ENVIRON["KEY"] "=\047" ENVIRON["VALUE"] "\047"; done = 1; next } { print }' .env > .env.new
        mv -f .env.new .env
    else printf "%s='%s'\n" "$1" "$2" >> .env; fi
}
add() { grep -q "^$1=" .env || put "$1" "$2"; }       # only where there is no such line yet
random() { LC_ALL=C tr -dc "${2:-A-Za-z0-9}" < /dev/urandom | head -c "$1" || true; }
as_root() {  # IMAGE VOLUME COMMAND...: a short command as root in a container that sees the volume at /v, and no network
    local image="$1" volume="$2"; shift 2
    "$ENGINE" run --rm --user 0 --network none --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER \
        -v "$volume:/v" --entrypoint /bin/sh "$image" -c "$@"
}
guess_hostname() {
    local name; name="$(hostname -f 2>/dev/null || hostname)"
    case "$name" in ""|localhost*) name="$(hostname -I 2>/dev/null | awk '{print $1}')" ;; esac
    printf '%s' "${name:-localhost}"
}
joined_domain() {  # the domain this machine was joined to (realm join), or nothing
    local domain; domain="$(realm list --name-only 2>/dev/null | head -n 1 || true)"
    [ -n "$domain" ] || domain="$(cat /etc/sssd/sssd.conf /etc/sssd/conf.d/*.conf 2>/dev/null | sed -n 's/^[[:space:]]*ad_domain[[:space:]]*=[[:space:]]*//p' | head -n 1 || true)"
    printf '%s' "$domain" | tr 'A-Z' 'a-z'
}
domain_controllers() {  # DOMAIN -> up to three ldaps:// addresses, from the domain's own DNS records
    local found; found="$(adcli info "$1" 2>/dev/null | sed -n 's/^domain-controllers = //p' | tr ' ' '\n' || true)"
    [ -n "$found" ] || found="$(dig +short +time=3 +tries=1 SRV "_ldap._tcp.dc._msdcs.$1" 2>/dev/null | awk 'NF == 4 {print $4}' || true)"
    [ -n "$found" ] || found="$1"
    printf '%s\n' "$found" | sed 's/\.$//; /^$/d' | head -n 3 | sed 's|^|ldaps://|' | paste -sd ' '
}

# ---- the images -----------------------------------------------------------------------------------------------------
# images.tar.gz holds the three images of this release. It is what is loaded here, and what a bundle carries.
IMAGES=("localhost/rmfready-app:$VERSION" "localhost/rmfready-db:$VERSION" "localhost/rmfready-nginx:$VERSION")
loaded() { local image; for image in "${IMAGES[@]}"; do "$ENGINE" image inspect "$image" >/dev/null 2>&1 || return 1; done; }
save_images() {
    say "Writing images.tar.gz (a minute or two)"
    "$ENGINE" save ${PODMAN:+--multi-image-archive} "${IMAGES[@]}" | gzip > images.tar.gz.new
    chmod 0644 images.tar.gz.new; mv -f images.tar.gz.new images.tar.gz
}
build_images() {
    local pair secret=() bundle pull=--pull         # (the newest base images: podman says it as --pull=always)
    [ -z "$PODMAN" ] || pull=--pull=always
    [ -f build/app/Dockerfile ] || die "this folder has no source to build the images from"
    # A network that re-signs TLS is trusted during the build as far as this machine trusts it; nothing of it stays in the images.
    for bundle in /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem /etc/ssl/certs/ca-certificates.crt; do
        if [ -r "$bundle" ]; then secret=(--secret "id=ca,src=$bundle"); break; fi
    done
    say "Building the images from the official Alpine images of Python, PostgreSQL and nginx (needs internet access; a few minutes)"
    # (no layer of an earlier build is used: Alpine's newest fixes are the reason to build again)
    for pair in "app:-f build/app/Dockerfile ." "db:build/db" "nginx:build/web"; do
        say "  rmfready-${pair%%:*}"
        # shellcheck disable=SC2086 - the build arguments are the words written just above
        "$ENGINE" build --no-cache "$pull" "${secret[@]}" -t "localhost/rmfready-${pair%%:*}:$VERSION" ${pair#*:} > .build.log 2>&1 \
            || { tail -n 25 .build.log >&2; die "the image rmfready-${pair%%:*} did not build (all of it: .build.log)"; }
    done
    rm -f .build.log
    save_images
}
case "$ACTION" in
    build) build_images ;;
    bundle) loaded || build_images ;;
    deploy)
        if [ -f images.tar.gz ] && ! loaded; then say "Loading the images (a minute or two)"; "$ENGINE" load -q -i images.tar.gz >/dev/null; fi
        loaded || build_images ;;
esac

if [ "$ACTION" = build ]; then say "The images of $VERSION are built. Nothing was started or replaced: sudo ./deploy.sh does that."; exit 0; fi
if [ "$ACTION" = bundle ]; then
    # Only what is named here goes in: no settings, no secret, no data of this installation, no tests.
    command -v zip >/dev/null || die "the command zip is needed (dnf install zip)"
    [ -f images.tar.gz ] || save_images
    newer="$(find app build requirements.txt -type f ! -name '*.pyc' ! -path 'app/tests/*' -newer images.tar.gz -print -quit 2>/dev/null || true)"
    [ -z "$newer" ] || warn "the source changed after the images were saved ($newer): to take that along, ./deploy.sh build first"
    OUT="rmfready-$VERSION.zip"; work="$(mktemp -d)"
    mkdir "$work/rmfready"
    cp -r deploy.sh docker-compose.yml .dockerignore VERSION README.md NOTICE requirements.in requirements.txt app build docs security images.tar.gz "$work/rmfready/"
    rm -rf "$work/rmfready/app/tests" "$work/rmfready/app/staticfiles" "$work/rmfready/app/var"
    find "$work/rmfready" \( -name __pycache__ -o -name '*.pyc' -o -name '.env' -o -name '*.log' \) -prune -exec rm -rf {} +
    chmod -R u+rwX,go+rX,go-w "$work/rmfready"
    rm -f "$OUT"; (cd "$work" && zip -qr -X - rmfready) > "$OUT"; rm -rf "$work"
    chmod 0644 "$OUT"; sha256sum "$OUT" > "$OUT.sha256"
    say "$OUT ($(du -h "$OUT" | cut -f1)) is all that the other machine needs, besides podman (or Docker) and a compose command."
    say "Carry it and $OUT.sha256 over, then there:  sha256sum -c $OUT.sha256 && unzip $OUT && cd rmfready && sudo ./deploy.sh"
    exit 0
fi
loaded || die "the images of release $VERSION are not on this machine, and they could not be loaded or built"
[ -n "$COMPOSE" ] || die "no compose command works here. Install podman-compose (dnf install podman-compose) or the Docker Compose plugin, then run this again."

case "$ACTION" in
    status) $COMPOSE ps; exec curl -fsSk --max-time 5 -o /dev/null -w 'it answers: HTTP %{http_code}\n' "https://127.0.0.1:$(get RMF_HTTPS_PORT)/healthz" ;;
    stop) exec $COMPOSE down ;;
    manage) [ $# -gt 0 ] || die "./deploy.sh manage needs a command (./deploy.sh manage help lists them)"
            # The commands that store a credential read it from these, never from an argument (no process list or
            # history holds it): read -rs RMFREADY_SCAN_PASSWORD; export it; sudo --preserve-env=RMFREADY_SCAN_PASSWORD ./deploy.sh manage …
            pass=()
            for name in RMFREADY_SCAN_PASSWORD RMFREADY_EPO_PASSWORD RMFREADY_EPO_API_KEY RMFREADY_ADMIN_PASSWORD; do
                if [ -n "${!name:-}" ]; then pass+=(-e "$name"); fi
            done
            exec "$ENGINE" exec -i "${pass[@]}" "$PROJECT-app" /usr/local/bin/rmfready-entrypoint manage "$@" ;;
esac

# ---- the settings ---------------------------------------------------------------------------------------------------
NEW=""
if [ ! -f .env ]; then
    # The database keeps the password it was first made with; settings written anew would not open it.
    if "$ENGINE" volume inspect "${PROJECT}_pgdata" >/dev/null 2>&1 && as_root "localhost/rmfready-db:$VERSION" "${PROJECT}_pgdata" '[ -s /v/pgdata/PG_VERSION ]'; then
        die "this machine already holds RMF Ready's data (the volume ${PROJECT}_pgdata), and this folder has no .env for it. Copy the .env of that installation here. Or, to start over and DELETE that data: $ENGINE volume rm ${PROJECT}_pgdata ${PROJECT}_appdata"
    fi
    NEW=1
    host="${HOSTNAME_GIVEN:-$(guess_hostname)}"
    if [ -z "$HOSTNAME_GIVEN" ] && [ -t 0 ]; then
        read -r -p "Name or address people will type in the browser [$host]: " answer; host="${answer:-$host}"
        case "$host" in *[!A-Za-z0-9.-]*) die "a host name has letters, digits, dots and hyphens only" ;; esac
    fi
    cat > .env <<TEXT
# RMF Ready's settings. After a change:  sudo ./deploy.sh
# Keep this file private and keep a copy with your backups: the stored credentials cannot be read without it.

RMF_HOSTNAME='$host'
RMF_HTTPS_PORT='${PORT_GIVEN:-8443}'
RMF_HTTP_PORT='8080'
RMF_TIME_ZONE='UTC'
RMF_ORG_NAME=''
RMF_CLASSIFICATION=''

# The first administrator, a local account. The password is for the first sign-in, where it has to be changed.
RMF_ADMIN_USER='admin'
RMF_ADMIN_PASSWORD='$(random 6)-$(random 6)-$(random 2 a-z)$(random 2 2-9)A!'

# Active Directory. true: it is asked first, then the local accounts. false: local accounts only.
RMF_AD_ENABLED='false'
RMF_AD_DOMAIN=''
RMF_AD_SERVERS=''
RMF_AD_BASE=''
# Which AD groups (names or DNs, several parted by ;) give which role. Nested groups count.
RMF_AD_ADMIN_GROUPS='rmf-admin'
RMF_AD_ISSM_GROUPS='rmf-issm'
RMF_AD_ISSO_GROUPS='rmf-isso'
RMF_AD_VALIDATOR_GROUPS='rmf-validator'
RMF_AD_SCA_GROUPS='rmf-sca'
RMF_AD_VIEWER_GROUPS='rmf-viewer'
# Somebody in none of them: viewer, or empty to refuse them.
RMF_AD_DEFAULT_ROLE=''

# Written by deploy.sh; not for editing.
TEXT
fi
add RMF_SECRET_KEY "$(random 64)"
add RMF_SECRETS_KEY "$(random 64)"
add RMF_DB_SUPERUSER_PASSWORD "$(random 32)"
add RMF_DB_PASSWORD "$(random 32)"
add RMF_ADMIN_PASSWORD "$(random 6)-$(random 6)-$(random 2 a-z)$(random 2 2-9)A!"
OLD="$(get RMF_VERSION)"
put RMF_VERSION "$VERSION"
[ -z "$HOSTNAME_GIVEN" ] || put RMF_HOSTNAME "$HOSTNAME_GIVEN"
[ -z "$PORT_GIVEN" ] || put RMF_HTTPS_PORT "$PORT_GIVEN"
HOST="$(get RMF_HOSTNAME)"; PORT="$(get RMF_HTTPS_PORT)"; PORT="${PORT:-8443}"
URL="https://$HOST"; [ "$PORT" = 443 ] || URL="$URL:$PORT"
put RMF_PUBLIC_URL "$URL"
if grep -q '^RMF_NMAP_PRIVILEGED=' .env; then sed -i '/^RMF_NMAP_PRIVILEGED=/d' .env; fi     # (5.8: nmap is no longer part of it)

# Active Directory: what was asked for, or (the first time) the domain this machine is joined to.
DOMAIN="$AD_GIVEN"; [ -n "$DOMAIN" ] || [ -z "$NEW" ] || DOMAIN="$(joined_domain)"
if [ "$DOMAIN" = none ]; then put RMF_AD_ENABLED false
elif [ -n "$DOMAIN" ]; then
    put RMF_AD_ENABLED true
    put RMF_AD_DOMAIN "$DOMAIN"
    put RMF_AD_SERVERS "$(domain_controllers "$DOMAIN")"
    put RMF_AD_BASE "DC=$(printf '%s' "$DOMAIN" | sed 's/\./,DC=/g')"
    for role in admin issm isso validator sca viewer; do add "RMF_AD_${role^^}_GROUPS" "rmf-$role"; done
fi

# ---- the folders the containers read --------------------------------------------------------------------------------
mkdir -p import certs; chmod 0755 import certs
# The domain controllers' certificate is checked against what this machine trusts, and the authorities put into certs/.
# Only the certificates in them are copied: a private key left in certs/ never reaches the containers.
for file in /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/certs/ca-certificates.crt certs/*.crt certs/*.pem; do
    if [ -r "$file" ] && [ "$file" != certs/ad-ca.pem ]; then awk '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/' "$file"; fi
done > .ad-ca.new
install -m 0644 .ad-ca.new certs/ad-ca.pem; rm -f .ad-ca.new

# ---- what ran here before -------------------------------------------------------------------------------------------
if "$ENGINE" container inspect "$PROJECT-api" >/dev/null 2>&1; then
    say "RMF Ready 6.0 runs here: its containers are replaced by $VERSION. Its data stays where it is (the volumes ${PROJECT}_database and ${PROJECT}_files) and is not carried over."
    for name in web api worker db; do "$ENGINE" rm -f -t 60 "$PROJECT-$name" >/dev/null 2>&1 || true; done
fi
# Containers of an earlier release are replaced by the start below (same names). Before that, the volumes they leave
# are given to the users of the new images: PostgreSQL's official image runs as uid 70 (5.x on UBI: 26), nginx's as
# uid 101 (5.x: 1001; 6.0: 100). The application keeps uid 10001. Nothing in them is changed but the owner.
for volume in pgdata tls; do
    if "$ENGINE" volume inspect "${PROJECT}_$volume" >/dev/null 2>&1; then
        case $volume in pgdata) image=db; owner=70:70 ;; tls) image=nginx; owner=101:101 ;; esac
        if ! as_root "localhost/rmfready-$image:$VERSION" "${PROJECT}_$volume" "[ \"\$(stat -c %u:%g /v)\" = $owner ]"; then
            if "$ENGINE" ps --format '{{.Names}}' | grep -Eq "^$PROJECT-"; then
                say "Stopping RMF Ready${OLD:+ $OLD} to take over its data"; $COMPOSE down >/dev/null 2>&1 || true
                for name in nginx web worker app api db; do "$ENGINE" rm -f -t 60 "$PROJECT-$name" >/dev/null 2>&1 || true; done
            fi
            as_root "localhost/rmfready-$image:$VERSION" "${PROJECT}_$volume" "chown -R $owner /v" || die "the volume ${PROJECT}_$volume could not be given to uid ${owner%%:*}"
        fi
    fi
done

# ---- the certificate ------------------------------------------------------------------------------------------------
if [ -n "$CERT$KEY" ]; then
    { [ -r "$CERT" ] && [ -r "$KEY" ]; } || die "--cert and --key each need a file that can be read"
    [ "$(openssl x509 -in "$CERT" -noout -pubkey)" = "$(openssl pkey -in "$KEY" -pubout)" ] || die "$KEY is not the key of $CERT"
    "$ENGINE" volume inspect "${PROJECT}_tls" >/dev/null 2>&1 \
        || "$ENGINE" volume create --label "com.docker.compose.project=$PROJECT" --label com.docker.compose.volume=tls "${PROJECT}_tls" >/dev/null
    for pair in "server.crt:$CERT" "server.key:$KEY"; do
        "$ENGINE" run --rm -i --network none -v "${PROJECT}_tls:/etc/nginx/tls" --entrypoint /bin/sh "localhost/rmfready-nginx:$VERSION" \
            -c 'umask 077; cat > "/etc/nginx/tls/$1.new" && mv -f "/etc/nginx/tls/$1.new" "/etc/nginx/tls/$1"' sh "${pair%%:*}" < "${pair#*:}"
    done
    say "Certificate installed"
fi

# ---- start ----------------------------------------------------------------------------------------------------------
say "Starting RMF Ready $VERSION (the first start loads the control catalogs and DISA's STIG library: a few minutes)"
# (new containers every time: podman-compose would not notice a new image or a new certificate otherwise)
$COMPOSE up -d --force-recreate --remove-orphans >/dev/null 2>.start.log </dev/null || { tail -n 20 .start.log >&2; die "it did not start (all of it: .start.log)"; }
rm -f .start.log
if [ -n "$PODMAN" ]; then
    # Docker brings back what was running by itself after a restart of this machine; podman does it with this service.
    USERCTL="--user"; [ "$(id -u)" != 0 ] || USERCTL=""
    systemctl $USERCTL enable podman-restart.service >/dev/null 2>&1 || warn "podman-restart.service could not be switched on: after a restart of this machine, run sudo ./deploy.sh"
fi
UP=""
for _ in $(seq 200); do
    if curl -fsk --max-time 3 -o /dev/null "https://127.0.0.1:$PORT/healthz"; then UP=1; break; fi
    sleep 3
done
[ -n "$UP" ] || die "it does not answer at https://127.0.0.1:$PORT/ after ten minutes. What it says:  $COMPOSE logs app"
if systemctl is-enabled --quiet rmfready-web.service 2>/dev/null; then
    warn "an older RMF Ready is also installed here as a system service, with a database of its own. To keep it off: systemctl disable --now rmfready-web rmfready-worker"
fi

say ""
say "RMF Ready $VERSION is running:  $URL/"
if [ "$(get RMF_AD_ENABLED)" = true ]; then
    say "  sign in        with an account of $(get RMF_AD_DOMAIN) (its AD groups give the role: RMF_AD_..._GROUPS in .env), or with a local account"
else say "  sign in        with a local account (for Active Directory: sudo ./deploy.sh --ad-domain your.domain)"; fi
[ -z "$NEW" ] || say "  first account  $(get RMF_ADMIN_USER)  /  $(get RMF_ADMIN_PASSWORD)   (changed at the first sign-in; also in .env)"
say "  turn it off    sudo ./deploy.sh stop        turn it on again    sudo ./deploy.sh"
