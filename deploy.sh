#!/bin/bash
# deploy.sh - everything RMF Ready needs besides `docker compose`. Safe to run again: settings and data are kept.
#
#   ./deploy.sh                          get this machine ready: load the images, write the settings (.env). No network
#   docker compose up -d                 turn it on
#   docker compose down                  turn it off
#
#   ./deploy.sh bundle                   write dist/rmfready-<version>-offline.tar, all that a machine without a network
#                                        needs: carry it over, unpack it, run ./deploy.sh there
#   ./deploy.sh build                    build the images again from this folder's source (needs internet access)
#
#   --hostname NAME                      the name or address people type in the browser
#   --port 8443                          the HTTPS port
#   --ad-domain DOMAIN                   sign in with Active Directory first, then with local accounts. Found by itself
#                                        on a machine that was joined with `realm join`
#   --ad-domain none                     local accounts only
#   --cert FILE --key FILE               serve this certificate instead of the self-signed one
#
# Run it with sudo (as root) unless you know that you want rootless containers, and docker compose the same way.
set -euo pipefail
umask 077
cd "$(dirname "${BASH_SOURCE[0]}")"
VERSION="$(cat VERSION)"
say() { printf '%s\n' "$*"; }
warn() { printf '  ! %s\n' "$*" >&2; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

ACTION=deploy
case "${1:-}" in bundle|build) ACTION="$1"; shift; [ $# -eq 0 ] || die "./deploy.sh $ACTION takes no options" ;; esac
HOSTNAME_GIVEN=""; PORT_GIVEN=""; AD_GIVEN=""; CERT=""; KEY=""
while [ $# -gt 0 ]; do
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

# ---- the container engine ------------------------------------------------------------------------------------------
ENGINE=""
for candidate in docker podman; do if "$candidate" info >/dev/null 2>&1; then ENGINE=$candidate; break; fi; done
[ -n "$ENGINE" ] || die "neither docker nor podman can be used by $(id -un). Install podman (dnf install podman), or run this with sudo."
COMPOSE="$ENGINE compose"          # (what a person types; below, podman is called by its own name, which says less)
PODMAN=""; if "$ENGINE" --version 2>/dev/null | grep -qi podman; then PODMAN=1; ENGINE=podman; fi

# ---- the images ----------------------------------------------------------------------------------------------------
# images.tar.gz holds the three images of this release. It is what is loaded here, and what a bundle carries.
IMAGES=("localhost/rmfready-app:$VERSION" "localhost/rmfready-db:$VERSION" "localhost/rmfready-nginx:$VERSION")
loaded() { local image; for image in "${IMAGES[@]}"; do "$ENGINE" image inspect "$image" >/dev/null 2>&1 || return 1; done; }
archived() {  # images.tar.gz is there, whole, and of this release
    local tags image
    [ -f images.tar.gz ] && tags="$(tar -xzOf images.tar.gz manifest.json 2>/dev/null)" || return 1
    for image in "${IMAGES[@]}"; do case "$tags" in *"\"$image\""*) ;; *) return 1 ;; esac; done
}
fetch() {  # LOCK FILE: download what LOCK names (URL, SHA256) to FILE, unless it is there already
    local url sum; url="$(sed -n 's/^URL=//p' "$1")"; sum="$(sed -n 's/^SHA256=//p' "$1")"
    if echo "$sum  $2" | sha256sum -c --status 2>/dev/null; then return 0; fi
    if curl -fsSL --max-time 900 -o "$2.part" "$url" && echo "$sum  $2.part" | sha256sum -c --status; then mv -f "$2.part" "$2"; return 0; fi
    rm -f "$2.part"; return 1
}
save_images() {
    say "Writing images.tar.gz (a minute or two)"
    "$ENGINE" save ${PODMAN:+--multi-image-archive} "${IMAGES[@]}" | gzip > images.tar.gz.new
    chmod 0644 images.tar.gz.new; mv -f images.tar.gz.new images.tar.gz
}
build_images() {
    local image lock=deploy/compose/app/trivy.lock
    [ -f deploy/compose/app/Containerfile ] || die "the images of release $VERSION are not here, and this folder has no source to build them from. On a machine that has them, run ./deploy.sh bundle and carry its archive here."
    say "Building the images (needs internet access; a few minutes)"
    fetch "$lock" "deploy/compose/build-trivy/$(sed -n 's/^FILE=//p' "$lock")" || warn "Trivy could not be downloaded: the application is built without it"
    for image in app db nginx; do
        say "  rmfready-$image"
        # (label=disable: with SELinux, podman's build steps could otherwise read this folder only where it is under /opt or /usr)
        "$ENGINE" build ${PODMAN:+--security-opt=label=disable} -f "deploy/compose/$image/Containerfile" -t "localhost/rmfready-$image:$VERSION" . > .build.log 2>&1 \
            || { tail -n 25 .build.log >&2; die "the image $image did not build (all of it: .build.log)"; }
    done
    rm -f .build.log
    save_images
}
if [ "$ACTION" = build ]; then build_images
elif archived; then
    if [ "$ACTION" = deploy ]; then say "Loading the images (a minute or two)"; "$ENGINE" load -q -i images.tar.gz >/dev/null; fi
elif ! loaded; then build_images
elif [ "$ACTION" = bundle ]; then save_images
fi

if [ "$ACTION" = build ]; then
    say "Built. To run them here:  $COMPOSE down && $COMPOSE up -d       For a machine without a network:  ./deploy.sh bundle"
    exit 0
fi
if [ "$ACTION" = bundle ]; then
    # Only what is named here goes in: no settings, no secret, no data of this installation.
    FILES=(deploy.sh docker-compose.yml VERSION README.md NOTICE docs images.tar.gz)
    newer="$(find app deploy requirements.txt -type f ! -name '*.pyc' -newer images.tar.gz -print -quit 2>/dev/null || true)"
    [ -z "$newer" ] || warn "the source changed after the images were built ($newer): to take that along, ./deploy.sh build first"
    if [ -f tools/docker-compose.NOTICE ] && fetch tools/docker-compose.NOTICE tools/docker-compose; then
        chmod 0755 tools/docker-compose; FILES+=(tools/docker-compose tools/docker-compose.NOTICE)
    else warn "Docker Compose could not be downloaded: the other machine needs a compose tool of its own"; fi
    OUT="rmfready-$VERSION-offline.tar"
    say "Writing dist/$OUT"
    mkdir -p dist
    tar -cf "dist/$OUT.new" --owner=0 --group=0 --numeric-owner --mode='u+rwX,go+rX,go-w' --transform='s|^|rmfready/|' "${FILES[@]}"
    mv -f "dist/$OUT.new" "dist/$OUT"
    (cd dist && sha256sum "$OUT" > "$OUT.sha256"; chmod 0644 "$OUT" "$OUT.sha256")
    say ""
    say "dist/$OUT ($(du -h "dist/$OUT" | cut -f1)) is all that the other machine needs, besides podman or Docker."
    say "Carry it and dist/$OUT.sha256 over, then there:"
    say "  sha256sum -c $OUT.sha256"
    say "  tar -xf $OUT && cd rmfready"
    say "  ./deploy.sh && docker compose up -d"
    exit 0
fi
loaded || die "images.tar.gz was loaded, and the images of release $VERSION are still not on this machine"

# ---- the compose command --------------------------------------------------------------------------------------------
USERCTL="--user"; [ "$(id -u)" != 0 ] || USERCTL=""
if ! "$ENGINE" compose version >/dev/null 2>&1; then
    [ -f tools/docker-compose ] || die "'$ENGINE compose' does not work here, and this folder carries no compose tool. Install podman-compose or the Docker Compose plugin."
    plugins=/usr/local/lib/docker/cli-plugins; [ "$(id -u)" = 0 ] || plugins="$HOME/.docker/cli-plugins"
    (umask 022; mkdir -p "$plugins"; install -m 0755 tools/docker-compose "$plugins/docker-compose")
    [ -z "$PODMAN" ] || systemctl $USERCTL enable --now podman.socket >/dev/null 2>&1 || true
    "$ENGINE" compose version >/dev/null 2>&1 || die "'$ENGINE compose' does not work, even with the Docker Compose that was put into $plugins."
    say "Docker Compose installed in $plugins (this machine had no compose tool)"
fi

# ---- the settings --------------------------------------------------------------------------------------------------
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

NEW=""
if [ ! -f .env ]; then
    # The database keeps the password it was first made with; settings written anew would not open it.
    if "$ENGINE" volume inspect rmfready_pgdata >/dev/null 2>&1 && "$ENGINE" run --rm --network none -v rmfready_pgdata:/data:ro --entrypoint /bin/sh "localhost/rmfready-db:$VERSION" -c '[ -s /data/pgdata/PG_VERSION ]'; then
        die "this machine already holds RMF Ready's data (the volume rmfready_pgdata), and this folder has no .env for it. Copy the .env of that installation here. Or, to start over and DELETE that data: $ENGINE volume rm rmfready_pgdata rmfready_appdata"
    fi
    NEW=1
    host="${HOSTNAME_GIVEN:-$(guess_hostname)}"
    if [ -z "$HOSTNAME_GIVEN" ] && [ -t 0 ]; then
        read -r -p "Name or address people will type in the browser [$host]: " answer; host="${answer:-$host}"
        case "$host" in *[!A-Za-z0-9.-]*) die "a host name has letters, digits, dots and hyphens only" ;; esac
    fi
    cat > .env <<TEXT
# RMF Ready's settings. After a change:  docker compose down && docker compose up -d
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
put RMF_VERSION "$VERSION"
[ -z "$HOSTNAME_GIVEN" ] || put RMF_HOSTNAME "$HOSTNAME_GIVEN"
[ -z "$PORT_GIVEN" ] || put RMF_HTTPS_PORT "$PORT_GIVEN"
HOST="$(get RMF_HOSTNAME)"; PORT="$(get RMF_HTTPS_PORT)"; PORT="${PORT:-8443}"
URL="https://$HOST"; [ "$PORT" = 443 ] || URL="$URL:$PORT"
put RMF_PUBLIC_URL "$URL"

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

# ---- the folders the containers read -------------------------------------------------------------------------------
mkdir -p import certs; chmod 0755 import certs
# The domain controllers' certificate is checked against what this machine trusts, and the authorities put into certs/.
for file in /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/certs/ca-certificates.crt certs/*.crt certs/*.pem; do
    if [ -r "$file" ] && [ "$file" != certs/ad-ca.pem ]; then cat "$file"; echo; fi
done > .ad-ca.new
install -m 0644 .ad-ca.new certs/ad-ca.pem; rm -f .ad-ca.new

# ---- the certificate -----------------------------------------------------------------------------------------------
if [ -n "$CERT$KEY" ]; then
    [ -r "$CERT" ] && [ -r "$KEY" ] || die "--cert and --key each need a file that can be read"
    [ "$(openssl x509 -in "$CERT" -noout -pubkey)" = "$(openssl pkey -in "$KEY" -pubout)" ] || die "$KEY is not the key of $CERT"
    "$ENGINE" volume inspect rmfready_tls >/dev/null 2>&1 \
        || "$ENGINE" volume create --label com.docker.compose.project=rmfready --label com.docker.compose.volume=tls rmfready_tls >/dev/null
    for pair in "server.crt:$CERT" "server.key:$KEY"; do
        "$ENGINE" run --rm -i --network none -v rmfready_tls:/etc/nginx/tls --entrypoint /bin/sh "localhost/rmfready-nginx:$VERSION" \
            -c 'umask 077; cat > "/etc/nginx/tls/$1.new" && mv -f "/etc/nginx/tls/$1.new" "/etc/nginx/tls/$1"' sh "${pair%%:*}" < "${pair#*:}"
    done
    say "Certificate installed: it is served from the next start on"
fi

# ---- after a restart of this machine -------------------------------------------------------------------------------
# Docker brings back what was running by itself; podman does it with this service.
if [ -n "$PODMAN" ]; then
    systemctl $USERCTL enable podman-restart.service >/dev/null 2>&1 || warn "podman-restart.service could not be switched on: after a restart of this machine, run $COMPOSE up -d"
    [ -z "$USERCTL" ] || loginctl enable-linger >/dev/null 2>&1 || warn "rootless containers stop when you log out: sudo loginctl enable-linger $(id -un)"
fi

# ---- what to do next -----------------------------------------------------------------------------------------------
RUNNING=""; if "$ENGINE" ps --format '{{.Names}}' | grep -qx rmfready-nginx; then RUNNING=1; fi
if [ -z "$RUNNING" ]; then
    for port in "$PORT" "$(get RMF_HTTP_PORT)"; do
        if (exec 3<>"/dev/tcp/127.0.0.1/${port:-8080}") 2>/dev/null; then warn "port ${port:-8080} is in use by another program: stop that, or choose another port (RMF_HTTPS_PORT, RMF_HTTP_PORT in .env; then run ./deploy.sh again)"; fi
    done
fi
if systemctl is-enabled --quiet rmfready-web.service 2>/dev/null || systemctl is-active --quiet rmfready-web.service 2>/dev/null; then
    warn "an older RMF Ready is also installed here as a system service, with a database of its own, and starts with this machine. To keep it off: systemctl disable --now rmfready-web rmfready-worker"
fi
say ""
say "RMF Ready $VERSION is ready."
if [ -n "$RUNNING" ]; then say "  it is running; to take up what changed:  $COMPOSE down && $COMPOSE up -d"
else say "  turn it on     $COMPOSE up -d       (the first start takes a minute or more)"; fi
say "  turn it off    $COMPOSE down"
say "  open           $URL/"
if [ "$(get RMF_AD_ENABLED)" = true ]; then
    say "  sign in        with an account of $(get RMF_AD_DOMAIN) (its AD groups give the role: RMF_AD_..._GROUPS in .env),"
    say "                 or with a local account"
else say "  sign in        with a local account (for Active Directory: ./deploy.sh --ad-domain your.domain)"; fi
[ -z "$NEW" ] || say "  first account  $(get RMF_ADMIN_USER)  /  $(get RMF_ADMIN_PASSWORD)   (changed at the first sign-in; also in .env)"
