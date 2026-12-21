# RMF Ready's database: the PostgreSQL project's official image for Alpine Linux, with Alpine's latest fixes applied.
#
# Taken out of it: gosu and su-exec (this image never starts as root, so it never changes user), the LLVM library
# behind PostgreSQL's optional just-in-time compiler (JIT is switched off), and Alpine's package manager once it has
# done its work. The start script is this folder's rmfready-db: the image's own docker-entrypoint.sh is not used.
#
#   podman build -t localhost/rmfready-db:5.9.0 build/db
#   (behind a proxy that re-signs TLS:  --secret id=ca,src=/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem)
ARG BASE=docker.io/library/postgres:16-alpine
FROM ${BASE}

ARG VERSION=5.9.0
LABEL org.opencontainers.image.title="RMF Ready database" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.base.name="docker.io/library/postgres:16-alpine"

RUN --mount=type=secret,id=ca,required=false \
    set -eu; \
    if [ -s /run/secrets/ca ]; then export SSL_CERT_FILE=/run/secrets/ca; fi; \
    apk upgrade --no-cache; \
    deps="$(apk info -R .postgresql-rundeps | sed '1d' | grep -v -e '^so:libLLVM' -e '^$')"; \
    apk add --no-cache --virtual .rmfready-rundeps $deps; \
    apk del --no-cache .postgresql-rundeps; \
    rm -rf /usr/local/lib/postgresql/llvmjit.so /usr/local/lib/postgresql/llvmjit_types.bc /usr/local/lib/postgresql/bitcode \
           /usr/local/bin/gosu /sbin/su-exec /usr/local/bin/su-exec; \
    apk del --no-cache apk-tools; \
    if ls /usr/lib/libLLVM* >/dev/null 2>&1; then echo 'LLVM is still there' >&2; exit 1; fi; \
    postgres --version; \
    mkdir -p /var/lib/postgresql/data /run/postgresql; \
    chown -R postgres:postgres /var/lib/postgresql /run/postgresql; chmod 0700 /var/lib/postgresql/data

COPY --chmod=0755 rmfready-db /usr/local/bin/rmfready-db
ENV LANG=C.UTF-8 LC_ALL=C.UTF-8 PGDATA=/var/lib/postgresql/data/pgdata
USER postgres
EXPOSE 5432
VOLUME ["/var/lib/postgresql/data"]
STOPSIGNAL SIGINT
ENTRYPOINT ["/usr/local/bin/rmfready-db"]
CMD ["serve"]
