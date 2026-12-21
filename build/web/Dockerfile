# RMF Ready's TLS entry point: nginx's official image for Alpine Linux (the "slim" one: nginx alone, without curl or
# extra modules), with Alpine's latest fixes applied and OpenSSL's command added to make a self-signed certificate at
# the first start. Alpine's package manager is removed once it has done its work.
#
#   podman build -t localhost/rmfready-nginx:5.9.0 build/web
#   (behind a proxy that re-signs TLS:  --secret id=ca,src=/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem)
ARG BASE=docker.io/library/nginx:stable-alpine-slim
FROM ${BASE}

ARG VERSION=5.9.0
LABEL org.opencontainers.image.title="RMF Ready web server" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.base.name="docker.io/library/nginx:stable-alpine-slim"

RUN --mount=type=secret,id=ca,required=false \
    set -eu; \
    if [ -s /run/secrets/ca ]; then export SSL_CERT_FILE=/run/secrets/ca; fi; \
    apk upgrade --no-cache; \
    apk add --no-cache openssl; \
    apk del --no-cache apk-tools; \
    rm -rf /docker-entrypoint.sh /docker-entrypoint.d /etc/nginx/conf.d /etc/nginx/templates /usr/share/nginx/html; \
    mkdir -p /etc/nginx/tls; chown nginx:nginx /etc/nginx/tls; chmod 0750 /etc/nginx/tls

COPY nginx.conf site.conf.template /etc/nginx/
COPY --chmod=0755 rmfready-web /usr/local/bin/rmfready-web
USER nginx
EXPOSE 8443 8080
VOLUME ["/etc/nginx/tls"]
STOPSIGNAL SIGQUIT
ENTRYPOINT ["/usr/local/bin/rmfready-web"]
CMD ["serve"]
