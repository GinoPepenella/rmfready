# RMF Ready: the web application and its worker (one image, two commands).
#
# Built on the Python project's official image for Alpine Linux, with Alpine's latest fixes applied. Nothing is
# compiled: every Python package is a pure-Python wheel from PyPI, checked against the hashes in requirements.txt.
# pip and Alpine's package manager are removed once they have done their work.
#
# Build it from the package folder (deploy.sh build does this):
#   podman build -f build/app/Dockerfile -t localhost/rmfready-app:5.9.0 .
# Behind a proxy that re-signs TLS, lend the build that proxy's authority (it is not kept in the image):
#   ... --secret id=ca,src=/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem
ARG BASE=docker.io/library/python:3.12-alpine
FROM ${BASE}

ARG VERSION=5.9.0
LABEL org.opencontainers.image.title="RMF Ready" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.description="RMF readiness: STIG, scan, POA&M and host evidence against NIST SP 800-53" \
      org.opencontainers.image.base.name="docker.io/library/python:3.12-alpine"

ENV LANG=C.UTF-8 LC_ALL=C.UTF-8 PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PSYCOPG_IMPL=python \
    PATH=/opt/rmfready/venv/bin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    HOME=/var/lib/rmfready/home RMFREADY_DATA_DIR=/var/lib/rmfready RMFREADY_STATIC_ROOT=/opt/rmfready/static

COPY requirements.txt /opt/rmfready/requirements.txt
# libpq: PostgreSQL's client library · openssh-client: host scans of Linux · openssl: seals stored credentials ·
# zstd: reads repository indexes compressed with it · ca-certificates-bundle: the public authorities, kept when apk-tools goes
RUN --mount=type=secret,id=ca,required=false \
    set -eu; \
    if [ -s /run/secrets/ca ]; then export SSL_CERT_FILE=/run/secrets/ca PIP_CERT=/run/secrets/ca; fi; \
    apk upgrade --no-cache; \
    apk add --no-cache ca-certificates-bundle libpq openssh-client-default openssl zstd; \
    /usr/local/bin/python3 -m venv --without-pip /opt/rmfready/venv; \
    /usr/local/bin/pip --python /opt/rmfready/venv/bin/python install --no-cache-dir --no-deps --only-binary=:all: --require-hashes \
        -r /opt/rmfready/requirements.txt; \
    /usr/local/bin/python3 -m pip uninstall -y -q pip; \
    rm -rf /usr/local/lib/python3.12/ensurepip /usr/local/lib/python3.12/idlelib /usr/local/lib/python3.12/test \
           /usr/local/lib/python3.12/tkinter /usr/local/lib/python3.12/turtledemo; \
    apk del --no-cache apk-tools; \
    adduser -D -H -h /var/lib/rmfready/home -s /sbin/nologin -u 10001 -G root rmfready; \
    mkdir -p /var/lib/rmfready /etc/rmfready/ca; chown 10001:0 /var/lib/rmfready; chmod 0770 /var/lib/rmfready

COPY app /opt/rmfready/app
COPY VERSION /opt/rmfready/VERSION
COPY build/app/gunicorn.conf.py /opt/rmfready/gunicorn.conf.py
COPY build/app/sitecustomize.py /opt/rmfready/venv/lib/python3.12/site-packages/sitecustomize.py
COPY --chmod=0755 build/app/entrypoint.sh /usr/local/bin/rmfready-entrypoint
WORKDIR /opt/rmfready/app
RUN set -eu; \
    RMFREADY_SECRET_KEY=build-only RMFREADY_DATA_DIR=/tmp/build RMFREADY_ALLOWED_HOSTS=localhost \
        python manage.py collectstatic --noinput -v 0; \
    test -s /opt/rmfready/static/staticfiles.json; \
    PYTHONDONTWRITEBYTECODE= python -m compileall -q /opt/rmfready/app; \
    rm -rf /tmp/build; \
    python -c "import django, psycopg, gunicorn, whitenoise, ldap3, openpyxl, defusedxml; print('Django', django.__version__, '· libpq', psycopg.pq.version())"

USER 10001
EXPOSE 8000
VOLUME ["/var/lib/rmfready"]
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/rmfready-entrypoint"]
CMD ["web"]
