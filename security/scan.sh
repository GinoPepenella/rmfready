#!/bin/bash
# Makes the reports in this folder from the finished images and the source of this version. Run it after ./deploy.sh build.
#
#   security/scan.sh
#
# Needs podman (or docker), Python 3, Trivy, Semgrep and Bandit on the machine of the person who scans, and internet access
# (for Trivy's database, Semgrep's rules and the addresses in the SBOM). None of these is in an image or needed to run
# RMF Ready. README.md says what each report is and what was made of every finding.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"; HERE="$PWD"; ROOT="$(cd .. && pwd)"
VERSION="$(cat ../VERSION)"
ENGINE=docker; command -v podman >/dev/null && ENGINE=podman
[ "$(id -u)" = 0 ] || ENGINE="sudo $ENGINE"
for tool in python3 trivy semgrep bandit; do command -v "$tool" >/dev/null || { echo "$tool is not installed here" >&2; exit 1; }; done
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
say() { printf '%s\n' "$*"; }
DAY="$(date -u +%F)"

say "Packages: packages.csv and sbom.cdx.json"
ENGINE="$ENGINE" python3 -I sbom.py "$VERSION"

say "Known vulnerabilities and secrets in the images"
for one in app db nginx; do $ENGINE save --format docker-archive "localhost/rmfready-$one:$VERSION" > "$WORK/$one.tar"; done
trivy image --download-db-only --quiet
{ say "Trivy $(trivy --version 2>/dev/null | awk '/^Version/{print $2; exit}'), on the finished images of RMF Ready $VERSION. $DAY"
  say "Vulnerability database: $(trivy --version 2>/dev/null | awk '/UpdatedAt/{print $2; exit}')"
  for one in app db nginx; do
      say ""; say "== rmfready-$one:$VERSION"
      (cd "$WORK" && trivy image --quiet --skip-db-update --scanners vuln,secret --input "$one.tar" --format template --template "@$HERE/count.tpl")
  done
} > scan-images.txt

say "Known vulnerabilities in the Python packages"
{ say "Trivy, on requirements.txt of RMF Ready $VERSION (every package, with its hash). $DAY"; say ""
  trivy fs --quiet --skip-db-update --scanners vuln --format template --template "@count.tpl" ../requirements.txt
} > scan-packages.txt

say "Secrets in the source"
mkdir "$WORK/source"; git -C .. archive HEAD | tar xf - -C "$WORK/source"
{ say "Trivy, secret rules, on every file of the source of RMF Ready $VERSION, its tests and sample data included. $DAY"; say ""
  trivy fs --quiet --scanners secret --format template --template "@count.tpl" "$WORK/source"
} > scan-secrets.txt

say "The code"
{ say "Static analysis of the source of RMF Ready $VERSION without its tests and sample data. $DAY"
  say "README.md says what was made of each finding."
  say ""; say "== Bandit $(bandit --version 2>/dev/null | awk 'NR==1{print $2}'), every severity"
  (cd "$WORK/source" && bandit -q -r app -x app/tests -f custom --msg-template "{severity:<6} {confidence:<6} {test_id} {relpath}:{line} {msg}" 2>/dev/null) | sort || true
  say ""; say "== Semgrep $(semgrep --version 2>/dev/null | tail -n 1): p/python p/django p/security-audit p/secrets p/dockerfile"
  (cd "$WORK/source" && semgrep scan --metrics off --disable-version-check --quiet --timeout 300 --config p/python --config p/django \
        --config p/security-audit --config p/secrets --config p/dockerfile --exclude app/tests --exclude app/static/vendor --exclude demo \
        --json -o "$WORK/semgrep.json" app build deploy.sh docker-compose.yml) || true
  python3 -I -c '
import json, sys
found = json.load(open(sys.argv[1]))
for hit in sorted(found["results"], key=lambda h: (h["path"], h["start"]["line"])):
    print("%-7s %s %s:%s" % (hit["extra"]["severity"], hit["check_id"].split(".")[-1], hit["path"], hit["start"]["line"]))
print("%d findings; %d files or rules it could not finish" % (len(found["results"]), len(found["errors"])))
for error in found["errors"]:
    print("  not finished: %s %s" % (error.get("path") or "", error.get("type")))
' "$WORK/semgrep.json"
} > scan-code.txt
say "Done: $HERE"
