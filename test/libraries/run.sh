#!/usr/bin/env bash
# Installs old Python, Node.js and Java libraries next to those of the
# operating system and checks what scve scan --libraries reports.
# Usage: run.sh SCVE-BINARY   (needs python3 with venv, npm, curl and network)
set -euo pipefail
scve=$1; work=$(mktemp -d /opt/scve-libraries.XXXX); trap 'rm -rf "$work"' EXIT
python3 -m venv "$work/py"
"$work/py/bin/pip" -q install 'jinja2==3.0.3' 'urllib3==1.26.5'
mkdir "$work/node" && (cd "$work/node" && npm init -y >/dev/null && npm install --silent --no-audit --no-fund lodash@4.17.15)
mkdir "$work/java"
curl -fsSL -o "$work/java/log4j-core-2.14.1.jar" https://repo1.maven.org/maven2/org/apache/logging/log4j/log4j-core/2.14.1/log4j-core-2.14.1.jar
(cd "$work/java" && python3 -m zipfile -c app.war log4j-core-2.14.1.jar && rm log4j-core-2.14.1.jar)
install -m 0755 "$scve" "$work/a-go-program"

"$scve" db update --data "$work/db" --libraries
start=$(date +%s)
"$scve" scan --data "$work/db" --libraries --json --out "$work/report.json"
echo "scan took $(( $(date +%s) - start )) s"
"$scve" scan --data "$work/db" --libraries | tail -n 8
python3 - "$work" <<'PY'
import collections, json, os, sys
work = sys.argv[1]
report = json.load(open(work + "/report.json"))
found = report["library_findings"]
print(report["notes"], collections.Counter(f["ecosystem"] for f in found))
def has(eco, package, cve, where, **more):
    hits = [f for f in found if (f["ecosystem"], f["package"], f["id"]) == (eco, package, cve) and f["location"].startswith(work + where)]
    assert len(hits) == 1, (package, cve, hits)
    for k, v in more.items():
        assert hits[0][k] == v, (package, k, hits[0])
has("PyPI", "jinja2", "CVE-2024-22195", "/py/", fix="needs-rebuild")
has("PyPI", "urllib3", "CVE-2023-43804", "/py/", fix="needs-rebuild")
has("npm", "lodash", "CVE-2021-23337", "/node", fix="needs-rebuild")
has("Maven", "org.apache.logging.log4j:log4j-core", "CVE-2021-44228", "/java/app.war", fix="needs-rebuild", kev=True, priority="urgent")
for where, n in sorted(collections.Counter(f["location"] for f in found if f["ecosystem"] == "Go").items()):
    print("Go", n, where)
owned = [f for f in found if f["location"] == "/usr/lib/python3/dist-packages"]
assert not owned, owned[:3]
print("ok")
PY
# Every Go program outside the packages of the operating system must be known.
python3 - "$work/report.json" <<'PY'
import json, os, subprocess, sys
notes = json.load(open(sys.argv[1]))
known = {f["location"] for f in notes["library_findings"]}
skip = ("/proc", "/sys", "/dev", "/run", "/snap", "/mnt", "/var/lib/docker", "/var/lib/containerd", "/var/lib/containers")
for top, dirs, files in os.walk("/"):
    dirs[:] = [d for d in dirs if os.path.join(top, d) not in skip and d not in (".cache", ".git", ".m2", ".npm", ".gradle") and not os.path.join(top, d).endswith("go/pkg/mod")]
    for name in files:
        ext = os.path.splitext(name)[1]
        p = os.path.join(top, name)
        if not ext or os.path.islink(p) or p in known:
            continue
        try:
            st = os.stat(p)
            if st.st_size < 256 << 10:
                continue
            with open(p, "rb") as f:
                if f.read(4) != b"\x7fELF" or b".go.buildinfo" not in f.read():
                    continue
        except OSError:
            continue
        print("GO WITH EXTENSION", oct(st.st_mode), p)
PY
