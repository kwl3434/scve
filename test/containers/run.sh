#!/usr/bin/env bash
# Starts old public images with Docker and Podman and checks that
# scve scan --containers, which only reads from outside, sees the same packages
# as the tools inside. Usage: run.sh SCVE-BINARY   (root, docker, podman)
set -euo pipefail
scve=$1; work=$(mktemp -d /opt/scve-containers.XXXX); names="scve-web1 scve-web2 scve-alpine scve-el8 scve-el9 scve-distroless scve-node"
trap 'docker rm -f $names >/dev/null 2>&1 || true; podman rm -f -t 0 scve-podman >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
mkdir -p "$work/volume/node_modules/in-a-volume"
echo '{"name":"in-a-volume","version":"1.0.0"}' > "$work/volume/node_modules/in-a-volume/package.json"
run() { local name=$1; shift; docker run -d --name "$name" "$@" >/dev/null; }
run scve-web1 -v "$work/volume:/data" nginx:1.25.0
run scve-web2 nginx:1.25.0
run scve-alpine nginx:1.25.0-alpine
run scve-el8 almalinux:8.7 sleep 3600
run scve-el9 almalinux:9.1 sleep 3600
run scve-distroless --entrypoint python3 gcr.io/distroless/python3-debian12 -c 'import time; time.sleep(3600)'
run scve-node node:20.0.0-alpine sleep 3600
podman run -d --name scve-podman docker.io/library/debian:12.0 sleep 3600 >/dev/null
docker ps --format '{{.Names}} {{.Image}} {{.Status}}'

"$scve" db update --data "$work/db" --containers --libraries
ls -la "$work/db/osv"
start=$(date +%s)
"$scve" scan --data "$work/db" --containers --json --out "$work/packages.json"
echo "containers: $(( $(date +%s) - start )) s"
start=$(date +%s)
"$scve" scan --data "$work/db" --containers | sed -n '/^Running containers/,$p' > "$work/table.txt"
head -n 40 "$work/table.txt" | cut -c1-180
{
  echo "scve-web1 $(docker exec scve-web1 dpkg-query -W -f '${db:Status-Abbrev}\n' | grep -c '^ii')"
  echo "scve-podman $(podman exec scve-podman dpkg-query -W -f '${db:Status-Abbrev}\n' | grep -c '^ii')"
  echo "scve-alpine $(docker exec scve-alpine apk info 2>/dev/null | wc -l)"
  echo "scve-node $(docker exec scve-node apk info 2>/dev/null | wc -l)"
  echo "scve-el8 $(docker exec scve-el8 rpm -qa | grep -vc '^gpg-pubkey')"
  echo "scve-el9 $(docker exec scve-el9 rpm -qa | grep -vc '^gpg-pubkey')"
} > "$work/inside.txt"
"$scve" scan --data "$work/db" --containers --libraries --json --out "$work/all.json"
python3 - "$work" <<'PY'
import collections, json, sys
work = sys.argv[1]
groups = json.load(open(work + "/packages.json"))["containers"]
by = {c["name"]: g for g in groups for c in g["containers"] if c.get("name")}
for g in groups:
    print([c.get("name") for c in g["containers"]], g["containers"][0].get("image"), g.get("ecosystem"), g["packages"], collections.Counter(f["priority"] for f in g["findings"]), g["notes"])
for line in open(work + "/inside.txt"):
    name, want = line.split()
    assert by[name]["packages"] == int(want), (name, by[name]["packages"], want)
    assert not by[name]["notes"], (name, by[name]["notes"])
assert by["scve-web1"] is by["scve-web2"], "the same image must be scanned once"
assert by["scve-web1"]["containers"][0]["image"] == "nginx:1.25.0"
for name, eco in {"scve-web1": "Debian:12", "scve-podman": "Debian:12", "scve-alpine": "Alpine:v3.17", "scve-el8": "AlmaLinux:8", "scve-el9": "AlmaLinux:9", "scve-distroless": "Debian:12"}.items():
    assert by[name]["ecosystem"] == eco and by[name]["findings"], (name, by[name]["ecosystem"], len(by[name]["findings"]))
assert by["scve-distroless"]["packages"] > 5
# CVE-2023-0464 is fixed in later openssl packages of each distribution.
assert all(f["fix"] in ("needs-rebuild", "no-fix") for g in groups for f in g["findings"])
groups = json.load(open(work + "/all.json"))["containers"]
by = {c["name"]: g for g in groups for c in g["containers"] if c.get("name")}
node = by["scve-node"]["library_findings"]
print("node:", collections.Counter((f["ecosystem"], f["location"]) for f in node))
assert any(f["ecosystem"] == "npm" and f["location"].startswith("/usr/local/lib") for f in node), "npm itself is in the image"
assert not any("/data" in f["location"] for g in groups for f in g["library_findings"]), "a volume was searched"
print("ok")
PY
docker ps --format '{{.Names}} {{.Status}}'
