#!/usr/bin/env bash
# Redeploys workloads in a throwaway kind cluster, with good and bad images,
# and reads the containers of its node. Usage: run.sh SCVE-BINARY
# (needs docker, kind and kubectl; creates and deletes the cluster scve-test)
set -euo pipefail
scve=$1; work=$(mktemp -d); export KUBECONFIG=$work/kubeconfig XDG_CONFIG_HOME=$work/config
trap 'kind delete cluster --name scve-test >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
kind create cluster --name scve-test --wait 180s
kubectl version | tail -n 1
kubectl create namespace shop
pod() { # NAME IMAGE POLICY
  cat <<YAML
      containers:
      - {name: app, image: "$2", imagePullPolicy: $3, readinessProbe: {httpGet: {path: /, port: 80}, periodSeconds: 2}}
      - {name: side, image: "busybox:1.36.0", command: [sleep, "86400"]}
YAML
}
workload() { # KIND NAME POLICY EXTRA
  cat <<YAML
apiVersion: apps/v1
kind: $1
metadata: {name: $2, namespace: shop}
spec:
$4
  selector: {matchLabels: {app: $2}}
  template:
    metadata: {labels: {app: $2}}
    spec:
      terminationGracePeriodSeconds: 1
$(pod "$2" nginx:1.25.0-alpine "$3")
---
YAML
}
{ workload Deployment web IfNotPresent "  replicas: 2"
  workload Deployment moving Always "  replicas: 1"
  workload StatefulSet db IfNotPresent "  replicas: 2
  serviceName: db"
  workload DaemonSet node IfNotPresent ""; } | kubectl apply -f -
for w in deploy/web deploy/moving sts/db ds/node; do kubectl -n shop rollout status "$w" --timeout=300s; done
kubectl -n shop create deployment managed --image=nginx:1.25.0-alpine
kubectl -n shop annotate deployment managed argocd.argoproj.io/tracking-id=x

image() { kubectl -n shop get "$1" -o jsonpath='{.spec.template.spec.containers[0].image}'; }
ready() { kubectl -n shop rollout status "$1" --timeout=120s >/dev/null; }
# try CODE WORKLOAD EXPECTED-IMAGE ARGUMENTS...
try() {
  local want=$1 w=$2 img=$3 rc=0; shift 3
  echo "--- $w $*"
  "$scve" k8s redeploy "$w" -n shop --container app --soak 15s --timeout 90s --yes "$@" || rc=$?
  [[ $rc == "$want" ]] || { echo "exit code $rc, want $want"; exit 1; }
  [[ $(image "$w") == "$img" ]] || { echo "image $(image "$w"), want $img"; exit 1; }
  ready "$w"
}
old=nginx:1.25.0-alpine new=nginx:1.27.0-alpine
"$scve" k8s redeploy deploy/web -n shop --container app --image $new --plan
[[ $(image deploy/web) == "$old" ]]
try 0 deploy/web $new --image $new
id=$("$scve" k8s list | head -n 1 | cut -d' ' -f1)
"$scve" k8s undo "$id" --yes
[[ $(image deploy/web) == "$old" ]]; ready deploy/web
try 4 deploy/web $old --image nginx:no-such-tag           # cannot be pulled
try 4 deploy/web $old --image busybox:1.36.0              # ends at once
try 4 deploy/web $old --image registry.k8s.io/pause:3.9   # runs, never ready
try 3 deploy/web $old --image $old
try 0 sts/db $new --image $new
try 4 sts/db $new --image nginx:no-such-tag
try 0 ds/node $new --image $new
try 0 deploy/moving $old
rc=0; "$scve" k8s redeploy deploy/managed -n shop --image $new --yes || rc=$?; [[ $rc == 3 ]]
"$scve" k8s list

echo "--- containers of the node"
docker cp "$scve" scve-test-control-plane:/usr/local/bin/scve-test
docker exec scve-test-control-plane scve-test scan --containers --json --data /tmp/none > "$work/scan.json" 2> "$work/scan.err" || cat "$work/scan.err"
docker exec scve-test-control-plane scve-test db update --containers --data /tmp/scve
docker exec scve-test-control-plane scve-test scan --containers --json --data /tmp/scve > "$work/scan.json"
kubectl get pods -A -o json > "$work/pods.json"
python3 - "$work" <<'PY'
import json, sys
work = sys.argv[1]
groups = json.load(open(work + "/scan.json"))["containers"]
seen = {}
for g in groups:
    c = g["containers"][0]
    print(len(g["containers"]), c.get("image"), g.get("os"), g["packages"], len(g["findings"]), g["notes"])
    for c in g["containers"]:
        if c.get("pod") and c.get("name"):
            seen[(c["pod"], c["name"])] = c.get("image", "")
want = {(p["metadata"]["namespace"] + "/" + p["metadata"]["name"], c["name"]): c["image"]
        for p in json.load(open(work + "/pods.json"))["items"] if p["status"]["phase"] == "Running" for c in p["spec"]["containers"]}
missing = {k: v for k, v in want.items() if k not in seen}
assert want and not missing, missing
for k, v in want.items():
    name = v.split("@")[0]
    assert name.split(":")[0].split("/")[-1] in seen[k], (k, v, seen[k])
nginx = [g for g in groups if "nginx" in g["containers"][0].get("image", "")]
assert nginx and all(g["packages"] > 20 and g["findings"] for g in nginx)
print(len(want), "containers of pods found with their names: ok")
PY
echo "KUBERNETES TEST PASSED"
