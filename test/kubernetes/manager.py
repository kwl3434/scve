#!/usr/bin/env python3
"""Starts deployments from a manager in a throwaway kind cluster.

Usage: manager.py SCVE-BINARY, as root on a disposable Linux machine without
scve (needs docker, kind and kubectl; creates and deletes the cluster
scve-manager and uses /etc/scve and /var/lib/scve). A real manager and a real
agent run here; the agent is the gateway of the cluster."""
import http.cookiejar, json, os, pty, re, secrets, shutil, signal, ssl, subprocess, sys, tempfile, time, urllib.error, urllib.request

scve = os.path.abspath(sys.argv[1])
for p in ("/etc/scve", "/var/lib/scve"):
    if os.path.exists(p):
        sys.exit(p + " exists: this test would delete it")
work = tempfile.mkdtemp()
config, data, url = work + "/kubeconfig", work + "/server", "https://127.0.0.1:18443"
OLD, NEW, SECRET = "nginx:1.25.0-alpine", "nginx:1.27.0-alpine", "do-not-send-this-value"
os.environ["KUBECONFIG"] = config
children = []


def run(*args, ok=True, **kw):
    p = subprocess.run(args, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, **kw)
    if ok and p.returncode:
        raise SystemExit(f"{' '.join(args)}: exit code {p.returncode}\n{p.stdout}")
    return p


def background(name, *args):
    log = open(f"{work}/{name}.log", "a")
    p = subprocess.Popen(args, stdout=log, stderr=log)
    children.append(p)
    return p


def wait(what, check, seconds):
    end = time.time() + seconds
    while time.time() < end:
        v = check()
        if v:
            return v
        time.sleep(1)
    raise SystemExit("timeout: " + what)


jar, csrf = http.cookiejar.CookieJar(), ""
insecure = ssl._create_unverified_context()
web = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), urllib.request.HTTPSHandler(context=insecure))


def api(method, path, body=None):
    r = urllib.request.Request(url + "/api/v1/" + path, method=method, data=None if body is None else json.dumps(body).encode(),
                               headers={"Content-Type": "application/json", "X-CSRF-Token": csrf})
    try:
        with web.open(r, timeout=60) as res:
            return res.status, json.loads(res.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


def image(name):
    return run("kubectl", "-n", "shop", "get", "deploy/" + name, "-o", "jsonpath={.spec.template.spec.containers[0].image}").stdout


def start(name, img, expected=None, status=201, soak="10s", **more):
    body = {"host_id": host, "namespace": "shop", "kind": "deployment", "name": name, "container": "app",
            "expected": expected or image(name), "image": img, "timeout": "90s", "soak": soak, "comment": "", "other_repository": False, **more}
    code, d = api("POST", "deployments", body)
    assert code == status, (code, d)
    return d


def finished(d, state, reason=None):
    def look():
        now = api("GET", f"deployments/{d['id']}")[1]
        return now if now["state"] not in ("sent", "running") else None
    now = wait(f"deployment {d['id']}", look, 400)
    print("   ", now["state"], now["reason"], now["params"], [e["state"] for e in now["events"]], flush=True)
    assert now["state"] == state and (reason is None or now["reason"] == reason), now
    return now


def listed(name, img):
    """The gateway reports again after each deployment."""
    def look():
        for w in api("GET", "clusters")[1][0]["workloads"]:
            if w["name"] == name:
                return w["containers"][0]["image"] == img and not w.get("refusal") and not w["deployment"]
    wait(f"{name} with {img} in the list", look, 400)


def step(text):
    print("---", text, flush=True)


def agent():
    return background("agent", scve, "agent", "run")


try:
    step("cluster")
    run("kind", "create", "cluster", "--name", "scve-manager", "--wait", "180s", "--kubeconfig", config)
    os.chmod(config, 0o600)
    run("kubectl", "create", "namespace", "shop")
    manifests = []
    for name, policy in (("web", "IfNotPresent"), ("moving", "Always")):
        manifests.append({"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": name, "namespace": "shop"}, "spec": {
            "replicas": 2, "selector": {"matchLabels": {"app": name}}, "template": {"metadata": {"labels": {"app": name}}, "spec": {
                "terminationGracePeriodSeconds": 1, "containers": [{"name": "app", "image": OLD, "imagePullPolicy": policy,
                    "env": [{"name": "TOKEN", "value": SECRET}], "readinessProbe": {"httpGet": {"path": "/", "port": 80}, "periodSeconds": 2}}]}}}})
    managed = json.loads(json.dumps(manifests[0]).replace('"web"', '"managed"'))
    managed["metadata"]["annotations"] = {"argocd.argoproj.io/tracking-id": SECRET}
    ordered = json.loads(json.dumps(manifests[0]).replace('"web"', '"ordered"'))
    ordered["kind"], ordered["spec"]["serviceName"] = "StatefulSet", "ordered"
    run("kubectl", "apply", "-f", "-", input=json.dumps({"apiVersion": "v1", "kind": "List", "items": manifests + [managed, ordered]}))
    for name in ("deploy/web", "deploy/moving", "deploy/managed", "sts/ordered"):
        run("kubectl", "-n", "shop", "rollout", "status", name, "--timeout=300s")

    step("manager")
    eco = re.search(r"^OK Operating system · (.+)$", run(scve, "doctor", "--offline", "--lang", "en", ok=False).stdout, re.M).group(1)
    run(scve, "db", "update", "--data", data + "/vulndb", "--ecosystem", eco)
    password = secrets.token_urlsafe(24)
    pid, fd = pty.fork()
    if pid == 0:
        os.execv(scve, [scve, "serve", "init-admin", "--data", data])
    os.read(fd, 1000)
    os.write(fd, b"admin\n")
    time.sleep(1)
    os.write(fd, password.encode() + b"\n")
    try:
        while os.read(fd, 1000):
            pass
    except OSError:
        pass
    assert os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == 0
    background("server", scve, "serve", "--data", data, "--listen", "127.0.0.1:18443")

    def login():
        try:
            return api("POST", "session", {"name": "admin", "password": password})[1]["csrf_token"]
        except (urllib.error.URLError, OSError):
            return None
    csrf = wait("the manager", login, 60)
    token = api("POST", "tokens", {"kind": "enroll"})[1]["token"]
    pin = re.findall(r"[0-9a-f]{64}", open(work + "/server.log").read())[-1]
    run(scve, "agent", "enroll", "--server", url, "--token", token, "--fingerprint", pin)

    step("both switches are local and off")
    assert run(scve, "agent", "allow-deploy", "on", ok=False).returncode != 0
    os.chmod(config, 0o666)
    assert run(scve, "agent", "kubernetes", "--kubeconfig", config, ok=False).returncode != 0
    os.chmod(config, 0o600)
    print(run(scve, "agent", "kubernetes", "--kubeconfig", config).stdout)
    gateway = agent()
    cluster = wait("the workload list", lambda: api("GET", "clusters")[1], 120)[0]
    host = cluster["host_id"]
    assert not cluster["allow_deploy"] and cluster["context"] == "kind-scve-manager", cluster
    found = {w["name"]: w for w in cluster["workloads"] if w["namespace"] == "shop"}
    assert set(found) == {"web", "moving", "managed", "ordered"} and found["web"]["available"] == 2, found
    assert found["managed"]["refusal"] == "kube.reason.gitops", found
    assert start("web", NEW, status=409)["error"] == "deploy_off"
    print(run(scve, "agent", "allow-deploy", "on").stdout)
    gateway.terminate()
    gateway.wait(60)
    gateway = agent()
    wait("the permission", lambda: api("GET", "clusters")[1][0]["allow_deploy"], 120)

    step("refused by the manager")
    assert start("web", OLD, status=409)["error"] == "same_image"
    assert start("web", "", status=409)["error"] == "not_always"
    assert start("web", "busybox:1.36.0", status=409)["error"] == "other_repository"
    assert start("managed", NEW, status=409)["error"] == "workload_refused"

    step("the gateway decides where images may come from")
    other = "mirror.gcr.io/library/nginx:1.27.0-alpine"
    d = finished(start("web", other, other_repository=True), "refused", "deploy.reason.image-source")
    assert d["params"] == ["mirror.gcr.io/library/nginx"] and image("web") == OLD, d
    # The running agent follows at once. A tag that does not exist shows that
    # the image was allowed, without depending on another registry.
    print(run(scve, "agent", "allow-deploy", "on", "--image-from", "mirror.gcr.io/library").stdout)
    finished(start("web", "mirror.gcr.io/library/nginx:no-such-tag", other_repository=True), "rolled-back", "kube.reason.rollout")
    assert image("web") == OLD
    listed("web", OLD)

    step("a good image, then back by a person")
    d = finished(start("web", NEW), "done")
    assert image("web") == NEW and [e["state"] for e in d["events"]][-1] == "done"
    assert d["can_undo"]
    listed("web", NEW)
    code, undo = api("POST", f"deployments/{d['id']}/undo", {"comment": ""})
    assert code == 201, undo
    finished(undo, "rolled-back")
    assert image("web") == OLD and api("GET", f"deployments/{d['id']}")[1]["undone_by"] == undo["id"]
    listed("web", OLD)

    step("bad images go back alone")
    finished(start("web", "nginx:no-such-tag"), "rolled-back", "kube.reason.rollout")
    assert image("web") == OLD
    listed("web", OLD)

    step("a broken StatefulSet is repaired with another image, also when it has to wait")
    # Kubernetes never replaces the stuck pod by itself, whatever the template says.
    def ordered_image():
        return run("kubectl", "-n", "shop", "get", "sts/ordered", "-o", "jsonpath={.spec.template.spec.containers[0].image}").stdout
    run("kubectl", "-n", "shop", "set", "image", "sts/ordered", "app=nginx:no-such-tag")
    first = start("web", NEW, soak="20s")
    finished(first, "done")
    wait("the refusal of the broken workload", lambda: any(w["name"] == "ordered" and w.get("refusal") == "kube.reason.unhealthy"
         for w in api("GET", "clusters")[1][0]["workloads"]), 400)
    broken = {"kind": "statefulset", "expected": "nginx:no-such-tag"}
    assert start("ordered", NEW, status=409, **broken)["error"] == "workload_refused"
    listed("web", NEW)
    first = api("POST", f"deployments/{first['id']}/undo", {"comment": ""})[1]
    second = start("ordered", NEW, repair=True, **broken)
    assert second["ahead"] == 1 and second["repair"], second
    finished(first, "rolled-back")
    d = finished(second, "done")
    assert ordered_image() == NEW and not d["can_undo"] and "kube.note.repair" in d["notes"], d
    pods = json.loads(run("kubectl", "-n", "shop", "get", "pods", "-l", "app=ordered", "-o", "json").stdout)["items"]
    assert [p["spec"]["containers"][0]["image"] for p in pods] == [NEW, NEW], pods
    listed("web", OLD)

    step("the agent is killed while it watches a new image")
    d = start("web", NEW, soak="5m")
    wait("the new image", lambda: image("web") == NEW, 120)
    time.sleep(10)
    gateway.send_signal(signal.SIGKILL)
    gateway.wait()
    assert image("web") == NEW
    gateway = agent()
    finished(d, "rolled-back", "kube.reason.interrupted")
    assert image("web") == OLD
    listed("web", OLD)

    step("somebody else changed the image after the last report")
    other = "nginx:1.26.0-alpine"
    run("kubectl", "-n", "shop", "set", "image", "deploy/web", "app=" + other)
    run("kubectl", "-n", "shop", "rollout", "status", "deploy/web", "--timeout=300s")
    finished(start("web", NEW, expected=OLD), "refused", "deploy.reason.changed")
    assert image("web") == other

    step("the same tag again, back by digest")
    d = finished(start("moving", ""), "done")
    wait("undo", lambda: api("GET", f"deployments/{d['id']}")[1]["can_undo"], 10)
    listed("moving", OLD)
    code, undo = api("POST", f"deployments/{d['id']}/undo", {"comment": ""})
    assert code == 201, undo
    finished(undo, "rolled-back")
    assert "@sha256:" in image("moving"), image("moving")

    step("switched off on the host")
    listed("web", other)
    run(scve, "agent", "allow-deploy", "off")
    code, d = api("POST", "deployments", {"host_id": host, "namespace": "shop", "kind": "deployment", "name": "web", "container": "app",
        "expected": other, "image": NEW, "timeout": "90s", "soak": "10s", "comment": "", "other_repository": False})
    if code == 201:
        d = wait("the refusal", lambda: (lambda n: n if n["state"] not in ("sent", "running") else None)(api("GET", f"deployments/{d['id']}")[1]), 120)
        assert d["state"] in ("refused", "cancelled"), d
    else:
        assert (code, d["error"]) == (409, "deploy_off"), d
    assert image("web") == other
    run(scve, "agent", "kubernetes", "off")
    wait("the cluster to go", lambda: api("GET", "clusters")[1] == [], 400)
    assert len(api("GET", "deployments")[1]) >= 7

    step("no value of the cluster left it")
    seen = 0
    for root, _, files in os.walk(work):
        for f in files:
            b = open(os.path.join(root, f), "rb").read()
            assert SECRET.encode() not in b, os.path.join(root, f)
            seen += 1
    assert seen > 2
    print("KUBERNETES MANAGER TEST PASSED")
except BaseException:
    for name in ("server", "agent"):
        if os.path.exists(f"{work}/{name}.log"):
            print(f"=== {name}", open(f"{work}/{name}.log").read()[-6000:], flush=True)
    raise
finally:
    for p in children:
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(30)
            except subprocess.TimeoutExpired:
                p.kill()
    subprocess.run(["kind", "delete", "cluster", "--name", "scve-manager"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for p in (work, "/etc/scve", "/var/lib/scve"):
        shutil.rmtree(p, ignore_errors=True)
