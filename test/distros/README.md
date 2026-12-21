# Distribution tests

`.github/workflows/distros.yml` builds static Linux/amd64 binaries once. Each
matrix job boots systemd in a privileged container on a disposable runner.
It runs the internal Go tests from their package directories, then runs
`e2e.sh` as root. Port 80 stays inside the container.

Supported images test several applications on the same host: nginx,
apache (`apache2` or `httpd`, moved to port 8080), openssl, curl, Java
(the newest OpenJDK LTS the release offers, as `*-jre-headless`/`*-headless`)
and Node.js (`nodejs`; on RHEL-family 8 and 9 the newest module stream is
enabled first, because the default streams offer one version).
`app.sh install` puts each one at the oldest version the repositories offer,
together with the other installed packages of the same source (`libssl3`
with `openssl`, `apache2-bin` with `apache2`). Then doctor runs, the
detected release's vulnerability data is downloaded once, and doctor and scan
run again.

`app.sh patch` then works through the apps one by one with health checks that
fit each app: the service and its page for nginx and apache, a command for the
others (`openssl dgst`, `curl file://`, `java -version`, `node -e`). It requires a plan,
an upgrade to a newer offered version, a manual rollback and an automatic
rollback after a failed command check. Both rollbacks must exit 4 and restore
a working app. An app is skipped when the repositories offer zero or one
version; when newer versions fix nothing scve knows about, the plan exits 2
and the summary says "nothing to fix". One failing app does not stop the
others, but fails the job. `SCVE_APPS="nginx curl"` limits a run to some apps.
Unsupported images must reject the OS cleanly in doctor and scan.

Add a row under `jobs.distro.strategy.matrix.include` with a unique `name`,
an `image` and `expect: supported` or `expect: unsupported`. Extend the
Dockerfile if the image needs different boot packages. Missing tags fail
the job. See the job summary for results and the failure artifact for logs.
