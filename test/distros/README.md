# Distribution tests

`.github/workflows/distros.yml` builds static Linux/amd64 binaries once. Each
matrix job boots systemd in a privileged container on a disposable runner.
It runs the internal Go tests from their package directories, then runs
`e2e.sh` as root. Port 80 stays inside the container.

Supported images install the oldest available nginx, run doctor, download
the detected release's vulnerability data once, repeat doctor and scan.
With multiple nginx versions, the test requires a plan, an upgrade to the
newest version, manual rollback and automatic rollback after a failed
command check. Both rollbacks must exit 4 and restore a working nginx.
Patching is skipped only if the repositories offer zero or one version.
Unsupported images must reject the OS cleanly in doctor and scan.

Add a row under `jobs.distro.strategy.matrix.include` with a unique `name`,
an `image` and `expect: supported` or `expect: unsupported`. Extend the
Dockerfile if the image needs different boot packages. Missing tags fail
the job. See the job summary for results and the failure artifact for logs.
