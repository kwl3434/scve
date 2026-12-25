<p align="center"><img src="docs/brand/logo.svg" alt="scve" width="320"></p>

**English** · [한국어](README.ko.md) · [日本語](README.ja.md) · [繁體中文](README.zh-TW.md)

[![ci](https://github.com/kwl3434/scve/actions/workflows/ci.yml/badge.svg)](https://github.com/kwl3434/scve/actions/workflows/ci.yml) [![Linux distributions](https://github.com/kwl3434/scve/actions/workflows/distros.yml/badge.svg)](https://github.com/kwl3434/scve/actions/workflows/distros.yml)

# scve

scve finds vulnerable packages on Linux servers, ranks how urgent each one is, installs the fix from the repositories your servers already use, and rolls back on its own when a service stops working after the patch. It can also install security updates on Windows Server and deploy fixed images to Kubernetes, and undoes those too when a check fails.

> **Status:** finding vulnerabilities, the manager server, patching with automatic rollback, and staged rollouts are complete and **thoroughly tested**. Every change is tested on 12 Linux releases with 6 real applications (nginx, Apache, OpenSSL, curl, Java, Node.js): patch, manual rollback and automatic rollback after a failed health check. Staged rollouts across several hosts were tested on real Linux hosts. Windows Server updates and Kubernetes deployments are newer and less widely tested. See [how scve is tested](#supported-linux-releases-and-how-scve-is-tested).
>
> **Installing scve on production servers? We can help** with installation, health checks and the first rollouts: [open an issue](https://github.com/kwl3434/scve/issues/new?template=1-install-support.yml).

## Demo

A real run on Ubuntu 24.04 (time compressed): scve finds the vulnerable nginx, patches it, a health check fails after the install, and scve puts the previous versions back on its own.

![scve demo: patch, failed health check, automatic rollback](docs/media/demo-rollback.svg)

The web manager, from enrolling the first server to rolling back a bad patch, recorded on three real Linux test servers (waiting time cut):

![scve manager demo: enrollment, alerts, approval, staged rollout, automatic rollback, emergency stop](docs/media/demo.en.gif)

What the demo shows:

1. **Add the owner team**: with one shared email address.
2. **Enroll a server**: the ready-to-run command is emailed to its owner.
3. **See the vulnerabilities**: of each server and assign its owner team.
4. **Urgent alerts**: when an exploited vulnerability appears, one mail per team lists what to do on each server.
5. **Today's work**: on one screen, with the details of each CVE.
6. **Approve**: nothing is patched before a person approves.
7. **Staged rollout**: one server first, the next one only when it stays healthy.
8. **Automatic rollback**: a failed check brings the old version back and stops the rollout. The failure in the demo was caused on purpose.
9. **Emergency stop**: one button stops new patches on every server.
10. **Policy and audit log**: your own rules, and a record of who did what.

## Install

scve has two release channels (see [Versions and channels](#versions-and-channels)). The commands below install the **stable** channel. For new features first, use `edge` instead of `stable` and `scve-edge.repo` instead of `scve.repo`.

Debian / Ubuntu:

```sh
curl -fsSL https://kwl3434.github.io/scve/scve-archive-keyring.gpg | sudo tee /usr/share/keyrings/scve-archive-keyring.gpg >/dev/null
echo "deb [signed-by=/usr/share/keyrings/scve-archive-keyring.gpg] https://kwl3434.github.io/scve/apt stable main" | sudo tee /etc/apt/sources.list.d/scve.list
sudo apt update && sudo apt install scve
```

RHEL / Rocky Linux / AlmaLinux:

```sh
sudo curl -fsSL -o /etc/yum.repos.d/scve.repo https://kwl3434.github.io/scve/scve.repo
sudo dnf install scve
```

The package installs `/usr/bin/scve` and the systemd units `scve-agent.service` and `scve-server.service` (not enabled until you enroll the agent or create the first admin). Companies can copy the `.deb`/`.rpm` into their own internal repository and let scve update itself like any other package.

## Versions and channels

[![stable](https://img.shields.io/endpoint?url=https%3A%2F%2Fkwl3434.github.io%2Fscve%2Fbadges%2Fstable.json)](https://github.com/kwl3434/scve/releases/latest) [![edge](https://img.shields.io/endpoint?url=https%3A%2F%2Fkwl3434.github.io%2Fscve%2Fbadges%2Fedge.json)](https://github.com/kwl3434/scve/releases)

| Channel | Version tags | What it gets | apt | dnf |
|---|---|---|---|---|
| **stable** | `vX.Y.Z` (e.g. `v1.0.0`) | Official releases. Within a stable line only fixes are added, as patch versions (`v1.0.1`). | `stable` | `scve.repo` |
| **edge** | `vX.Y.Z-beta.N`, `vX.Y.Z-rc.N` (earlier `-alpha.N`) | New features as soon as they are ready. They may still change before they reach stable. | `edge` | `scve-edge.repo` |

Version numbers follow [Semantic Versioning](https://semver.org/): MAJOR for incompatible changes, MINOR for new features, PATCH for fixes. Before 1.0.0 a minor version may still change behavior; the release notes say so. On the [Releases](https://github.com/kwl3434/scve/releases) page, stable versions are marked *Latest* and edge versions *Pre-release*. The badges above always show the newest version of each channel. **Edge is released automatically:** every merge to `main` that changes scve itself (not only documents or tests) publishes the next edge version (`v0.4.0-beta.1`, `v0.4.0-beta.2`, …) with its packages, but only after every test of that commit has passed. Stable versions are released by hand. The apt and dnf repositories keep the newest 10 stable and 5 edge versions; all versions stay on the Releases page.

## Download

Binaries for Linux (amd64, arm64) and Windows (amd64) are on the [Releases](https://github.com/kwl3434/scve/releases) page, with `SHA256SUMS`.

## What it does

- **Find** — reads the installed packages (dpkg, rpm, or a CycloneDX SBOM) and matches them against OSV vulnerability data. With `--libraries` it also finds the Python, Node.js, Go and Java libraries that applications brought along (finding only). With `--containers` it also reads the running containers of the host (Docker, Podman, containerd, CRI-O; finding only).
- **Rank** — marks each finding *urgent*, *high* or *normal* with a due date, using CISA KEV (exploited in the wild) and FIRST EPSS (exploit probability).
- **Patch** — installs fixed versions with apt or dnf/yum. Internal repositories come first; official repositories are used only when the server can reach them and you allow it. It picks the smallest version that fixes the findings. When the repositories cannot reach every fix, it installs the highest fix they can reach and lists the rest as needing an import into your repository.
- **Roll back** — checks your services before and after the patch (systemd state, ports, HTTP, your own commands) and restores the previous versions when a check fails. Database and other stateful hosts are never rolled back automatically; they are flagged for a person.
- **Manage** — a web manager for the security team (English, Korean, Japanese, Traditional Chinese) and an agent on each server. The server can never make a host run arbitrary commands. From v0.9.0 it runs as its own user instead of root, one command [backs it up or restores it](docs/manual/en/README.md#back-up-and-restore-the-manager), and users change their own password and can turn on [two-factor sign-in](docs/manual/en/README.md#two-factor-sign-in) with an authenticator app.
- **Roll out in stages** — define patch policies per priority and host group, review and approve plans (or schedule a start time), roll out signed jobs in rings (canary → 10% → 50% → all) inside maintenance windows, halt automatically with rollback and a hold on any failure, and stop all new jobs with an emergency stop. Patching is opt-in per host.
- **Windows Server** — finds missing security updates on Windows Server 2016 to 2025. After a person approves, it installs the cumulative update and restarts; when a health check fails, it removes the update again. Windows cannot remove every update, so take a snapshot or backup first.
- **Kubernetes** — deploys a fixed image to a Deployment, StatefulSet or DaemonSet, watches it, and puts the previous image back when it does not stay healthy: with `scve k8s redeploy`, or from the web manager (from v0.8.0). The manager never gets access to the cluster; one enrolled Linux host runs `kubectl` for it, and only after deployments were allowed on that host. From v0.9.0 that host accepts images only from the repository the container already uses, or from places you allow.
- **Air-gapped networks** — vulnerability data can be imported from a file instead of downloaded.

## Supported Linux releases and how scve is tested

Supported: Debian 12 and 13; Ubuntu 22.04, 24.04 and 26.04; RHEL, AlmaLinux and Rocky Linux 8, 9 and 10 (amd64 and arm64 binaries; tests run on amd64). Other distributions, such as Fedora and Oracle Linux, are refused with a clear message by `scve doctor` and `scve scan`.

Windows Server 2016, 2019, 2022, 23H2 and 2025 (amd64): operating system updates only, not applications, .NET or SQL Server.

### Automatic tests on every change

Every pull request and every change to `main` runs:

- **Unit tests** (`go vet`, `go test`) and the web manager tests, plus a build for Linux arm64.
- **Packages:** the `.deb` is built, installed and removed on a GitHub Actions runner, and a running manager and agent are upgraded without a restart. The manager is then backed up, deleted and restored.
- **Libraries and containers:** old Python, Node.js, Go and Java libraries, and old public images in Docker and Podman, must be found.
- **Windows Server 2022 and 2025:** missing updates are found on GitHub Actions runners, also through a manager and the agent as a service. No update is installed in this test.
- **Kubernetes:** in a real cluster (kind), good images are deployed and undone, and bad ones must go back on their own. The same runs through a real manager and agent for a Deployment, also with the agent killed in the middle.
- **Real distributions in containers:** each release below boots systemd in a privileged Docker container on a fresh GitHub Actions runner (Ubuntu, amd64). Six applications are installed at the **oldest version the release's repositories offer**: nginx, Apache (`apache2`/`httpd`), OpenSSL, curl, Java (OpenJDK 17 on Debian 12, 21 elsewhere) and Node.js (the newest module stream on RHEL-family 8 and 9, nodejs:26). Then `scve doctor`, `scve db update` (real OSV data for the release) and `scve scan` run, and for each application: `scve fix --plan`, `scve fix` with health checks (the service and its web page for nginx and Apache, a command for the others), a manual `scve rollback --last`, and an **automatic rollback** forced by a health check that fails after the install. Both rollbacks must restore the old version and a working application.

Latest results, updated automatically after every change to `main` and once a week (repositories change even when scve does not). Hover a cell for versions, or open the [table with versions](https://github.com/kwl3434/scve/blob/test-results/distros/results.md) and the [test runs](https://github.com/kwl3434/scve/actions/workflows/distros.yml?query=branch%3Amain):

[![Latest distribution test results](https://raw.githubusercontent.com/kwl3434/scve/test-results/distros/results.svg)](https://github.com/kwl3434/scve/blob/test-results/distros/results.md)

✓ planned, patched, rolled back by hand and rolled back automatically · – the repositories offer only one version, nothing to patch · ○ newer versions exist, but the OSV data has no advisory for the installed version, so scve correctly has nothing to fix · ✗ failed.

These tests have already found and fixed real bugs: module streams on AlmaLinux 8 (nginx:1.14 vs 1.22) and RHEL-family Node.js (nodejs:26), and a dnf rollback that pulled in a new weak dependency (openssl-pkcs11 on 8). Details: [distribution tests](test/distros/README.md).

Once a week, and when dependencies change, everything scve is built from and built with is checked for known vulnerabilities (`govulncheck`, `npm audit`).

### Tests on real hosts

On WSL 2 Linux hosts (Windows 11):

- Ubuntu 24.04 and AlmaLinux 9: nginx patch, manual rollback, and automatic rollback after a failed health check.
- Staged rollout through the manager on 3 hosts (2 × Ubuntu 24.04, 1 × AlmaLinux 9): canary ring, then the next ring, several hosts in parallel; a failed health check rolled the host back, halted the rollout and placed a hold.
- Rocky Linux 9.8 whose repositories lack most nginx fixes: scve patched to the highest fix available and reported the rest as needing an import, then rolled back by hand and automatically.
- Installing scve itself from the signed apt and dnf repositories on Ubuntu and AlmaLinux.

On a virtual Windows Server 2022 (Server Core, Hyper-V), through the manager:

- A cumulative update was approved, installed and confirmed after the restart.
- A test service that failed after the restart made scve remove the update, restart again and halt the rollout. The previous build and the service were back.

Not tested yet: a subscribed RHEL host, arm64 hosts, installing and removing updates with a restart on Windows Server versions other than 2022, WSUS, managed Kubernetes clusters (such as EKS, AKS and GKE) and CRI-O. SUSE is planned.

## Build

Requires Go (version in `go.mod`). The web manager is already built into the binary.

```sh
go build -o scve ./cmd/scve
```

To rebuild the web manager: `cd web && npm ci && npm run build`.

## Quick start

```sh
# 1. Download vulnerability data (or: scve db import FILE on an offline host)
scve db update

# 2. Check this server
scve doctor
scve scan

# 3. See what a patch would change (changes nothing)
sudo scve fix --plan

# 4. Patch, with automatic rollback if a service check fails
sudo scve fix

# Undo the last patch, or list past patches
sudo scve rollback --last
scve tx list
```

Manager and agents:

```sh
scve serve init-admin
scve serve --listen :8443
sudo scve agent enroll --server https://manager:8443 --token TOKEN --allow-patch
# Or enable or disable patching later on an enrolled host:
# sudo scve agent allow-patch on
sudo scve agent run
```

Back up the manager while it runs (from v0.9.0; keep the file secret, it contains the key that signs jobs):

```sh
sudo scve serve backup /root/scve-backup.tar.gz --data /var/lib/scve-server
```

Deploy a fixed image to Kubernetes, on any computer where `kubectl` works:

```sh
scve k8s redeploy deployment/web -n shop --container app --image registry.corp/web:1.4.2 --plan
scve k8s redeploy deployment/web -n shop --container app --image registry.corp/web:1.4.2
scve k8s undo ID
```

Or let the manager do it through one enrolled Linux host per cluster (from v0.8.0):

```sh
sudo scve agent kubernetes --kubeconfig /etc/scve/kubeconfig --context prod
sudo scve agent allow-deploy on
```

Run `scve` with no arguments for every option. Add `--lang ko`, `--lang ja` or `--lang zh-TW` for Korean, Japanese or Traditional Chinese output.

### Exit codes of `scve fix`

| Code | Meaning |
|---|---|
| 0 | Patched and all checks passed |
| 2 | Nothing to do |
| 3 | Refused before changing anything |
| 4 | A check failed and the previous versions were restored |
| 5 | Rollback failed or a person must look at the host |
| 1 | Other error |

## Documents

- [User manual](docs/manual/en/README.md): install, vulnerability data, scanning, patching and rollback, Kubernetes, manager and agents, passwords, two-factor sign-in and backup, staged rollouts, Windows Server, troubleshooting.

## License

[PolyForm Internal Use License 1.0.0](LICENSE). Companies may use and modify scve for their own internal operations at no cost. Selling scve, offering it as a service to others, or including it in another product requires a separate commercial license — please contact the author through GitHub.
