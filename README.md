<p align="center"><img src="docs/brand/logo.svg" alt="scve" width="320"></p>

**English** · [한국어](README.ko.md) · [日本語](README.ja.md)

[![ci](https://github.com/kwl3434/scve/actions/workflows/ci.yml/badge.svg)](https://github.com/kwl3434/scve/actions/workflows/ci.yml) [![Linux distributions](https://github.com/kwl3434/scve/actions/workflows/distros.yml/badge.svg)](https://github.com/kwl3434/scve/actions/workflows/distros.yml)

# scve

scve finds vulnerable packages on Linux servers, ranks how urgent each one is, installs the fix from the repositories your servers already use, and rolls back on its own when a service stops working after the patch.

> **Status: early development.** Finding vulnerabilities, the manager server, single-server patching with rollback, and staged rollouts work. Patching and both kinds of rollback are tested automatically on every change in containers of the supported releases below, and were tried on real Ubuntu 24.04 and AlmaLinux 9 test servers, including a staged rollout across three servers. scve has **not yet been used on production servers**. Do not use scve on production systems yet.

## Demo

A real run on Ubuntu 24.04 (time compressed): scve finds the vulnerable nginx, patches it, a health check fails after the install, and scve puts the previous versions back on its own.

![scve demo: patch, failed health check, automatic rollback](docs/media/demo-rollback.svg)

The web manager for the security team, with the data of a real 3-server test run. Light theme: today's work, the approvals queue, a staged rollout finished through two rings, one host's step-by-step timeline, rollbacks and the patch policy.

![scve manager, light theme](docs/media/manager-light.gif)

Dark theme: turning on the emergency stop (a banner appears on every page), a rollout halted by a failed health check and rolled back, the rollbacks list, a host's patch settings and holds, and lifting the emergency stop.

![scve manager, dark theme](docs/media/manager-dark.gif)

## Install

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

## Download

Binaries for Linux (amd64, arm64) and Windows (amd64) are on the [Releases](https://github.com/kwl3434/scve/releases) page, with `SHA256SUMS`.

## What it does

- **Find** — reads the installed packages (dpkg, rpm, or a CycloneDX SBOM) and matches them against OSV vulnerability data.
- **Rank** — marks each finding *urgent*, *high* or *normal* with a due date, using CISA KEV (exploited in the wild) and FIRST EPSS (exploit probability).
- **Patch** — installs fixed versions with apt or dnf/yum. Internal repositories come first; official repositories are used only when the server can reach them and you allow it. It picks the smallest version that fixes the findings. When the repositories cannot reach every fix, it installs the highest fix they can reach and lists the rest as needing an import into your repository.
- **Roll back** — checks your services before and after the patch (systemd state, ports, HTTP, your own commands) and restores the previous versions when a check fails. Database and other stateful hosts are never rolled back automatically; they are flagged for a person.
- **Manage** — a web manager for the security team (English, Korean, Japanese) and an agent on each server. The server can never make a host run arbitrary commands.
- **Roll out in stages** — define patch policies per priority and host group, review and approve plans (or schedule a start time), roll out signed jobs in rings (canary → 10% → 50% → all) inside maintenance windows, halt automatically with rollback and a hold on any failure, and stop all new jobs with an emergency stop. Patching is opt-in per host.
- **Air-gapped networks** — vulnerability data can be imported from a file instead of downloaded.

## Supported Linux releases

Every change is tested in containers with systemd on these releases: doctor, vulnerability data, scan, and — when the repositories offer more than one nginx version — a patch, a manual rollback and an automatic rollback after a failed health check.

| Distribution | Releases | Tested in containers |
|---|---|---|
| Debian | 12, 13 | patch and both rollbacks |
| Ubuntu | 22.04, 24.04, 26.04 | patch and both rollbacks |
| AlmaLinux | 8, 9, 10 | patch and both rollbacks |
| Rocky Linux | 8, 9, 10 | 9, 10: patch and both rollbacks · 8: scan only (one nginx version offered) |
| RHEL | 8, 9, 10 | UBI 9 image: scan only (one nginx version offered); not yet tried on a subscribed RHEL host |

Other distributions, such as Fedora and Oracle Linux, are refused with a clear message by `scve doctor` and `scve scan`. Details: [distribution tests](test/distros/README.md).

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

Run `scve` with no arguments for every option. Add `--lang ko` or `--lang ja` for Korean or Japanese output.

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

- [User manual](docs/manual/en/README.md): install, vulnerability data, scanning, patching and rollback, manager and agents, staged rollouts, troubleshooting.

## License

[PolyForm Internal Use License 1.0.0](LICENSE). Companies may use and modify scve for their own internal operations at no cost. Selling scve, offering it as a service to others, or including it in another product requires a separate commercial license — please contact the author through GitHub.
