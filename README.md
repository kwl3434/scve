<p align="center"><img src="docs/brand/logo.svg" alt="scve" width="320"></p>

**English** · [한국어](README.ko.md) · [日本語](README.ja.md)

# scve

scve finds vulnerable packages on Linux servers, ranks how urgent each one is, installs the fix from the repositories your servers already use, and rolls back on its own when a service stops working after the patch.

> **Status: early development.** Finding vulnerabilities (M1) and the manager server (M2) work. Automatic patching with rollback (M3a) works on Ubuntu 24.04 and AlmaLinux 9 test machines but has **not yet been used on production servers**. Do not use it on production systems yet.

## Demo

A real run on Ubuntu 24.04 (time compressed): scve finds the vulnerable nginx, patches it, a health check fails after the install, and scve puts the previous versions back on its own.

![scve demo: patch, failed health check, automatic rollback](docs/media/demo-rollback.svg)

The web manager for the security team, with sample data from 8 test hosts. Light theme: today's work, risk, CVEs, upgrades, assets and repositories.

![scve manager, light theme](docs/media/manager-light.gif)

Dark theme: filtering the urgent queue, searching hosts, a host's details, exceptions, the audit log and switching the language to Korean.

![scve manager, dark theme](docs/media/manager-dark.gif)

## Download

Binaries for Linux (amd64, arm64) and Windows (amd64) are on the [Releases](https://github.com/kwl3434/scve/releases) page, with `SHA256SUMS`.

## What it does

- **Find** — reads the installed packages (dpkg, rpm, or a CycloneDX SBOM) and matches them against OSV vulnerability data.
- **Rank** — marks each finding *urgent*, *high* or *normal* with a due date, using CISA KEV (exploited in the wild) and FIRST EPSS (exploit probability).
- **Patch** — installs fixed versions with apt or dnf/yum. Internal repositories come first; official repositories are used only when the server can reach them and you allow it.
- **Roll back** — checks your services before and after the patch (systemd state, ports, HTTP, your own commands) and restores the previous versions when a check fails. Database and other stateful hosts are never rolled back automatically; they are flagged for a person.
- **Manage** — a web manager for the security team (English, Korean, Japanese) and an agent on each server. The server can never make a host run arbitrary commands.
- **Air-gapped networks** — vulnerability data can be imported from a file instead of downloaded.

Supported: Debian, Ubuntu, RHEL, Rocky Linux, AlmaLinux.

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
scve agent enroll --server https://manager:8443 --token TOKEN
scve agent run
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

- [User manual](docs/manual/en/README.md): install, vulnerability data, scanning, patching and rollback, manager and agents, troubleshooting.

## License

[PolyForm Internal Use License 1.0.0](LICENSE). Companies may use and modify scve for their own internal operations at no cost. Selling scve, offering it as a service to others, or including it in another product requires a separate commercial license — please contact the author through GitHub.
