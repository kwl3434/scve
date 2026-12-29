**English** · [한국어](../ko/README.md) · [日本語](../ja/README.md) · [繁體中文](../zh-TW/README.md)

# scve User Manual

## 1. What scve does

scve helps system administrators and security officers find, prioritize, and patch vulnerable packages on Linux servers.

What scve does today:

- **Finds vulnerable packages.** Reads installed packages (`dpkg`, `rpm`, or a CycloneDX JSON SBOM) and matches them against OSV vulnerability data.
- **Ranks findings by urgency.** Uses CISA KEV (exploited in the wild), FIRST EPSS (exploit probability), and CVSS scores to mark each finding as `urgent`, `high`, or `normal` with a due date.
- **Checks repository availability.** Inspects the server's configured `apt` or `dnf`/`yum` repositories and local package caches to show whether a fix is already in an internal repository, only in an external repository, or needs to be imported.
- **Patches and rolls back on one server.** Previews changes, saves previous package versions, installs updates from allowed repositories, restarts affected services, checks service health over a soak period, and automatically rolls back when a check fails.
- **Provides a manager server and agents.** Collects host inventories over HTTPS into a central web manager (English, Korean, and Japanese) with role-based access, team ownership, exceptions, notifications, and an audit log.
- **Rolls out patches in stages from the manager.** Uses patch policies per priority and group, approval workflows, maintenance windows, and rings (`canary → 10% → 50% → all`) with signed jobs, opt-in per host, automatic halt/rollback/hold on failure, and a global emergency stop.
- **Updates Windows Server.** Finds missing security updates and installs the cumulative update after approval, with a restart and removal when a health check fails.
- **Deploys fixed images to Kubernetes.** From the command line or the manager, and back to the previous image when the new one does not stay healthy.
- **Works in air-gapped networks.** Vulnerability data can be imported from offline archives instead of downloaded from the internet.

### Planned

- **Network relay (`scve relay`):** Planned.

---

## 2. Requirements and supported systems

### Supported Linux distributions

| Distribution | Package manager | OSV ecosystem format |
|---|---|---|
| Debian | `dpkg` / `apt` | `Debian:<major>` (for example `Debian:12`) |
| Ubuntu (`.04` and `.10` releases) | `dpkg` / `apt` | `Ubuntu:22.04:LTS`, `Ubuntu:24.04:LTS`, `Ubuntu:24.10` |
| Red Hat Enterprise Linux | `rpm` / `dnf` or `yum` | `Red Hat:enterprise_linux:<major>` (for example `Red Hat:enterprise_linux:9`) |
| Rocky Linux | `rpm` / `dnf` or `yum` | `Rocky Linux:<major>` (for example `Rocky Linux:9`) |
| AlmaLinux | `rpm` / `dnf` or `yum` | `AlmaLinux:<major>` (for example `AlmaLinux:9`) |

### Requirements by function

- **Scanning (`scve scan`, `scve doctor`):** Read access to `/etc/os-release` (or `/usr/lib/os-release`), installed package records (`/var/lib/dpkg/status` or `rpm -qa`), repository configs, and local repository caches.
- **Patching and rollback (`scve fix`, `scve rollback`):**
  - Linux only, running as `root`.
  - `apt` (`dpkg-query`, `apt-get`), `dnf` (4 or 5), or `yum`.
  - `systemd` (`systemctl` and `systemd-run`).
  - Optional: `needrestart` (Debian/Ubuntu) or `needs-restarting` (RHEL family) to automatically detect services that need a restart. Without them, scve restarts only services defined in `/etc/scve/checks.json`.
  - Enough free disk space in `/var/lib/scve` (`2 × download size + 200 MiB`).
- **Manager server (`scve serve`):** Writable data directory for SQLite (`scve.db`), TLS certificate, and vulnerability data.
- **Language:** CLI output supports English (`en`), Korean (`ko`), Japanese (`ja`), and Traditional Chinese (`zh-TW`). Pass `--lang en|ko|ja|zh-TW`, or set `SCVE_LANG`, `LC_ALL`, `LC_MESSAGES`, or `LANG`.

---

## 3. Install

### Option A: Download release binaries

1. Download the binary for your architecture (`linux/amd64` or `linux/arm64`) and `SHA256SUMS` from the [GitHub Releases](https://github.com/kwl3434/scve/releases) page.
2. Verify the checksum before installing:

```sh
sha256sum -c --ignore-missing SHA256SUMS
```

3. Move the binary into a directory on `PATH` and make it executable:

```sh
sudo install -m 0755 scve /usr/local/bin/scve
scve version
```

### Option B: Build from source

Building requires Go (see the version listed in `go.mod`). The web manager assets are already embedded in the binary.

```sh
go build -o scve ./cmd/scve
sudo install -m 0755 scve /usr/local/bin/scve
```

If you also want to rebuild the embedded web manager UI (requires Node.js and npm):

```sh
cd web && npm ci && npm run build
cd ..
go build -o scve ./cmd/scve
```

---

## 4. Vulnerability data

scve combines three data sources:

- **OSV** (`https://storage.googleapis.com/osv-vulnerabilities/`) — distribution package advisories
- **CISA KEV** (`https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`) — known exploited vulnerabilities
- **FIRST EPSS** (`https://epss.empiricalsecurity.com/epss_scores-current.csv.gz`) — exploit probability scores

### Where data is stored

scve selects the data directory in this order:

1. `--data DIR`
2. The `SCVE_DATA` environment variable
3. `/var/lib/scve` (when writable)
4. Your user config directory (`~/.config/scve` on Linux)

Inside the data directory, scve stores:

- `osv/<Distribution>.zip` (for example `osv/Debian.zip`, `osv/Ubuntu.zip`, `osv/AlmaLinux.zip`)
- `kev.json`
- `epss.csv`
- `meta.json` (timestamps, sizes, SHA-256 hashes, and covered releases)

### Online update

On a server with HTTPS access, download data for the current host's OS release:

```sh
sudo scve db update
```

To match language packages too (see `scve scan --libraries`), add `--libraries`. It downloads the data for Python, Node.js, Go and Java (about 280 MB, about 100 MB stored) next to the data for the operating system. Use it on every update, or this data grows old.

```sh
sudo scve db update --libraries
```

To cover the systems of the containers that run on this host (see `scve scan --containers`), add `--containers`:

```sh
sudo scve db update --containers --libraries
```

To download data for specific releases (for example, to prepare an offline bundle or populate a manager server):

```sh
scve db update --data ./vulndb --ecosystem Debian:12 --ecosystem Ubuntu:24.04:LTS --ecosystem "Rocky Linux:9"
```

Check stored files, update times (UTC), sizes, and SHA-256 checksums:

```sh
scve db status
```

### Offline import (air-gapped networks)

1. On a machine with internet access, download the required ecosystems into a directory and zip it:

```sh
scve db update --data ./bundle --ecosystem Ubuntu:24.04:LTS --ecosystem AlmaLinux:9
cd bundle && zip -r ../vulndb-bundle.zip osv kev.json epss.csv
```

2. Transfer `vulndb-bundle.zip` (or the directory) to the air-gapped server and import it:

```sh
sudo scve db import vulndb-bundle.zip --ecosystem Ubuntu:24.04:LTS --ecosystem AlmaLinux:9
```

You can also import a single upstream OSV `all.zip` for one ecosystem (this leaves existing `kev.json` and `epss.csv` unchanged), though scanning requires both KEV and EPSS files to be present.

---

## 5. Checking a server

### Run preflight checks (`scve doctor`)

Run `scve doctor` to verify that scve can inspect the server:

```sh
scve doctor
```

On an air-gapped host, skip outbound HTTPS reachability checks:

```sh
scve doctor --offline
```

`scve doctor` prints `OK`, `WARN`, or `FAIL` for:

- Supported Linux distribution
- Active automatic updaters (`unattended-upgrades`, `apt-daily-upgrade.timer`, `dnf-automatic.timer`, `dnf-automatic-install.timer`, `yum-cron`; prints `WARN` when detected)
- Readable installed package inventory
- Writable data directory
- Present and up-to-date vulnerability database (`WARN` if older than 48 hours)
- Enabled repositories and their classification (`internal`, `external`, or `unknown`)
- Local repository caches
- HTTPS reachability to OSV, KEV, and EPSS (skipped with `--offline`)

Exit codes: `0` when no check fails, `2` for invalid arguments, `3` when one or more checks report `FAIL`.

### Scan for vulnerabilities (`scve scan`)

Scan the running Linux server:

```sh
scve scan
```

Common options:

```sh
# Mark internal domains that do not end in .local, .internal, .corp, or .lan
scve scan --internal-suffix corp.example.com

# Write a JSON report to a file (saved with mode 0600)
scve scan --json --out report.json

# Scan a CycloneDX JSON SBOM instead of the local system
scve scan --sbom sbom.cdx.json

# Scan a mounted filesystem root with an exported RPM list
rpm -qa --qf '%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n' > rpm-qa.txt
scve scan --root /mnt/host --rpm-list rpm-qa.txt

# Also find Python, Node.js, Go and Java libraries of applications
sudo scve scan --libraries

# Also read the running containers of this host
sudo scve scan --containers --libraries
```

`scve scan` exits `0` even when vulnerabilities are found (`2` on usage errors, `3` on runtime errors).

### Reading the result

The table is sorted by priority, then due date (UTC), package name, and ID.

#### Priority and due date

| Priority | Rule | Default due date |
|---|---|---|
| `Urgent` | Listed in CISA KEV (exploited in the wild) | 24 hours |
| `High` | EPSS ≥ 0.1 (10%) or CVSS base score ≥ 9.0 | 7 days |
| `Normal` | All other findings | 30 days |

#### Repository classification and fix availability

scve classifies each configured repository URL without contacting remote mirrors:

- **Internal:** Private IP addresses, loopback, link-local addresses, single-label hostnames, domains ending in `.local`, `.internal`, `.corp`, `.lan`, or domains matched by `--internal-suffix`.
- **External:** Official distribution mirrors and other public hosts.
- **Unknown:** Unparseable URL or unexpanded repository variable.

Using the host's local package caches (`/var/lib/apt/lists/*_Packages` and `/var/cache/{dnf,yum}/**/repodata/*primary.xml` or `.gz`), scve reports fix availability:

| Status (table) | JSON value | Meaning |
|---|---|---|
| `Internal repo` | `fixable-internal` | An enabled internal repository offers a fixed version |
| `External repo` | `fixable-external` | Only an enabled external repository offers a fixed version |
| `Import needed` | `needs-import` | A fix exists upstream, but no enabled repository on this host offers it |
| `No known fix` | `no-fix` | No fixed version is known |

Below the table, scve prints totals by priority, totals by fix availability, and how many distinct package upgrades cover how many CVEs.

#### JSON output

`scve scan --json` emits a single JSON document with schema `scve.report/v1`:

```json
{
  "schema": "scve.report/v1",
  "generated_at": "2026-01-15T09:00:00Z",
  "host": { "os": "Ubuntu 24.04.1 LTS", "ecosystem": "Ubuntu:24.04:LTS" },
  "db": {
    "osv_updated_at": "2026-01-15T08:00:00Z",
    "kev_updated_at": "2026-01-15T08:00:00Z",
    "epss_updated_at": "2026-01-15T08:00:00Z"
  },
  "repos": [
    { "kind": "apt", "url": "https://repo.corp.local/ubuntu", "location": "internal", "enabled": true }
  ],
  "findings": [
    {
      "package": "nginx",
      "installed_version": "1.24.0-2ubuntu7",
      "id": "CVE-2025-0001",
      "advisories": ["UBUNTU-CVE-2025-0001"],
      "fixed_version": "1.24.0-2ubuntu7.1",
      "kev": true,
      "epss": 0.42,
      "priority": "urgent",
      "due": "2026-01-16T09:00:00Z",
      "fix": "fixable-internal"
    }
  ],
  "notes": []
}
```

#### Language packages

`scve scan --libraries` also searches the files of the server for libraries that applications brought along, and prints them in a second table with the place where each one was found (`library_findings` in JSON).

| Type | What is read |
|---|---|
| Python | `*.dist-info` and `*.egg-info` in any `site-packages`, also in virtual environments |
| Node.js | `node_modules` |
| Go | The module list inside compiled programs, and the Go release that built them |
| Java | `pom.properties` inside `.jar`, `.war` and `.ear` files, also nested ones |

- **scve never changes these packages.** An application must be updated, tested and deployed again by its owner, often with a new major version of the library.
- **Files installed by the operating system are left out.** Distributions fix them under their own version numbers; they are in the first table.
- Not searched: containers (see below), network and virtual file systems, and download caches (`.m2`, `.npm`, `.cache`).
- A Java library without `pom.properties` is not recognized.
- Run it as `root`: files that cannot be read are counted in a note.

#### Running containers

`sudo scve scan --containers` also reads the containers that run on this host and lists the findings of each image (`containers` in JSON). Add `--libraries` to search them for language packages too.

- **Nothing runs inside a container and no container program is needed.** scve reads the files from outside, so it works the same with Docker, Podman, containerd and CRI-O, also on a Kubernetes node, where the name of the pod is shown.
- **Systems it can read:** Debian, Ubuntu, RHEL, AlmaLinux, Rocky Linux and Alpine, also images without a shell. Others are listed with a note.
- **Containers with the same image are read once** and listed together. Libraries that were installed into one of them after its start are not found.
- **Kernel packages in images are left out**, for example `linux-libc-dev`. A container runs on the kernel of its host, so their vulnerabilities do not concern it.
- **Not searched:** volumes, stopped containers, and images without a running container.
- **scve never changes a container.** Build or pull a newer image and start the container again from it. The table shows urgent and high findings; JSON has all of them.

### Windows Server

scve finds missing security updates on Windows Server 2016, 2019, 2022, 23H2 and 2025. It compares the build number of the system with the builds that Microsoft names for each CVE. Download `scve_…_windows_amd64.zip` from the Releases page and run as administrator:

```powershell
.\scve.exe db update
.\scve.exe scan
```

- **Data:** the monthly documents of the Microsoft Security Response Center. The first update downloads all of them and takes a minute or more; later ones load only what changed. For offline use, copy the data directory as on Linux; the ecosystem name is for example `Windows:Server 2022`.
- **Result:** every CVE with the update that fixes it, such as KB5133464. One cumulative update usually fixes nearly all of them.
- **Fix availability:** scve asks the Windows Update Agent what it offers. A WSUS server counts as an internal repository, Microsoft as an external one.
- **Hotpatch:** hosts on the hotpatch line are compared with the hotpatches.
- **Not covered:** .NET, SQL Server, Exchange and other products with updates of their own, applications, and Windows 10 and 11.

With a manager, put `scve.exe` in a folder that only administrators can change, enroll, and install the agent as a service:

```powershell
& 'C:\Program Files\scve\scve.exe' agent enroll --server https://manager:8443 --token TOKEN --fingerprint FINGERPRINT
& 'C:\Program Files\scve\scve.exe' agent install-service
```

The agent keeps its settings in `C:\ProgramData\scve`, which only administrators can open, and writes to the Application event log. `agent remove-service` removes the service. The program is not signed yet; Windows may warn about it.

---

## 6. Patching and rollback on one server

scve can patch a single Linux server directly from the CLI and automatically restore the previous package versions if a service check fails.

### Step 1: Preview with `--plan`

Always preview before making changes. `--plan` is read-only: it changes no packages, downloads no files, takes no transaction lock, and skips local `command` checks.

```sh
# Preview all fixable vulnerabilities
sudo scve fix --plan

# Preview only urgent findings, specific CVEs, or specific packages
sudo scve fix --plan --priority urgent
sudo scve fix --plan --cve CVE-2025-0001
sudo scve fix --plan --package nginx --package openssl
```

The plan shows:

- Target packages (`from -> to`) and whether each comes from an internal or external repository
- Extra packages the package manager will install, upgrade, or remove
- Whether rollback is possible (whether the currently installed versions can be fetched from allowed repositories)
- Known services that will restart (additional services are detected after install)
- Any skipped findings (for example `needs-import` or `no-fix`)

Add `--json` to get machine-readable output (`scve.fix-plan/v1`).

### Step 2: Configure health checks (`/etc/scve/checks.json`)

Before running `scve fix`, define how scve should verify your services in `/etc/scve/checks.json`.

File security rules (scve refuses to patch if these are not met):

- Must be a regular file owned by `root`
- Must not be writable by group or others (`chmod 644` or `chmod 600`)
- Must contain valid JSON with no unknown fields

Full example of `/etc/scve/checks.json`:

```json
{
  "stateful": false,
  "checks": [
    { "kind": "unit", "unit": "nginx.service" },
    { "kind": "port", "addr": "127.0.0.1:443" },
    { "kind": "http", "url": "https://127.0.0.1/healthz", "insecure": true },
    { "kind": "error_rate", "url": "http://127.0.0.1:8080/health", "max_pct": 1.0 },
    { "kind": "command", "argv": ["/usr/local/bin/check-app", "--quick"] }
  ],
  "hooks": {
    "pre_patch": ["/usr/local/sbin/take-lvm-snapshot.sh"],
    "post_rollback": ["/usr/local/sbin/notify-ops.sh"]
  }
}
```

Set ownership and permissions:

```sh
sudo chown root:root /etc/scve/checks.json
sudo chmod 600 /etc/scve/checks.json
```

#### Supported check kinds

| Kind | Fields | Pass condition |
|---|---|---|
| `unit` | `unit` | `systemctl is-active <unit>` returns `active` |
| `port` | `addr` (`host:port`) | TCP connection succeeds within 3 seconds |
| `http` | `url`, optional `insecure` (`true` skips TLS verify) | HTTP GET returns status `200`–`399` within 5 seconds |
| `error_rate` | `url`, `max_pct` (`0`–`100`), optional `insecure` | Failed HTTP probes ÷ total probes over the soak period ≤ `max_pct` |
| `command` | `argv` (array of strings, no shell) | Exits with code `0` within 30 seconds (local file only) |

#### Local hooks

- `pre_patch`: runs after taking the package snapshot and before downloading or installing packages (timeout 30 minutes). A non-zero exit aborts the transaction before any package changes.
- `post_rollback`: runs after a completed rollback (timeout 30 minutes).
- Both hooks run directly via `argv` without a shell.

### Step 3: Apply the patch (`scve fix`)

```sh
sudo scve fix --priority urgent
```

By default, `scve fix` displays the plan and asks `Apply this plan? [y/N]`. For non-interactive runs, pass `--yes` (without a terminal and without `--yes`, scve refuses and exits `3`).

What happens during a transaction:

1. **Pre-checks:** Verifies root privilege, `/etc/scve/checks.json`, no unfinished transaction, healthy package database, no held target packages (`apt-mark showhold` or `dnf versionlock` — scve never removes holds), free disk space (`2 × download size + 200 MiB`), and that all configured checks pass before patching.
2. **Snapshot and `pre_patch` hook:** Records all installed packages and holds in `/var/lib/scve/tx/<tx-id>/tx.json`, then runs `pre_patch` if configured.
3. **Save previous versions:** Saves the `.deb` or `.rpm` files of the currently installed versions into `/var/lib/scve/tx/<tx-id>/old/` with SHA-256 digests. If any cannot be saved, scve refuses unless you pass `--no-rollback`.
4. **Install:** Installs the exact target versions non-interactively through a transient `systemd-run` unit, keeping existing configuration files.
5. **Restart services:** Restarts affected services (`needrestart` / `needs-restarting` plus matching local `unit` checks) and waits 30 seconds. scve never removes the running kernel and never reboots the host; if a reboot is needed, it prints a notice.
6. **Soak and health checks:** Probes every check every 10 seconds for the soak duration.

#### Soak time

The default soak time is `5m`. Change it with `--soak`:

```sh
sudo scve fix --priority urgent --soak 10m --yes
```

During the soak period, a check fails if it fails 3 times in a row (or if an `error_rate` check exceeds `max_pct`). On failure, scve rolls back automatically unless the host is marked stateful.

#### Stateful servers

For databases or other stateful servers where downgrading a package could corrupt or fail to read newly written data, set `"stateful": true` in `/etc/scve/checks.json` or pass `--stateful`:

```sh
sudo scve fix --stateful --priority urgent
```

When a failure happens on a stateful server, scve does **not** roll back automatically. It sets the transaction state to `failed-needs-human` and exits with code `5` so an administrator can investigate and decide whether to run `sudo scve rollback <tx-id>`.

#### Internal-only vs external repositories

- If the server has at least one enabled **internal** repository, scve uses **only internal repositories** by default.
- Pass `--internal-only` to enforce internal-only mode explicitly.
- Pass `--allow-external` to allow external repositories as well.
- In internal-only mode, `apt` disables HTTP/HTTPS redirects, and `dnf`/`yum` excludes repositories that use `mirrorlist`/`metalink` or external `gpgkey` URLs.

### Manual rollback and transaction history

If the old version is missing from the apt cache and repositories, scve rebuilds the rollback `.deb` from verified installed files, preserving local configuration changes, and refuses to patch if other files have changed (use `--no-rollback` only if you accept losing rollback).

List past transactions (newest first):

```sh
scve tx list
scve tx list --json
```

Inspect one transaction (state, package diff, mismatches, reboot flag, event log):

```sh
scve tx show <tx-id>
scve tx show <tx-id> --json
```

Roll back a completed, failed-needs-human, or rollback-failed transaction:

```sh
sudo scve rollback --last
sudo scve rollback <tx-id> --yes
```

Manual rollback rules:

- Every package changed by that transaction must still be at the version the transaction left. If a later change modified any of them, scve refuses and names the package and versions.
- Saved previous package files are kept for the last 5 finished transactions or 30 days (whichever keeps more). If the old files are gone, rollback is refused.
- If a previous transaction was interrupted by a crash or power loss, `scve rollback` (and `scve agent run`) recovers it automatically before proceeding.

### Exit codes of `scve fix` and `scve rollback`

| Exit code | Meaning |
|---|---|
| `0` | Patch applied and all health checks passed (or `--plan` succeeded) |
| `2` | Nothing to do (no applicable targets, or no transaction for `rollback --last`) |
| `3` | Refused before changing anything (not root, unsafe checks file, held package, unhealthy before patching, insufficient disk space, no `--yes` without a terminal, unfinished transaction, or manual rollback refused) |
| `4` | Health check or install failed and previous versions were restored, or manual rollback succeeded |
| `5` | Rollback failed (check the host immediately) or stateful host failure needing human action |
| `1` | Other error (invalid arguments, unsupported OS, missing package manager, journal error) |

### Kubernetes workloads

An agent on a node, or `scve scan --containers` there, finds vulnerable packages in the containers of its pods and names pod and container. After you built or chose a fixed image, scve can deploy it and take care of the way back. It uses `kubectl` with your own access; run it on any computer where `kubectl` works.

```sh
# Look first, change nothing
scve k8s redeploy deployment/web -n shop --container app --image registry.corp/web:1.4.2 --plan
# Deploy, watch, and go back when it does not stay healthy
scve k8s redeploy deployment/web -n shop --container app --image registry.corp/web:1.4.2
# The same tag again, when its image was rebuilt (needs imagePullPolicy Always)
scve k8s redeploy deployment/web -n shop --container app

scve k8s list
scve k8s undo ID
```

- **Workloads:** `deployment`, `statefulset` and `daemonset`.
- **It waits** until all pods run the new image and are ready (`--timeout`, 10 minutes), then watches them (`--soak`, 5 minutes).
- **It goes back** to the previous image when the new one cannot be pulled, keeps restarting, does not become ready, or stops being ready. Ctrl+C goes back too.
- **Readiness probes decide.** Without one, Kubernetes only knows that the container runs; scve says so.
- **Refused:** workloads of Argo CD, Flux or Fleet (change the image in Git), workloads created by an operator, unhealthy workloads (see below), and paused or manual rollouts. For Helm it warns that the next `helm upgrade` sets the image of the chart.
- **When every new pod breaks** while it watches, it goes back after about 10 seconds. When only some of them do, it waits a minute, because an autoscaler or a pod that moves looks the same for a moment.
- **Unhealthy workloads:** if the new image is the repair, add `--repair`. If it does not help, scve puts the previous image back and tells you that this one was not healthy either.
- **When someone else changes the workload meanwhile**, scve leaves it alone and says so.
- The previous image is remembered by its digest. A tag that nodes pull every time is put back as a digest, because it can already point to the new image.

Exit codes: `0` done, `3` refused or not confirmed, `4` went back to the previous image, `5` could not go back, `1` other errors. The records are kept on the computer that ran the command. To start deployments from the manager instead, see [Deploy to Kubernetes from the manager](#deploy-to-kubernetes-from-the-manager).

---

## 7. Manager server and agents

The manager server collects inventories from many Linux hosts, matches vulnerabilities centrally, and provides a web interface for the security and operations teams. Agents do not need internet access or local vulnerability data.

### Create the first administrator

Before starting the server for the first time, create the initial `admin` account:

```sh
scve serve init-admin --data /var/lib/scve-server
```

Enter the administrator name and password when prompted. This command succeeds only when no users exist yet.

### Start the server and configure TLS

`scve serve` always uses HTTPS (TLS 1.2 or higher).

**With an automatic self-signed certificate** (created on first start in `<data>/server.pem`):

```sh
scve serve --listen :8443 --data /var/lib/scve-server --public-url https://scve.corp.internal:8443
```

On startup, scve prints the server's SHA-256 certificate fingerprint:

```text
Server SHA-256 fingerprint <64-hex-characters>
```

Keep this fingerprint for enrolling agents.

**With your own CA-signed certificate:**

```sh
scve serve --listen :8443 --data /var/lib/scve-server \
  --tls-cert /etc/scve/server.crt --tls-key /etc/scve/server.key \
  --public-url https://scve.corp.internal:8443
```

The server stores its SQLite database in `<data>/scve.db`, its Ed25519 job-signing key in `<data>/signing.key` (created automatically on first start with mode `0600`; wider permissions are refused), and its vulnerability data in `<data>/vulndb`. Update or import vulnerability data in the web manager (**Administration → Vulnerability data**) to automatically re-match all hosts, or populate `<data>/vulndb` directly with the CLI:

```sh
scve db update --data /var/lib/scve-server/vulndb --ecosystem Ubuntu:24.04:LTS --ecosystem AlmaLinux:9
```

### Run it as a service

The Linux package brings `scve-server.service`. It runs the manager as the user `scve-server`, which has no other rights: systemd makes the whole system read-only for it, except `/var/lib/scve-server`.

```sh
sudo scve serve init-admin --data /var/lib/scve-server
sudo systemctl enable --now scve-server
```

- **Upgrading from v0.9.0-beta.3 or earlier:** the manager ran as root before and keeps doing so until it restarts. Restart it once after the upgrade: `sudo systemctl restart scve-server`. systemd then hands the existing data over to `scve-server`. People have to sign in again.
- **Commands of root** such as `sudo scve db update --data /var/lib/scve-server/vulndb` continue as the owner of the data folder, so the manager can still read the files.
- **Your own TLS key** must be readable for the service: `sudo chgrp scve-server /etc/scve/server.key && sudo chmod 0640 /etc/scve/server.key`. scve reads the key when it starts.
- **Other options** go into `sudo systemctl edit scve-server`. Another data folder also needs `ReadWritePaths=` there and must belong to `scve-server`.
- **Errors:** `journalctl -u scve-server` shows the reason of every unexpected error with the request and the place in the program, and why a notification could not be sent. Passwords, tokens and webhook addresses are not logged.

### Sign-in limits

After 5 wrong passwords for a name, sign-in to that name is blocked for 15 minutes, but only from the same address. Somebody else who guesses passwords therefore cannot keep an administrator out. A browser in which a user signed in during the last 180 days is counted on its own, so it still gets in behind a proxy, where all users share one address. It always needs the right password, and a new password ends this.

There are also limits of 30 wrong passwords per address and 50 per name in 15 minutes.

### Passwords

A new password needs at least 12 characters. It must not be the user name with a few additions, or a few characters repeated. Passwords from before v0.9 still work.

- **Change your own password:** choose your name at the bottom left, on a phone **More → My account**. Your other sign-ins and API tokens end.
- **Nobody can sign in any more:** an administrator of the host can set a new password while the manager runs. This also enables a disabled account.

  ```sh
  sudo scve serve reset-password --data /var/lib/scve-server
  ```

  After five wrong passwords, wait 15 minutes or sign in from another address.

### Two-factor sign-in

With it, a stolen password is not enough: signing in also needs a 6-digit code from an app on your phone. It works without an internet connection, so also in a closed network. Everybody turns it on for the own account.

1. Install an authenticator app, for example Google Authenticator or Microsoft Authenticator.
2. Open **My account** (your name at the bottom left), choose **Turn on** and enter your password.
3. Scan the picture with the app and enter the code that it shows. Your other sign-ins end.
4. Keep the 10 recovery codes in a safe place, not on the same phone. Each one replaces the code of the app once.

The clocks of the phone and the manager must be right, within half a minute. API tokens and agents do not need a code.

**Lost phone:** sign in with a recovery code, turn it off under **My account** and set it up again. Without recovery codes, another administrator can turn it off under **Administration → Users → Edit**. If nobody can sign in, use `scve serve reset-password` as above: it also turns two-factor sign-in off.

### Back up and restore the manager

```sh
sudo scve serve backup /root/scve-$(date +%F).tar.gz --data /var/lib/scve-server
```

The manager keeps running. **Do not copy the folder of a running manager instead:** the copy of the database can be damaged, and you would only notice when you need it.

- **What is in it:** the database (hosts, plans, users, settings, audit log), the key that signs jobs and the automatic certificate. The vulnerability data is not, because the manager can load it again. Back up your own TLS certificate and unit settings separately.
- **Keep it safe:** whoever has the file can act as your manager. Only its owner can read it. Move it to another machine.
- **Every day:** put the command into `/etc/cron.daily/scve-backup`, together with a line that deletes old files, for example `find /root -maxdepth 1 -name 'scve-*.tar.gz' -mtime +14 -delete`.

To restore it, on the same or a new host with the same or a newer version of scve:

```sh
sudo systemctl stop scve-server
sudo mv /var/lib/scve-server /var/lib/scve-server.old      # if there is one
sudo scve serve restore /root/scve-2026-01-31.tar.gz --data /var/lib/scve-server
sudo systemctl start scve-server
```

1. Agents connect again on their own when the manager has the same address as before.
2. **The emergency stop is on**, because the patch plans are as old as the backup. Check them, then lift the stop.
3. Load the vulnerability data under **Administration → Vulnerability data**.
4. Enroll hosts again that were enrolled after the backup.

### Enroll and run an agent

1. Sign in to the web manager (`https://<server>:8443`) as an administrator.
2. Open **Administration → Tokens → New enrollment token**. You can specify a host group. The token works once, expires in 24 hours and appears on screen only once.
   - To email the command, enter the host owner's address in **Send to (email)**. Leave it blank to copy the token yourself. Email requires the manager's `--public-url` and an email target under **Administration → Notifications**.
   - Check the recipient shown after creation. The message includes the manager URL, SHA-256 certificate fingerprint, token, group if set, UTC expiry, and commands to enroll, start and check the agent. Do not forward it. Delete it after use. If sending fails, the manager deletes the token without retrying. Check the settings and create a new token.
3. On each Linux server, enroll the agent:

```sh
# When the server uses a self-signed certificate (pin the fingerprint)
sudo scve agent enroll \
  --server https://scve.corp.internal:8443 \
  --token <ENROLLMENT_TOKEN> \
  --fingerprint <SHA256_FINGERPRINT> \
  --group web

# When the server uses a certificate signed by a trusted CA
sudo scve agent enroll \
  --server https://scve.corp.internal:8443 \
  --token <ENROLLMENT_TOKEN> \
  --group web
```

This saves the server URL, per-host token, pinned TLS fingerprint, pinned Ed25519 signing public key (`server_key`), and local `allow_patch` setting (default `false`) to `/etc/scve/agent.json` (mode `0600`). To allow staged rollouts from the manager on this host, add `--allow-patch` during enrollment or run `sudo scve agent allow-patch on` afterward (see Section 8).

4. Verify enrollment and run the agent:

```sh
# Check enrollment
sudo scve agent status

# Send one inventory report and exit
sudo scve agent run --once

# Run continuously (inventory default: 6h; polls for signed patch jobs every 5m)
sudo scve agent run --interval 6h
```

### Libraries and containers in the manager

Agents always report the packages of the operating system. An administrator can also let them look for libraries of applications and for running containers: **Administration → Policy → What agents look for**. Both are off at first.

- **Agents follow with their next report**, within about six hours. `sudo systemctl restart scve-agent` makes one report at once.
- **Load:** the first search for libraries on a large disk can take minutes and read a lot. Containers are read in seconds.
- **Data:** libraries and containers need their own vulnerability data. The manager names what is missing at the top of the screen, with a button to load it.
- **Where to see them:** in the same lists as other findings, marked with the application or image, and in the mails to owner teams. The page of a host lists its container images.
- **Never patched:** these findings are marked *Update the app or image* and no plan is made for them. The owner of the application updates it and deploys it again; the findings are closed with the next report.
- Findings of the same image or library list are calculated once, however many hosts run it.
- Turning a switch off removes its findings.

Agents and managers of different versions work together: a manager before 0.7 does not ask, and an agent before 0.7 does not look.

### Upgrade the manager and the agents

[Back up the manager](#back-up-and-restore-the-manager), then upgrade the package:

```sh
sudo apt update && sudo apt install --only-upgrade scve   # Debian, Ubuntu
sudo dnf upgrade scve                                     # RHEL, Rocky Linux, AlmaLinux
```

Running services continue as the new version on their own, without a restart:

- **Manager:** within about 10 seconds. Open requests finish first, new connections wait a moment instead of failing, and people stay signed in. Requests still open after 30 seconds are cut off.
- **Agent:** within about a minute, once no patch is running on the host.

If the new program does not run on the host, the old version keeps working. `journalctl -u scve-server -u scve-agent` shows `continuing as the newly installed version`.

Version 0.6.0-beta.1 and earlier cannot do this. After upgrading **from** one of them, restart once: `sudo systemctl try-restart scve-server scve-agent`. Do this when no patch is running. Also restart after changing the unit file or its options.

### User roles

- **Security Officer (`admin`):** Full access to all screens, hosts, users, teams, tokens, policies, notifications, and vulnerability data.
- **Remediator (`remediator`):** Can view and act only on hosts assigned to teams they belong to. Cannot open Administration or Audit log, change a host's owner team, or create all-hosts exceptions.
- **Auditor (`auditor`):** Read-only access across all screens, including Administration and Audit log.

### Web manager pages

| Page | Purpose |
|---|---|
| **Today** | Daily overview of open urgent findings, past-due findings, packages waiting for import, **Pending approvals**, **Rollbacks and holds**, exceptions expiring within 24 hours, and the urgent queue grouped by package upgrade (with **View plan** or why no plan exists). |
| **Risk overview** | 30-day open findings trend by priority, average time to fix versus policy targets, past-due hosts list, and CSV/JSON export of findings. |
| **CVE detail** | Search and inspect a single CVE: affected package, fixed version, earliest due date, vendor advisories, list of affected hosts, and recording a policy exception. |
| **Approvals** | Review plans waiting for approval, inspect affected hosts and target versions, and approve, schedule a start time, or reject with a reason. |
| **Rollouts** | Track active and finished staged rollouts by ring, pause/resume/stop plans, and open **Rollout detail** for per-host timelines. |
| **Rollbacks** | Inspect rollbacks, failures, and active holds; clear holds (admin), schedule retries, record exceptions, or draft a ticket note. |
| **Assets** | Managed hosts list with summary counts and filters. Selecting a host opens a side panel with host details, patching status (`allow_patch`, `stateful`, `reboot_required`, package manager, automatic updaters, holds), vulnerable packages, repositories, installed packages, group/owner team settings, and host removal. |
| **Repositories & import** | Repositories reported by hosts and a list of fixed packages missing from internal repositories, with CSV download for internal repository import. |
| **Patch policy** | View (all roles) or configure (admin) staged rollout rules by priority, canary count, ring percentages, monitoring duration, external repositories, server health checks, and per-group overrides. |
| **Upgrades** | All open findings grouped by package upgrade (ecosystem, package, fixed version), showing **View plan** or why no plan exists. |
| **Exceptions** | Manage time-limited CVE exceptions (per host or all hosts) with a required expiry date and audit reason. Active exceptions stop matching findings from counting as open. |
| **Administration** | Manage **Users**, **Teams**, **Tokens** (enrollment and `read`/`act` API tokens), **Policy** (High EPSS threshold and priority deadlines), **Notifications** (Webhook, Slack, SMTP email targets and delivery failures), and **Vulnerability data** (online update or `.zip` archive upload). |
| **Audit log** | Reverse-chronological log of every change (time, actor, Web/API channel, action, target, and detail). |

### Urgent email for host owners

1. In **Administration → Notifications**, configure an email target. Enrollment and team messages use the SMTP settings, sender and language of the first email target. Only the recipient changes.
2. In **Administration → Teams**, add or edit a team and enter one shared address in **Team email**. Use a plain address of up to 254 characters without a display name. Clear it to stop team messages. Assign hosts to the team in **Assets**.
3. When an inventory or a full recheck finds new urgent issues, each affected team receives one message for that run. It lists all open urgent issues on its hosts, grouped by host, package and fixed version. **NEW** marks new CVEs. Fixed issues and active exceptions are excluded. There is no daily team digest.
4. When you assign a host to another team, that team also receives the urgent issues already open on it. The message leaves after one minute, so hosts assigned one after another arrive in one message. The same happens when you enter a team's first email address.

Check the earliest deadline and the recommended action for each upgrade. You may need to approve a plan, import a package, patch manually, enable the policy or consider mitigation. A rollout in progress needs no action. Failed team messages are retried. Check **Administration → Notifications** for delivery failures.

### Messages to email and Slack

Email and Slack targets receive readable messages in the target's language. What happens within one minute arrives in one message:

- **Plans waiting for approval**, urgent plans first. Plans decided in the meantime are left out.
- **New urgent findings** and **findings past their due date**, one entry per package upgrade with its hosts, CVEs, due date and what to do.

A halted rollout, a rolled-back host, the emergency stop and the daily summary are sent at once, with the cause of a failure. Webhook targets receive every event separately as JSON.

---

## 8. Staged rollouts from the manager

The manager server can roll out package upgrades across groups of Linux hosts in rings, while each host still applies and verifies changes locally through the same engine used by `scve fix`.

### Enable patching on a host (`allow-patch`)

Server-initiated patching is **off by default** (`allow_patch: false`). Only `/etc/scve/agent.json` on the host itself can enable it — the manager server can never turn patching on remotely.

Enable patching at enrollment (requires `root`):

```sh
sudo scve agent enroll \
  --server https://scve.corp.internal:8443 \
  --token <ENROLLMENT_TOKEN> \
  --fingerprint <SHA256_FINGERPRINT> \
  --group web \
  --allow-patch
```

Or turn it on or off later on an already enrolled host (requires `root`):

```sh
sudo scve agent allow-patch on
sudo scve agent allow-patch off
```

How agents receive and verify jobs:

- **Signed jobs and key pinning:** The manager signs every job (`scve.job/v1`) with its Ed25519 key (`<data>/signing.key`). During enrollment, the agent pins the server's public key (`server_key`) in `/etc/scve/agent.json`. Agents enrolled without a pinned `server_key` keep sending inventory but never accept jobs until re-enrolled with a new admin-issued enrollment token (re-enrolling the same machine keeps its history and holds and revokes the old agent token).
- **Polling interval:** While `scve agent run` is running, the agent checks `GET /api/v1/agent/jobs` every **5 minutes** (±30 seconds jitter), every **60 seconds** while a job is open, and after every inventory report.
- **Verification and execution:** The agent verifies the Ed25519 signature over the exact received bytes before parsing, checks `machine_id`, validity times (`issued_at` within 5 minutes of clock skew; `not_after` = issue time + soak + 1 hour, at most 24 hours), and its replay list (`/var/lib/scve/jobs-seen.json`, retained for 7 days after `not_after`). Jobs run one at a time, oldest first. Right before applying, the agent confirms with `GET /api/v1/agent/jobs/{id}` (if the server replies `cancelled`, it does not start) and re-checks local `allow_patch` and `/etc/scve/checks.json`. Server checks are combined with local checks; `command` checks and `pre_patch`/`post_rollback` hooks still come **only** from `/etc/scve/checks.json`. After reporting a final state, the agent immediately sends a fresh inventory.
- **Automatic updaters and reboot status:** The agent detects active automatic updaters (`unattended-upgrades`, `apt-daily-upgrade.timer`, `dnf-automatic.timer`, `dnf-automatic-install.timer`, `yum-cron`, or `unknown` if it cannot determine) and reports them in inventory (`auto_updates`). `scve doctor` warns when one is active, host details display them, and plans containing such hosts display a warning note because another updater may change packages outside scve. When a patch requires a reboot (for example a kernel update), scve never reboots the host; the agent reports `reboot_required` and the manager shows it on the host and in Approvals.

### Patch policy

The patch policy controls which priorities create plans, whether approval is required, ring sizes, monitoring duration (`soak`), repository rules, server health checks, and per-group settings.

Administrators edit the policy on the **Patch policy** screen (other roles have read-only access) or through `GET /api/v1/policy` and `PUT /api/v1/policy` (requires an admin web session). Invalid JSON, unknown or duplicate fields, or invalid values are rejected with HTTP `400` and nothing changes.

Full example policy JSON accepted by the server:

```json
{
  "by_priority": {
    "urgent": "approval",
    "high": "approval",
    "normal": "off"
  },
  "canary": 1,
  "soak": "15m",
  "rings": [10, 50, 100],
  "external": false,
  "checks": [
    { "kind": "unit", "unit": "nginx.service" },
    { "kind": "http", "url": "http://127.0.0.1/healthz" }
  ],
  "groups": {
    "web": {
      "window": {
        "days": ["mon", "tue", "wed", "thu"],
        "start": "22:00",
        "end": "05:00",
        "tz": "Asia/Seoul"
      },
      "max_parallel": 5,
      "canary_hosts": ["web-01"],
      "by_priority": {
        "urgent": "auto"
      },
      "checks": [
        { "kind": "port", "addr": "127.0.0.1:443" },
        { "kind": "error_rate", "url": "http://127.0.0.1:8080/health", "max_pct": 1.0 }
      ]
    }
  }
}
```

#### Policy fields and validation

| Field | Allowed values | Default | Notes |
|---|---|---|---|
| `by_priority` | Map of `urgent`, `high`, `normal` → `auto`, `approval`, or `off` | `urgent`: `approval`, `high`: `approval`, `normal`: `off` | Nothing is approved automatically until an admin sets `auto`. `off` creates no plan. |
| `canary` | Non-negative integer | `1` | Number of hosts in ring 0 (Canary). `0` uses the default `1`. |
| `soak` | Non-negative Go duration (e.g., `"15m"`) up to `23h` | `""` (host default `5m`) | Monitoring duration on each host after install and restart. |
| `rings` | 1 to 10 integers in `1`–`100`, ending with `100` | `[10, 50, 100]` | Percentage of plan hosts per stage after Canary; the last ring (`100`) takes all remaining hosts. |
| `external` | `true` or `false` | `false` | When `false`, only internal repositories are used and findings fixable only in external/official repositories get no plan. |
| `checks` | Array of `unit`, `port`, `http`, `error_rate` checks | `[]` | Applied to all groups. `port`, `http`, and `error_rate` must target loopback (`localhost`, `127.0.0.1`, `::1`). `command` checks are rejected (`400`). |
| `groups.<name>.window` | `{ "days": [...], "start": "HH:MM", "end": "HH:MM", "tz": "<IANA TZ>" }` | None (any time) | `days` uses `mon`–`sun` (non-empty); `tz` must be a valid IANA time zone (not empty or `"Local"`). |
| `groups.<name>.max_parallel` | Non-negative integer | `0` (unlimited) | Max distinct hosts in this group with open (`sent` or `running`) jobs across all plans. `0` = no limit within the current ring. |
| `groups.<name>.canary_hosts` | Array of hostnames | `[]` | Named hosts are placed first in ring 0. |
| `groups.<name>.by_priority` | Same as top-level `by_priority` | Inherited | Overrides the global mode for specific priorities in this group. |
| `groups.<name>.checks` | Same as top-level `checks` | `[]` | Added after the top-level `checks` for hosts in this group. |

### What a plan is

The server keeps at most **one unfinished plan** per `(group, ecosystem, package)`, using the source package name when one exists (or the binary name otherwise).

- **Per-host targets:** Each host in a plan receives its own exact binary targets — the lowest eligible version offered by its allowed repositories that fixes all open findings for that package whose priority mode is not `off`. On Debian and Ubuntu, all installed binaries built from the same source move together to a common source version.
- **Plan priority:** The highest priority among the included findings. Findings whose priority mode is `off` are excluded.
- **Plan states:** `needs-approval` → `approved` → `running` → `done`. Other states: `paused`, `halted` (a host failed), `stopped` (stopped permanently by a person), `rejected` (rejected with a reason), `superseded` (replaced before starting), `expired` (hosts no longer need the upgrade).
- **Host states inside a plan:** `pending` → `sent` → `running` → `done` | `rolled-back` | `failed` (`rollback-failed` or `failed-needs-human`) | `refused` (refused before changing anything) | `lost` (job expired without a final report) | `skipped` (host no longer needs the upgrade, cannot take jobs, or needs import).
- **Membership updates:** Before any job is sent, targets and ring splits are recomputed whenever inventories or vulnerability data change. After the first job is sent, hosts joining later enter the last ring that has not started (or a new ring after it), and hosts that no longer need the upgrade become `skipped`.

### Approval flow

Plans start in `needs-approval` whenever the policy mode is `approval`. Even when the mode is `auto`, the server **always** requires human approval (`needs-approval`) if:

- Any host in the plan reports `stateful: true`
- Any host in the plan has `allow_patch: false`
- An active **hold** exists for a host and package in the plan
- Any host's own highest included priority requires `approval`

Actions on a plan in `needs-approval`:

- **Approve** (`POST /api/v1/plans/{id}/approve`): marks the plan `approved` so jobs can start as soon as the maintenance window and policy allow.
- **Approve with start time** (`POST /api/v1/plans/{id}/approve` with `{"start_after": "<RFC3339 UTC>"}`, using **Change schedule** → **Approve with schedule** in the UI): starts in the first open maintenance window at or after the chosen UTC time.
- **Reject** (`POST /api/v1/plans/{id}/reject` with `{"reason": "..."}`): marks the plan `rejected` and records the required reason in the audit log.

Role permissions:

- **Security Officer (`admin`):** Can approve, schedule, reject, pause, resume, or stop any plan.
- **Remediator (`remediator`):** Sees plans containing at least one host owned by their teams (with host lists filtered to their own hosts), and can approve, reject, pause, resume, or stop a plan **only if their teams own every host in the plan**. If a host outside that remediator's teams later joins an approved plan, the plan returns to `needs-approval`.
- **Auditor (`auditor`):** Read-only access.

### Rings, failure handling, and holds

Hosts are ordered by: group `canary_hosts` first, then fewest open urgent findings, then host ID. Ring 0 (**Canary**) takes `canary` hosts (default `1`), followed by each configured ring percentage (`10%`, `50%`, `100%` by default — rounded up, at least 1 host per non-empty ring).

Ring progression:

- Ring `n+1` begins **only when every host in ring `n` is `done` or `skipped`**.
- `done` means the host finished installing, restarting affected services, and passing all health checks for the entire soak duration.

What happens when any host fails (`rolled-back`, `failed`, `refused`, or `lost`):

1. **Automatic rollback on the host:** Unless the host is marked `stateful: true`, the host engine automatically restores the previous package versions, restarts services, and re-runs health checks.
2. **Plan halt:** The server sets the plan to `halted`, stops sending further jobs, cancels jobs that are still `sent` (not yet started), and queues notifications (`rollout-halted`, plus `host-rolled-back` when rolled back). Jobs already `running` on other hosts are never killed mid-flight; their host engines finish them safely.
3. **Hold recorded:** The server records a **hold** for `(host, package)`. While a hold is active, every later plan containing that host and package requires manual approval (`needs-approval`), even if the policy is `auto`.

How to release a hold:

1. Investigate the failed step and output in **Rollbacks** or **Rollout detail** (**Host timeline**) and fix the underlying issue.
2. As an administrator, open **Rollbacks** and click **Clear hold** on the item (or call `DELETE /api/v1/holds/{id}` with an admin web session). Clearing a hold is audited and preserves the rollback history.
3. A `halted` plan itself cannot be resumed; stop it if needed. Once holds are cleared (or a newer target version is published), the server creates a new plan.

### Maintenance windows and parallel hosts

- **Maintenance windows:** Configured per group under `groups.<name>.window`. Rings only dispatch and start jobs while the current time in `tz` is inside the window and at or after `start_after`. If `end` is earlier than or equal to `start`, the window crosses midnight (for example `22:00` to `05:00` starting on `mon`–`thu`). If a group has no window, jobs can start at any time.
- **Parallel hosts (`max_parallel`):** Limits how many distinct hosts in a group can have open (`sent` or `running`) jobs at the same time across **all** plans. `0` (or omitted) means **unlimited** within the current ring. Even with unlimited parallel hosts, Canary and every ring still finish before the next ring begins.

### Emergency stop

Administrators can stop all new patching across the fleet at any time:

- Click **Emergency stop** in the top bar and confirm with an optional reason (or call `POST /api/v1/emergency-stop` with `{"on": true, "reason": "..."}` using an admin web session).
- While active, a red alert banner appears on every page showing who activated it, when (UTC), and why.
- No new jobs are sent to any host, and unstarted (`sent`) jobs are cancelled (agents checking `GET /api/v1/agent/jobs/{id}` receive `cancelled` and do not start). Jobs already `running` on hosts finish cleanly through the host engine.
- Click **Lift emergency stop** in the top bar (or send `{"on": false, "reason": "..."}`) to allow new jobs again. Both turning it on and lifting it are audited and send an `emergency-stop` notification.

### What the officer sees on each manager screen

| Screen | What is shown and what you can do |
|---|---|
| **Today** | Adds two action cards: **Pending approvals** (count, opens **Approvals**) and **Rollbacks and holds** (open holds count, opens **Rollbacks**). Each urgent upgrade row shows **View plan** or why no plan exists (`No plan · Disabled by policy`, `No plan · Import required`, `No plan · External repositories disabled`, `No plan · Patching disabled on hosts`, or `No active plan · Check policy and available packages`). |
| **Upgrades** | Each package upgrade row also shows **View plan** (linking to the active plan) or the exact reason no plan exists. |
| **Approvals** | Filter pills (**Needs approval**, **Urgent**, **Reboot required**, **Decided**) and approval cards displaying priority, KEV/fix badges, group, ecosystem, package manager, reboot-required badge, the policy reason why approval is needed, maintenance window, owner team, related CVEs, affected packages, ring preview, expandable per-host target versions, and **Approve**, **Change schedule** (approve with UTC start time), and **Reject** (reason required) actions. On a phone the card shows a summary first, and **Details** opens the rest. |
| **Rollouts** | Active and historical plans with state and group filters, per-ring progress bars (`Canary`, `Ring 1`, `Ring 2`, …), host counts and check pass summaries, a failure alert box naming the failed ring/host/check when halted, **Pause** / **Resume** / **Stop** controls, and links to **Host timelines**. |
| **Rollout detail** | Plan summary plus a ring-filtered host table and **Host timeline** listing every step reported by the host (`checking-before`, `snapshot`, `fetching`, `installing`, `restarting`, `checking`, rollback steps) with timestamps, target versions, automatic-updater notes, holds, and the plan's audit trail. |
| **Rollbacks** | Table of rollbacks, failures, and active holds (with an **Active holds only** filter) showing host, package version chain (`from → failed target → restored`), failed step and output, hold state, and actions: **Clear hold** (admin), **Schedule retry** (when a new pending plan exists), **Mark exception**, **Draft ticket** (local text only; nothing is sent), and link to the host timeline. |
| **Patch policy** | Live plain-language **Policy summary** updated as you edit, priority rules (`Approval required`, `Automatic`, `Off`), canary count, ring percentages, monitoring duration (`soak`), external repository toggle, server health checks (`Service running`, `Port open`, `HTTP check`, `Error rate`), and a per-group rules table (maintenance window, max hosts at once, canary hostnames, priority overrides, group health checks). Editable by admins; read-only for other roles. |
| **Assets** (host detail panel) | **Patching** section showing **Patching allowed** (`allow_patch`), **Stateful host** (`stateful`), **Reboot required** (`reboot_required`), **Package manager** (`engine`), **Automatic updaters** (`auto_updates`, with a warning note when active), and active holds for that host. |
| **Top bar** | Admin-only **Emergency stop** / **Lift emergency stop** button, and a red alert banner on every page while emergency stop is active. |

### Install updates on Windows Server

The manager can install a cumulative update on Windows Server with the same plans, rings, maintenance windows and emergency stop as on Linux. An update needs a restart, so there is more to know:

1. **Allow it on the server**, as administrator. Both switches are off at first, and only this server can turn them on:

```powershell
& 'C:\Program Files\scve\scve.exe' agent allow-patch on
& 'C:\Program Files\scve\scve.exe' agent allow-restart on
```

2. **Approve the plan.** Plans for Windows always wait for a person, whatever the policy says.
3. **Restarts:** scve restarts Windows one minute after the installation, inside the maintenance window in which the job started. Large updates can take longer than a short window; choose windows of several hours.

What scve does with one server:

- **Before:** it refuses when a restart is already pending, when the update is not offered, or when a health check already fails.
- **After the restart:** it compares the build and runs the health checks for the soak time. Services get five minutes to start.
- **When a check fails:** it removes the update, restarts again and checks again. A stateful server is left as it is for a person.
- **Take a snapshot or backup first.** Windows cannot always remove an update, for example after `DISM /ResetBase`. scve then reports that a person must look and changes nothing else.

**Health checks** are read from `C:\ProgramData\scve\checks.json`, in the same format as on Linux. A `unit` is the name of a Windows service, such as `W3SVC`. Hooks are not supported.

**Where updates come from:** the Windows Update Agent of the server, from WSUS or, when the policy allows external repositories, from Microsoft. Turn off automatic installation in Windows, or Windows may update a server outside the plan. An update with licence terms is refused: a person must accept them in Windows Update.

### Deploy to Kubernetes from the manager

The manager can show the workloads of a cluster and deploy a fixed image to one container at a time. It never gets access to the cluster: one enrolled Linux host per cluster, the *gateway*, runs `kubectl` for it. Both switches exist only on that host and are off by default.

```sh
# On the gateway: kubectl must be installed. Let the agent list workloads
sudo scve agent kubernetes --kubeconfig /etc/scve/kubeconfig --context prod
# Also let the manager change images through this host
sudo scve agent allow-deploy on
# Also allow images from another registry or repository
sudo scve agent allow-deploy on --image-from registry.corp/shop

# Take it back
sudo scve agent allow-deploy off
sudo scve agent kubernetes off
```

- **The kubeconfig** must belong to root, and only root may write to the file and its directory. Give its account no more than it needs: `get` and `list` for Deployments, StatefulSets, DaemonSets and Pods, `patch` for the three workload kinds, and `delete` for Pods if you deploy StatefulSets.
- **Where images may come from:** without `--image-from`, only from the repository that the container already uses. The gateway checks this itself, so a manager in the wrong hands cannot bring a foreign image into the cluster. Give a registry or a path in it, without a tag: `registry.corp:5000`, `registry.corp/shop`, `docker.io/library/nginx`. Everything below it is allowed too. You can repeat the option, and later calls add to the list. `allow-deploy off` clears it. Putting the previous image back is always allowed.
- **Enrolling again** or changing the kubeconfig or context turns deployments off until you allow them again.
- **What leaves the host:** names, images, pod counts and states. No environment variables, secrets or annotations.

Open **Patching & rollback → Kubernetes**. Workloads are reported every 5 minutes, with the open findings of each image when an agent reported containers with that image; otherwise the number is shown as not known.

1. Choose **Deploy image**, enter the fixed image and start it. Administrators can do this, and remediators for the hosts of their teams. No plan or schedule starts a deployment.
2. Watch the steps. The same checks and refusals apply as for `scve k8s redeploy`, and scve puts the previous image back when the new one does not stay healthy.
3. **Put the previous image back** undoes the latest finished deployment of a workload.

- **A gateway handles one deployment at a time.** The others wait and show how many come first. That time does not count, up to 4 hours; otherwise a deployment that has not begun after 15 minutes expires. It can be cancelled until it begins, not afterwards.
- The emergency stop prevents new deployments, also of a previous image.
- **If putting the previous image back failed**, or a workload is not healthy for another reason, choose **Deploy image** there, enter an image that works and confirm that it is a repair. The scve of the gateway must be v0.9 or later. A repair cannot be undone, because the image before it was broken.
- If somebody changed the image after the last report, the gateway refuses and changes nothing.
- If the agent is interrupted, it puts the previous image back when it starts again. If it finds a change that is not its own, it leaves the workload alone and asks a person to look.

---

## 9. Troubleshooting

Common `scve doctor` failures and warnings, and how to fix them:

| Check output | Cause | What to do |
|---|---|---|
| `FAIL Operating system · -` | Unsupported distribution or unreadable `os-release` | Check `/etc/os-release` (or `--root`). Confirm the host runs Debian, Ubuntu, RHEL, Rocky Linux, or AlmaLinux. |
| `WARN Automatic updaters (...) may change packages outside scve.` | Another automatic updater (`unattended-upgrades`, `apt-daily-upgrade.timer`, `dnf-automatic.timer`, `dnf-automatic-install.timer`, or `yum-cron`) is active | Disable the other updater if you want scve to manage patching exclusively, or coordinate schedules so packages are not changed outside scve. |
| `FAIL Installed packages · 0` (dpkg) | Cannot read `/var/lib/dpkg/status` | Check file path and read permissions on `/var/lib/dpkg/status` (or `--root`). |
| `FAIL Installed packages · 0` (RPM) | Scanning a non-`/` `--root` without an RPM list | Export the list with `rpm -qa --qf '%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n'` and save it as `rpm-qa.txt` under `--root` (for `doctor`), or pass `--rpm-list FILE` to `scve scan`. |
| `FAIL Data directory · ...` | Data directory is not writable | Run with write access to `/var/lib/scve`, or specify a writable directory with `--data DIR` or `SCVE_DATA`. |
| `FAIL Vulnerability database` | Missing OSV, KEV, or EPSS data for this release | Run `scve db update` (online) or `scve db import PATH` (offline) for this host's ecosystem. |
| `WARN Last update ... > 48 h ago` | Vulnerability data is older than 2 days | Refresh the data with `scve db update` or import a newer bundle with `scve db import`. |
| `FAIL` or `WARN` on enabled repositories / `Unknown` location | Repository config error, no enabled repos, or unexpanded variable in URL | Check `/etc/apt/sources.list*` or `/etc/yum.repos.d/*.repo`. If an internal repo is labeled `External`, pass `--internal-suffix <domain>` to `scve scan` and `scve fix`. |
| `WARN Local repository indexes · 0` | Package manager cache is empty | Refresh the local cache (`sudo apt-get update` or `sudo dnf makecache`). |
| `WARN Skipped ...primary.xml.zst` | RPM cache uses Zstandard compression | Unpack the `.zst` file if you need `scve scan` to read that index locally. |
| `FAIL https://...` (network check) | No outbound HTTPS access or proxy misconfiguration | Check firewall and proxy settings (`HTTPS_PROXY`), or run `scve doctor --offline` on air-gapped hosts and use `scve db import`. |

### Staged rollouts

- **No plan appears:**
  - **Policy is `off` for that priority:** By default, `normal` is `off`. Check global `by_priority` and the host group's override on **Patch policy**.
  - **Fix is only in external/official repositories while `external` is `false`:** Either import the fixed package into an internal repository (see **Repositories & import**) or enable **Allow external repositories** (`"external": true`) in **Patch policy**.
  - **No host allows patching:** Enable patching on the target hosts (`sudo scve agent allow-patch on`) and make sure they have reported inventory.
  - **Previous plan rejected or stopped for the same target:** A rejected or stopped plan stands until a newer fixed version appears (or, after a halt, until its holds are cleared).
- **Host skipped (`skipped`):**
  - **`allow_patch` is off:** The host shows `Patching is not enabled on this host.` Run `sudo scve agent allow-patch on` on that server.
  - **Agent is too old or has no pinned `server_key`:** Agents enrolled before signed jobs were supported (or reporting `engine: none`) cannot take jobs. Upgrade `scve` on the host and re-enroll it with a new enrollment token (`--allow-patch`).
  - **Already fixed by another updater (or manually):** After the next inventory report, the host no longer needs the target version and is marked `skipped`.
  - **Package missing from allowed repositories (`needs-import`):** Import the fixed version into the host's internal repository (or allow external repositories if appropriate) and refresh the host's package cache (`apt-get update` / `dnf makecache`).
- **Plan stays waiting (`approved` or hosts stay `pending`):**
  - **Maintenance window is closed (or `start_after` is in the future):** Check the group's `window` (`days`, `start`, `end`, `tz`) on **Patch policy** and any scheduled UTC start time on the plan.
  - **`max_parallel` is reached:** Other hosts in the same group already have `sent` or `running` jobs across this or other plans. Jobs dispatch as soon as a slot frees up (or set `max_parallel` to `0` for unlimited).
  - **Previous ring is not done yet:** Ring `n+1` waits until every host in ring `n` (including Canary) finishes its full soak period (`done`) or is `skipped`.
  - **Emergency stop is active or host is busy:** Check whether the top red **Emergency stop is active** banner is shown, or whether the host is currently running a job from another plan.

### Other common issues

- **`scve fix` refuses with `/etc/scve/checks.json` error:** Ensure the file is valid JSON with only supported keys, owned by `root`, and not writable by group or others (`sudo chown root:root /etc/scve/checks.json && sudo chmod 600 /etc/scve/checks.json`).
- **`scve fix` refuses because of an unfinished transaction:** Run `scve tx list` to see the interrupted transaction, then run `sudo scve rollback <tx-id>` (or `sudo scve rollback --last`) to complete recovery before starting a new patch.
- **`scve agent enroll` fails on self-signed server TLS:** Pass `--fingerprint <SHA256>` using the fingerprint printed by `scve serve` at startup.
- **An enrolled host does not appear in the manager:** A new manager has no vulnerability data and cannot check hosts yet. The manager shows **Hosts waiting for vulnerability data** at the top of every screen: press **Update from the internet**, or **Import an archive** in an air-gapped network. The host appears within about a minute after the data arrives. If there is no such notice, `journalctl -u scve-agent` on the host says why its inventory was not delivered.
- **`scve-server` does not start after a change:** `journalctl -u scve-server -n 20` shows the reason. `permission denied` for a certificate or key means that the user `scve-server` cannot read it: see [Run it as a service](#run-it-as-a-service).
- **A deployment is refused because of its image source:** allow it on the gateway with `sudo scve agent allow-deploy on --image-from REGISTRY/PATH`.
- **`scve serve` says that `signing.key` is missing:** hosts only accept jobs that are signed with this key. Take the file from a backup. Without a backup, create a new key and enroll every host again: `openssl rand -base64 32 | sudo install -m 0600 -o scve-server -g scve-server /dev/stdin /var/lib/scve-server/signing.key`.
- **`scve serve` refuses to start because of `signing.key` permissions:** Restrict permissions on `<data>/signing.key` with `chmod 0600 signing.key` in the server data directory.

---

## 10. Licence

scve is open source under the **Apache License 2.0** (`https://www.apache.org/licenses/LICENSE-2.0`).

Summary:

- **Permitted:** Anyone may use, modify, distribute and sell scve, also as part of another product or service.
- **When you distribute it:** Include the licence text and the `NOTICE` file, keep the copyright notices, and mark the files that you changed. The licence gives no right to use the name scve as a trademark.
- **Software by others:** `THIRD_PARTY_NOTICES.txt` in every download lists the open source software that scve contains, with its licences. Include it as well when you distribute scve.
- **Warranty:** The software is provided "as is", without warranty or liability.
- **Earlier versions:** Releases up to v0.10.0-beta.2 were published under the PolyForm Internal Use License 1.0.0.
