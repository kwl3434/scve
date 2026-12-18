**English** · [한국어](../ko/README.md) · [日本語](../ja/README.md)

# scve User Manual

## 1. What scve does

scve helps system administrators and security officers find, prioritize, and patch vulnerable packages on Linux servers.

What scve does today:

- **Finds vulnerable packages.** Reads installed packages (`dpkg`, `rpm`, or a CycloneDX JSON SBOM) and matches them against OSV vulnerability data.
- **Ranks findings by urgency.** Uses CISA KEV (exploited in the wild), FIRST EPSS (exploit probability), and CVSS scores to mark each finding as `urgent`, `high`, or `normal` with a due date.
- **Checks repository availability.** Inspects the server's configured `apt` or `dnf`/`yum` repositories and local package caches to show whether a fix is already in an internal repository, only in an external repository, or needs to be imported.
- **Patches and rolls back on one server.** Previews changes, saves previous package versions, installs updates from allowed repositories, restarts affected services, checks service health over a soak period, and automatically rolls back when a check fails.
- **Provides a manager server and agents.** Collects host inventories over HTTPS into a central web manager (English, Korean, and Japanese) with role-based access, team ownership, exceptions, notifications, and an audit log.
- **Works in air-gapped networks.** Vulnerability data can be imported from offline archives instead of downloaded from the internet.

### Planned

- **Ringed rollouts from the manager server:** Planned.
- **Network relay (`scve relay`):** Planned.
- **Windows host support:** Planned.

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
- **Language:** CLI output supports English (`en`), Korean (`ko`), and Japanese (`ja`). Pass `--lang en|ko|ja`, or set `SCVE_LANG`, `LC_ALL`, `LC_MESSAGES`, or `LANG`.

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

The server stores its SQLite database in `<data>/scve.db` and its vulnerability data in `<data>/vulndb`. Update or import vulnerability data in the web manager (**Administration → Vulnerability data**) to automatically re-match all hosts, or populate `<data>/vulndb` directly with the CLI:

```sh
scve db update --data /var/lib/scve-server/vulndb --ecosystem Ubuntu:24.04:LTS --ecosystem AlmaLinux:9
```

### Enroll and run an agent

1. Sign in to the web manager (`https://<server>:8443`) as an administrator.
2. Open **Administration → Tokens** and click **New enrollment token** (valid for 24 hours, single use, optional host group). Copy the token immediately; it is shown only once.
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

This saves the server URL, per-host token, and pinned fingerprint to `/etc/scve/agent.json` (mode `0600`).

4. Verify enrollment and run the agent:

```sh
# Check enrollment
sudo scve agent status

# Send one inventory report and exit
sudo scve agent run --once

# Run continuously (default interval: 6h, with jitter and retry backoff)
sudo scve agent run --interval 6h
```

### User roles

- **Security Officer (`admin`):** Full access to all screens, hosts, users, teams, tokens, policies, notifications, and vulnerability data.
- **Remediator (`remediator`):** Can view and act only on hosts assigned to teams they belong to. Cannot open Administration or Audit log, change a host's owner team, or create all-hosts exceptions.
- **Auditor (`auditor`):** Read-only access across all screens, including Administration and Audit log.

### Web manager pages

| Page | Purpose |
|---|---|
| **Today** | Daily overview of open urgent findings, past-due findings, packages waiting for import, exceptions expiring within 24 hours, and the urgent queue grouped by package upgrade. |
| **Risk overview** | 30-day open findings trend by priority, average time to fix versus policy targets, past-due hosts list, and CSV/JSON export of findings. |
| **CVE detail** | Search and inspect a single CVE: affected package, fixed version, earliest due date, vendor advisories, list of affected hosts, and recording a policy exception. |
| **Upgrades** | All open findings grouped by package upgrade (ecosystem, package, fixed version) so teams can see which upgrades fix the most CVEs and hosts at once. |
| **Assets** | Managed hosts list with summary counts and filters. Selecting a host opens a side panel with host details, vulnerable packages, configured repositories, installed packages, group/owner team settings, and host removal. |
| **Repositories & import** | Repositories reported by hosts and a list of fixed packages missing from internal repositories, with CSV download for internal repository import. |
| **Exceptions** | Manage time-limited CVE exceptions (per host or all hosts) with a required expiry date and audit reason. Active exceptions stop matching findings from counting as open. |
| **Administration** | Manage **Users**, **Teams**, **Tokens** (enrollment and `read`/`act` API tokens), **Policy** (High EPSS threshold and priority deadlines), **Notifications** (Webhook, Slack, SMTP email targets and delivery failures), and **Vulnerability data** (online update or `.zip` archive upload). |
| **Audit log** | Reverse-chronological log of every change (time, actor, Web/API channel, action, target, and detail). |

---

## 8. Troubleshooting

Common `scve doctor` failures and warnings, and how to fix them:

| Check output | Cause | What to do |
|---|---|---|
| `FAIL Operating system · -` | Unsupported distribution or unreadable `os-release` | Check `/etc/os-release` (or `--root`). Confirm the host runs Debian, Ubuntu, RHEL, Rocky Linux, or AlmaLinux. |
| `FAIL Installed packages · 0` (dpkg) | Cannot read `/var/lib/dpkg/status` | Check file path and read permissions on `/var/lib/dpkg/status` (or `--root`). |
| `FAIL Installed packages · 0` (RPM) | Scanning a non-`/` `--root` without an RPM list | Export the list with `rpm -qa --qf '%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n'` and save it as `rpm-qa.txt` under `--root` (for `doctor`), or pass `--rpm-list FILE` to `scve scan`. |
| `FAIL Data directory · ...` | Data directory is not writable | Run with write access to `/var/lib/scve`, or specify a writable directory with `--data DIR` or `SCVE_DATA`. |
| `FAIL Vulnerability database` | Missing OSV, KEV, or EPSS data for this release | Run `scve db update` (online) or `scve db import PATH` (offline) for this host's ecosystem. |
| `WARN Last update ... > 48 h ago` | Vulnerability data is older than 2 days | Refresh the data with `scve db update` or import a newer bundle with `scve db import`. |
| `FAIL` or `WARN` on enabled repositories / `Unknown` location | Repository config error, no enabled repos, or unexpanded variable in URL | Check `/etc/apt/sources.list*` or `/etc/yum.repos.d/*.repo`. If an internal repo is labeled `External`, pass `--internal-suffix <domain>` to `scve scan` and `scve fix`. |
| `WARN Local repository indexes · 0` | Package manager cache is empty | Refresh the local cache (`sudo apt-get update` or `sudo dnf makecache`). |
| `WARN Skipped ...primary.xml.zst` | RPM cache uses Zstandard compression | Unpack the `.zst` file if you need `scve scan` to read that index locally. |
| `FAIL https://...` (network check) | No outbound HTTPS access or proxy misconfiguration | Check firewall and proxy settings (`HTTPS_PROXY`), or run `scve doctor --offline` on air-gapped hosts and use `scve db import`. |

### Other common issues

- **`scve fix` refuses with `/etc/scve/checks.json` error:** Ensure the file is valid JSON with only supported keys, owned by `root`, and not writable by group or others (`sudo chown root:root /etc/scve/checks.json && sudo chmod 600 /etc/scve/checks.json`).
- **`scve fix` refuses because of an unfinished transaction:** Run `scve tx list` to see the interrupted transaction, then run `sudo scve rollback <tx-id>` (or `sudo scve rollback --last`) to complete recovery before starting a new patch.
- **`scve agent enroll` fails on self-signed server TLS:** Pass `--fingerprint <SHA256>` using the fingerprint printed by `scve serve` at startup.

---

## 9. Licence

scve is licensed under the **PolyForm Internal Use License 1.0.0** (`https://polyformproject.org/licenses/internal-use/1.0.0`).

Summary:

- **Permitted at no cost:** You and your company may use and modify scve for your own internal business operations.
- **Commercial licence required:** You may not distribute scve, sell it, offer it as a service to third parties, or embed it in another product without a separate commercial licence. Contact the author through GitHub (`https://github.com/kwl3434/scve`).
- **Warranty:** The software is provided "as is", without warranty or liability.
