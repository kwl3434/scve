#!/usr/bin/env bash
# app.sh install APP   install the oldest version the repositories offer
# app.sh patch APP     plan, fix, manual rollback, automatic rollback
#
# APP is one of nginx, apache, openssl, curl, java, node. Run only inside the
# disposable systemd container (see e2e.sh). install saves what patch needs
# in /results/apps/APP.env.
set -euo pipefail
export LC_ALL=C SCVE_LANG=en DEBIAN_FRONTEND=noninteractive
umask 022
action=$1 app=$2
mkdir -p /results/apps
state=/results/apps/$app.env
step="$app: $action"
result() {
  printf '| %s | %s |\n' "$step" "$1" | tee -a /results/steps.md
}
trap 'rc=$?; if ((rc)); then result "FAILED (exit $rc)"; fi' EXIT

apt=false
if command -v apt-get >/dev/null; then apt=true; fi

# Versions of binary package $1 in the enabled repositories, oldest first.
offers() {
  if $apt; then
    # madison lists binary versions in descending Debian version order.
    apt-cache madison "$1" | awk -F'|' '/ Packages[[:space:]]*$/ {gsub(/ /,"",$2); print $2}' |
      tac | awk '!seen[$0]++'
  else
    # repoquery succeeds with no rows for an absent package. Repository
    # errors must fail the job, including mirrors DNF would normally skip.
    dnf -q --setopt='*.skip_if_unavailable=False' repoquery --available \
      --arch=x86_64,noarch --qf '%{name} %{epoch}:%{version}-%{release}' "$1" |
      awk -v n="$1" '$1 == n {sub(/^\(none\):/, "0:", $2); print $2}' | sort -Vu
  fi
}

# First package of the arguments the repositories offer.
pick() {
  local p
  for p; do
    if [[ -n $(offers "$p") ]]; then echo "$p"; return; fi
  done
}

# pkg: binary package whose version is checked. unit/url: a service and the
# page it serves. cmd: a command that must keep working after the change.
pkg='' unit='' url='' cmd=() note=''
case $app in
  nginx)
    pkg=nginx unit=nginx.service url=http://127.0.0.1/ ;;
  apache)
    # Port 8080, so it runs next to nginx.
    if $apt; then pkg=apache2 unit=apache2.service; else pkg=httpd unit=httpd.service; fi
    url=http://127.0.0.1:8080/ ;;
  openssl)
    pkg=openssl cmd=(/usr/bin/openssl dgst -sha256 /etc/hostname) ;;
  curl)
    pkg=curl
    if ! $apt && rpm -q curl-minimal >/dev/null 2>&1; then pkg=curl-minimal; fi
    cmd=(/usr/bin/curl -fsS -o /dev/null file:///etc/hostname) ;;
  java)
    # The newest LTS each release offers: 17 on Debian 12, 21 on newer ones.
    if $apt; then
      pkg=$(pick openjdk-21-jre-headless openjdk-17-jre-headless openjdk-25-jre-headless)
    else
      pkg=$(pick java-21-openjdk-headless java-17-openjdk-headless java-25-openjdk-headless)
    fi
    cmd=(/usr/bin/java -version) ;;
  node)
    # RHEL 8 and 9 ship old default nodejs streams with one version each.
    # Enable the newest stream instead: more versions to patch, and scve
    # must stay inside the enabled stream. Releases without modules (DNF5,
    # Debian, Ubuntu) use their own nodejs.
    if [[ $action == install ]] && ! $apt; then
      stream=$(dnf -q module list nodejs 2>/dev/null |
        awk '$1 == "nodejs" && $2 ~ /^[0-9]+$/ {print $2}' | sort -n | tail -n1 || true)
      if [[ -n $stream ]]; then
        dnf -y module reset nodejs
        dnf -y module enable "nodejs:$stream"
        note=" (module stream nodejs:$stream)"
      fi
    fi
    pkg=nodejs cmd=(/usr/bin/node -e 'process.exit(0)') ;;
  *) echo "Unknown app $app" >&2; exit 1 ;;
esac

version() { bash /src/test/distros/pkg-version.sh "$pkg"; }

check_app() {
  local actual
  actual=$(version)
  echo "$app: $pkg $actual (expected $1)"
  [[ $actual == "$1" ]]
  if [[ -n $unit ]]; then
    systemctl is-active --quiet "$unit"
    curl -fsS --max-time 5 "$url" -o /dev/null
  fi
  if ((${#cmd[@]})); then "${cmd[@]}" > /dev/null 2>&1; fi
}

run_scve() {
  local expected=$1 rc=0 log="/results/$app-$name.log"
  shift
  scve "$@" > "$log" 2>&1 || rc=$?
  if grep -Eq 'panic:|fatal error:|runtime stack:|goroutine [0-9]+ \[|runtime/debug.Stack\(' "$log"; then
    echo "Unexpected Go crash in $app-$name" >&2
    exit 1
  fi
  if [[ " $expected " != *" $rc "* ]]; then
    echo "$app-$name exited $rc, expected $expected. See $app-$name.log." >&2
    exit 1
  fi
  last=$rc
}

# The scve health checks for this app, plus extra JSON check objects.
write_checks() {
  local checks=() a argv=''
  if [[ -n $unit ]]; then
    checks+=("{\"kind\":\"unit\",\"unit\":\"$unit\"}" "{\"kind\":\"http\",\"url\":\"$url\"}")
  fi
  if ((${#cmd[@]})); then
    for a in "${cmd[@]}"; do argv+="${argv:+,}\"$a\""; done
    checks+=("{\"kind\":\"command\",\"argv\":[$argv]}")
  fi
  checks+=("$@")
  mkdir -p /etc/scve
  local IFS=,
  printf '{"checks":[%s]}\n' "${checks[*]}" > /etc/scve/checks.json
}

install_app() {
  local versions=/results/apps/$app.versions old new src
  if [[ -z $pkg ]]; then
    printf 'pkg=\n' > "$state"
    result 'not in enabled repositories'
    return
  fi
  offers "$pkg" > "$versions"
  old=$(head -n1 "$versions")
  new=$(tail -n1 "$versions")
  if [[ -z $old ]]; then
    printf 'pkg=%q\nold=\n' "$pkg" > "$state"
    result "$pkg not in enabled repositories"
    return
  fi
  # Install, then move every installed binary package of the same source
  # (libssl3 with openssl, apache2-bin with apache2, ...) to the oldest
  # version, as one transaction.
  local moves=() name ver
  if $apt; then
    apt-get install -y --no-install-recommends "$pkg=$new"
    src=$(dpkg-query -W -f='${source:Package}' "$pkg")
    while read -r name ver; do
      if [[ $ver != "$old" ]]; then moves+=("$name=$old"); fi
    done < <(dpkg-query -W -f='${binary:Package} ${source:Package} ${Version}\n' |
      awk -v s="$src" '$2 == s {print $1, $3}')
    if ((${#moves[@]})); then
      apt-get install -y --allow-downgrades --no-install-recommends "${moves[@]}"
    fi
  else
    dnf -y --setopt=install_weak_deps=False install "$pkg"
    src=$(rpm -q --qf '%{SOURCERPM}' "$pkg" | sed -E 's/-[^-]+-[^-]+\.src\.rpm$//')
    # Packages of one source can have their own versions (npm 6.14.11 and
    # nodejs 10.24.0 on RHEL 8), so each one moves to its build from the
    # source RPM of the oldest $pkg.
    local old_srpm want
    old_srpm=$(dnf -q repoquery --qf '%{sourcerpm}' "$pkg-${old#0:}" | awk 'NR == 1')
    [[ -n $old_srpm ]]
    while read -r name ver; do
      want=$(dnf -q repoquery --available --qf '%{epoch}:%{version}-%{release} %{sourcerpm}' "$name" |
        awk -v s="$old_srpm" '!found && $2 == s {sub(/^\(none\):/, "0:", $1); print $1; found = 1}')
      if [[ -z $want ]]; then
        echo "No build of $name from $old_srpm" >&2
        exit 1
      fi
      if [[ $ver != "$want" ]]; then moves+=("$name-${want#0:}"); fi
    done < <(rpm -qa --qf '%{NAME} %{EPOCHNUM}:%{VERSION}-%{RELEASE} %{SOURCERPM}\n' |
      awk -v s="$src" '{x=$3; sub(/-[^-]+-[^-]+\.src\.rpm$/, "", x)} x == s {print $1, $2}')
    if ((${#moves[@]})); then
      dnf -y --setopt=install_weak_deps=False downgrade "${moves[@]}"
    fi
    if [[ $old != "$new" ]]; then
      dnf -y install dnf-plugins-core  # scve uses dnf download for rollback
    fi
  fi

  if [[ $app == apache ]]; then
    if $apt; then
      sed -i 's/^Listen 80$/Listen 8080/' /etc/apache2/ports.conf
      sed -i 's/<VirtualHost \*:80>/<VirtualHost *:8080>/' /etc/apache2/sites-enabled/000-default.conf
    else
      sed -i 's/^Listen 80$/Listen 8080/' /etc/httpd/conf/httpd.conf
    fi
    # RHEL's httpd answers / with 403 when there is no index page.
    if [[ ! -e /var/www/html/index.html ]]; then
      echo scve > /var/www/html/index.html
    fi
  fi
  if [[ -n $unit ]]; then
    systemctl enable "$unit" >/dev/null 2>&1 || true
    systemctl restart "$unit"
  fi
  check_app "$old"
  printf 'pkg=%q\nsrc=%q\nold=%q\nnew=%q\n' "$pkg" "$src" "$old" "$new" > "$state"
  result "$pkg $old (newest $new)$note"
}

patch_app() {
  local pkg_saved old='' new='' src='' patched name
  pkg_saved=$pkg
  # shellcheck disable=SC1090
  source "$state"
  if [[ -z ${pkg:-} || -z $old ]]; then
    result 'skipped (not installed)'
    return
  fi
  [[ $pkg == "$pkg_saved" ]]
  if [[ $old == "$new" ]]; then
    result "skipped (only $pkg $old available)"
    return
  fi

  write_checks
  name=plan
  run_scve '0 2' fix --plan --package "$src"
  check_app "$old"
  if ((last == 2)); then
    # Newer versions exist, but none fixes a finding scve knows about.
    result "nothing to fix in $old (exit 2, see $app-plan.log)"
    return
  fi

  name=fix
  run_scve 0 fix --yes --package "$src" --soak 20s
  patched=$(version)
  [[ $patched != "$old" ]]
  grep -Fxq "$patched" "/results/apps/$app.versions"
  check_app "$patched"

  # Successful manual rollback and successful automatic rollback both exit 4.
  name=rollback
  run_scve 4 rollback --last --yes
  check_app "$old"

  # The check passes before the install and after restoration. The recorded
  # version tells this rollback apart from an installation error.
  name=automatic-rollback
  printf '%s\n' "$old" > "/run/scve-before-$pkg"
  rm -f "/results/check-versions-$pkg"
  write_checks "{\"kind\":\"command\",\"argv\":[\"/bin/bash\",\"/src/test/distros/pkg-version.sh\",\"$pkg\",\"check\"]}"
  run_scve 4 fix --yes --package "$src" --soak 20s
  grep -Fxq "$patched" "/results/check-versions-$pkg"
  grep -Fq 'A health check failed after the install' "/results/$app-automatic-rollback.log"
  check_app "$old"
  result "passed: $old → $patched, manual and automatic rollback"
}

case $action in
  install) install_app ;;
  patch) patch_app ;;
  *) echo 'Expected install or patch' >&2; exit 1 ;;
esac
