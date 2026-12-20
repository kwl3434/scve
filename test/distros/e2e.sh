#!/usr/bin/env bash
# Run only inside the disposable systemd container.
set -euo pipefail
export LC_ALL=C SCVE_LANG=en DEBIAN_FRONTEND=noninteractive
umask 022
step=setup
result() {
  printf '| %s | %s |\n' "$step" "$1" | tee -a /results/steps.md
}
trap 'rc=$?; if ((rc)); then result "FAILED (exit $rc)"; fi' EXIT
install -m 755 /bin-scve/scve /usr/local/bin/scve

run_scve() {
  local expected=$1 rc=0 log="/results/$step.log"
  shift
  scve "$@" > "$log" 2>&1 || rc=$?
  if grep -Eq 'panic:|fatal error:|runtime stack:|goroutine [0-9]+ \[|runtime/debug.Stack\(' "$log"; then
    echo "Unexpected Go crash in $step" >&2
    exit 1
  fi
  if (( rc != expected )); then
    echo "$step exited $rc, expected $expected. See $step.log." >&2
    exit 1
  fi
}

case "$1" in
  unsupported)
    step=doctor
    run_scve 3 doctor --offline
    grep -q '^FAIL Operating system .*use a supported Linux distribution' /results/doctor.log
    result 'passed (unsupported OS)'
    step=scan
    run_scve 3 scan
    grep -Fq 'Cannot identify a supported Linux release' /results/scan.log
    result 'passed (unsupported OS)'
    exit 0
    ;;
  supported) ;;
  *) echo 'Expected supported or unsupported' >&2; exit 1 ;;
esac

step=nginx
old='' new=''
if command -v apt-get >/dev/null; then
  apt-cache madison nginx | awk -F'|' '/ Packages[[:space:]]*$/ {gsub(/ /,"",$2); print $2}' > /results/versions
  # madison lists binary versions in descending Debian version order.
  new=$(head -n1 /results/versions)
  old=$(tail -n1 /results/versions)
  if [[ -n $old ]]; then
    # Discover the distro's split packages (e.g. nginx-core on Jammy).
    apt-get install -y --no-install-recommends "nginx=$new"
    dpkg-query -W -f='${binary:Package} ${source:Package}\n' |
      awk '$2 == "nginx" {print $1}' > /results/nginx-packages
    pins=()
    while read -r pkg; do pins+=("$pkg=$old"); done < /results/nginx-packages
    apt-get install -y --allow-downgrades --no-install-recommends "${pins[@]}"
  fi
else
  # repoquery succeeds with no rows for an absent package. Repository
  # errors must fail the job, including mirrors DNF would normally skip.
  dnf -q --setopt='*.skip_if_unavailable=False' repoquery --available \
    --arch=x86_64 --qf '%{name} %{epoch}:%{version}-%{release}' nginx |
    awk '$1 == "nginx" {sub(/^\(none\):/, "0:", $2); print $2}' | sort -Vu > /results/versions
  old=$(head -n1 /results/versions)
  new=$(tail -n1 /results/versions)
  if [[ -n $old ]]; then
    if [[ $old != "$new" ]]; then
      dnf -y install dnf-plugins-core  # scve uses dnf download for rollback
    fi
    dnf -y --setopt=install_weak_deps=False install "nginx-$old"
  fi
fi

check_nginx() {
  local actual
  actual=$(bash /src/test/distros/nginx-version.sh)
  echo "nginx $actual (expected $1)"
  [[ $actual == "$1" ]]
  systemctl is-active --quiet nginx.service
  curl -fsS --max-time 5 http://127.0.0.1/ -o /dev/null
}

if [[ -n $old ]]; then
  systemctl restart nginx.service
  check_nginx "$old"
  result "installed $old (newest $new)"
else
  result 'not in enabled repositories'
fi

# The fresh container has no vulnerability data yet. Only this FAIL is
# expected, and after db update even that failure must disappear.
step=preflight
run_scve 3 doctor --offline
[[ $(grep '^FAIL' /results/preflight.log) == "FAIL Vulnerability database "* ]]
[[ $(grep -c '^FAIL' /results/preflight.log) == 1 ]]
eco=$(sed -n 's/^OK Operating system · //p' /results/preflight.log)
[[ -n $eco ]]
result 'expected missing database'

step=db-update
run_scve 0 db update --ecosystem "$eco"
result "passed ($eco)"
step=doctor
run_scve 0 doctor
if grep -q '^FAIL' /results/doctor.log; then exit 1; fi
result passed
step=scan
run_scve 0 scan
result passed

step=patch
if [[ -z $old ]]; then
  result 'skipped (nginx unavailable in enabled repositories)'
  exit 0
elif [[ $old == "$new" ]]; then
  result "skipped (only nginx $old available)"
  exit 0
fi

mkdir -p /etc/scve
cat > /etc/scve/checks.json <<'JSON'
{"checks":[{"kind":"unit","unit":"nginx.service"},{"kind":"http","url":"http://127.0.0.1/"}]}
JSON
step=plan
run_scve 0 fix --plan --package nginx
check_nginx "$old"
result passed
step=fix
run_scve 0 fix --yes --package nginx --soak 20s
check_nginx "$new"
result "passed ($new)"

# Successful manual rollback and successful automatic rollback both exit 4.
step=rollback
run_scve 4 rollback --last --yes
check_nginx "$old"
result "passed ($old)"

# Pass before installation and after restoration. Record the version seen
# by the command to distinguish this rollback from an installation error.
step=automatic-rollback
printf '%s\n' "$old" > /run/nginx-before
cat > /etc/scve/checks.json <<'JSON'
{"checks":[{"kind":"unit","unit":"nginx.service"},{"kind":"command","argv":["/bin/bash","/src/test/distros/nginx-version.sh","check"]}]}
JSON
run_scve 4 fix --yes --package nginx --soak 20s
grep -Fxq "$new" /results/check-versions
grep -Fq 'A health check failed after the install' /results/automatic-rollback.log
check_nginx "$old"
result "passed (exit 4, restored $old)"
