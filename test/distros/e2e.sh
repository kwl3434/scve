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

# Applications to test, in this order. Override with SCVE_APPS for a
# local run, e.g. SCVE_APPS="nginx curl".
read -ra apps <<< "${SCVE_APPS:-nginx apache openssl curl java node}"
failed=()

# Debian packages start their services on install. Keep them stopped until
# each app is configured, so nginx and apache do not race for port 80.
if command -v apt-get >/dev/null; then
  if [[ -e /usr/sbin/policy-rc.d ]]; then mv /usr/sbin/policy-rc.d /run/policy-rc.d.image; fi
  printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d
  chmod 755 /usr/sbin/policy-rc.d
fi
for app in "${apps[@]}"; do
  bash /src/test/distros/app.sh install "$app" > "/results/$app-install.log" 2>&1 || failed+=("$app")
done
rm -f /usr/sbin/policy-rc.d
if [[ -e /run/policy-rc.d.image ]]; then mv /run/policy-rc.d.image /usr/sbin/policy-rc.d; fi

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

for app in "${apps[@]}"; do
  if [[ " ${failed[*]} " == *" $app "* ]]; then continue; fi
  bash /src/test/distros/app.sh patch "$app" > "/results/$app-patch.log" 2>&1 || failed+=("$app")
done

step=apps
if ((${#failed[@]})); then
  echo "Failed: ${failed[*]}. See <app>-install.log, <app>-patch.log and the other <app>-*.log files." >&2
  exit 1
fi
