#!/bin/sh
# Distribution-independent real-host test for scve.
# Installs the oldest nginx the host's repositories offer (all binaries of the
# nginx source package at that version), then runs: doctor, scan, fix --plan,
# fix with healthy checks, manual rollback, and fix with a failing check
# (automatic rollback). Prints one RESULT line per step.
# usage: e2e-any.sh   (run as root; nginx listens on port 80, so run hosts one at a time)
T=/mnt/c/Users/kiwon/AppData/Local/Temp/claude/s/621885611514/scratchpad/linuxtest
install -m 755 $T/scve /usr/local/bin/scve
. /etc/os-release
echo "== $PRETTY_NAME"
result() { echo "RESULT $ID-$VERSION_ID $1: $2"; }

# Other updaters would change nginx behind scve's back during the test.
systemctl disable --now -q unattended-upgrades.service apt-daily-upgrade.timer apt-daily.timer dnf-automatic.timer dnf-makecache.timer 2>/dev/null

if command -v apt-get >/dev/null 2>&1; then
  pm=apt
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq >/dev/null 2>&1
  apt-get install -y -qq nginx curl >/dev/null 2>&1
  old=$(apt-cache madison nginx | awk -F'|' '{gsub(/ /,"",$2); print $2}' | tail -1)
  new=$(apt-cache madison nginx | awk -F'|' '{gsub(/ /,"",$2); print $2}' | head -1)
  pkgs=$(dpkg-query -W -f='${binary:Package} ${source:Package}\n' | awk '$2=="nginx"{sub(/:.*/,"",$1); print $1}')
  verof() { dpkg-query -W -f='${Version}' nginx; }
  setold() {
    args=""
    for p in $pkgs; do apt-cache madison "$p" | awk -F'|' '{gsub(/ /,"",$2); print $2}' | grep -qx "$old" && args="$args $p=$old"; done
    apt-get install -y -qq --allow-downgrades $args >/dev/null 2>&1
  }
else
  pm=dnf
  command -v dnf >/dev/null 2>&1 || pm=yum
  $pm -y -q install nginx curl >/dev/null 2>&1
  vers=$($pm -q --showduplicates list available nginx 2>/dev/null; $pm -q list installed nginx 2>/dev/null)
  old=$(echo "$vers" | awk '$1 ~ /^nginx\./{print $2}' | sort -V | head -1)
  new=$(echo "$vers" | awk '$1 ~ /^nginx\./{print $2}' | sort -V | tail -1)
  pkgs=$(rpm -qa --qf '%{NAME} %{SOURCERPM}\n' | awk '$2 ~ /^nginx-[0-9]/{print $1}')
  verof() { rpm -q --qf '%{EPOCHNUM}:%{VERSION}-%{RELEASE}' nginx; }
  setold() {
    v=${old#*:}
    args=""
    for p in $pkgs; do args="$args $p-$v"; done
    $pm -y -q downgrade $args >/dev/null 2>&1 || $pm -y -q install $args >/dev/null 2>&1
  }
fi
echo "package manager: $pm; nginx versions offered: oldest $old, newest $new; packages: $(echo $pkgs)"
systemctl enable -q nginx 2>/dev/null; systemctl restart nginx 2>/dev/null

mkdir -p /etc/scve
cat > /etc/scve/checks.json <<J
{"checks":[{"kind":"unit","unit":"nginx.service"},{"kind":"http","url":"http://127.0.0.1/"}]}
J
chmod 644 /etc/scve/checks.json

scve doctor >/tmp/doctor.txt 2>&1; result doctor "exit $? $(grep -c '^FAIL' /tmp/doctor.txt) FAIL, $(grep -c '^WARN' /tmp/doctor.txt) WARN"
grep -E '^(FAIL|WARN)' /tmp/doctor.txt | head -5
eco=$(grep -o '·.*' /tmp/doctor.txt | head -1 | sed 's/^· //')
if [ ! -f /var/lib/scve/meta.json ] || ! grep -q "$(echo "$eco" | cut -d: -f1)" /var/lib/scve/meta.json 2>/dev/null; then
  scve db update --ecosystem "$eco" >/tmp/db.txt 2>&1; result "db update ($eco)" "exit $?"
fi
scve scan >/tmp/scan.txt 2>&1; result scan "exit $? $(grep -c . /tmp/scan.txt) lines, nginx rows $(grep -c nginx /tmp/scan.txt)"

if [ -z "$old" ] || [ "$old" = "$new" ]; then
  result patch "skipped: only one nginx version ($new) is offered"
  systemctl stop nginx 2>/dev/null
  exit 0
fi

setold; systemctl restart nginx
result "old nginx" "$(verof) $(systemctl is-active nginx) http $(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1/)"
scve fix --plan --package nginx >/tmp/plan.txt 2>&1; result plan "exit $?"
grep -E -- '->|Rollback|Reason|Detail' /tmp/plan.txt | head -6

scve fix --yes --package nginx --soak 20s >/tmp/fix.txt 2>&1; c=$?
result "fix (healthy)" "exit $c -> $(verof) $(systemctl is-active nginx)"
[ $c -ne 0 ] && tail -4 /tmp/fix.txt
if [ $c -eq 0 ]; then
  scve rollback --last --yes >/tmp/rb.txt 2>&1; result "manual rollback" "exit $? -> $(verof) $(systemctl is-active nginx)"
fi

printf '#!/bin/sh\n[ "$(%s)" = "%s" ]\n' "$(command -v dpkg-query >/dev/null && echo "dpkg-query -W -f='\${Version}' nginx" || echo "rpm -q --qf '%{EPOCHNUM}:%{VERSION}-%{RELEASE}' nginx")" "$(verof)" > /usr/local/bin/app-check
chmod 755 /usr/local/bin/app-check
cat > /etc/scve/checks.json <<J
{"checks":[{"kind":"unit","unit":"nginx.service"},{"kind":"command","argv":["/usr/local/bin/app-check"]}]}
J
before=$(verof)
scve fix --yes --package nginx --soak 20s >/tmp/fix2.txt 2>&1; c=$?
result "fix (failing check)" "exit $c -> $(verof) $(systemctl is-active nginx) (expected 4 and $before)"
[ $c -ne 4 ] && tail -4 /tmp/fix2.txt
systemctl stop nginx
