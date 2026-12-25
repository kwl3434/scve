#!/usr/bin/env bash
# run.sh OLD NEW   upgrade a running manager and agent from package OLD to NEW
# without a restart. Changes this machine: run as root on a disposable one
# that boots systemd and has no scve.
#
# Checks: both services keep their PID and run the new version, no request to
# the manager fails meanwhile, a sign-in survives, the agent keeps reporting.
# After a restart the manager runs as its own user and still has its data.
set -euo pipefail
old=$1 new=$2 port=${PORT:-8443}
url=https://127.0.0.1:$port drop=/etc/systemd/system/scve-server.service.d
for p in /usr/bin/scve /etc/scve /var/lib/scve /var/lib/scve-server; do
  [[ ! -e $p ]] || { echo "$p exists: this test would delete it" >&2; exit 1; }
done
tmp=$(mktemp -d)
finish() {
  rc=$?
  touch "$tmp/stop"; wait || true
  if ((rc)); then journalctl -u scve-server -u scve-agent --no-pager -n 40 || true; fi
  systemctl disable --now scve-agent scve-server >/dev/null 2>&1 || true
  if command -v apt-get >/dev/null; then dpkg -P scve; else rpm -e scve; fi >/dev/null 2>&1 || true
  rm -rf "$tmp" "$drop" /var/lib/scve-server /var/lib/scve /etc/scve
  userdel scve-server 2>/dev/null || true
  exit $rc
}
trap finish EXIT
put() { if command -v apt-get >/dev/null; then dpkg -i "$1"; else rpm -U --oldpackage --replacepkgs "$1"; fi; }
pid() { systemctl show -p MainPID --value "$1"; }
running() { "/proc/$(pid "$1")/exe" version; }
json() { sed -n "s/.*\"$1\":\"\\([^\"]*\\)\".*/\\1/p"; }

put "$old"
mkdir "$drop"
printf '[Service]\nExecStart=\nExecStart=/usr/bin/scve serve --data /var/lib/scve-server --listen :%s\n' "$port" > "$drop/port.conf"
systemctl daemon-reload
systemctl start scve-server
for _ in $(seq 60); do curl -ksf "$url/" -o /dev/null && break; sleep 1; done
systemctl stop scve-server
# Without vulnerability data the manager does not accept inventories.
eco=$(/usr/bin/scve doctor --offline --lang en | sed -n 's/^OK Operating system · //p') || true
/usr/bin/scve db update --data /var/lib/scve-server/vulndb --ecosystem "$eco" >/dev/null
pw=$(head -c 24 /dev/urandom | base64)
python3 - "$pw" <<'PY'
import os, pty, sys, time
pid, fd = pty.fork()
if pid == 0:
    os.execv('/usr/bin/scve', ['scve', 'serve', 'init-admin', '--data', '/var/lib/scve-server'])
os.read(fd, 1000); os.write(fd, b'admin\n'); time.sleep(1); os.write(fd, sys.argv[1].encode() + b'\n')
try:
    while os.read(fd, 1000): pass
except OSError: pass
sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
PY
systemctl start scve-server
for _ in $(seq 60); do curl -ksf "$url/" -o /dev/null && break; sleep 1; done
printf '{"name":"admin","password":"%s"}' "$pw" > "$tmp/login"
csrf=$(curl -ksf -c "$tmp/jar" -H 'Content-Type: application/json' -d @"$tmp/login" "$url/api/v1/session" | json csrf_token)
[[ -n $csrf ]]
curl -ksf -b "$tmp/jar" "$url/api/v1/me" -o /dev/null
token=$(curl -ksf -b "$tmp/jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -d '{"kind":"enroll"}' "$url/api/v1/tokens" | json token)
[[ -n $token ]]
fp=$(journalctl -u scve-server --no-pager -o cat | grep -oE '[0-9a-f]{64}' | tail -n1)
/usr/bin/scve agent enroll --server "$url" --token "$token" --fingerprint "$fp"
systemctl start scve-agent
# The agent only changes version when idle: wait for its first inventory.
for _ in $(seq 60); do
  curl -ksf --max-time 60 -b "$tmp/jar" "$url/api/v1/hosts" | grep -q '"agent_version":"[^"]' && break
  sleep 2
done
sleep 10
server=$(pid scve-server) agent=$(pid scve-agent)
before=$(running scve-server)

# New connections all the time, four at once.
for n in 1 2 3 4; do
  (while [[ ! -e $tmp/stop ]]; do
    if curl -ks --max-time 60 -o /dev/null -w '%{http_code} %{time_total}\n' "$url/" >> "$tmp/requests.$n"; then :; else echo "error $?" >> "$tmp/requests.$n"; fi
  done) &
done
sleep 2
put "$new"
want=$(/usr/bin/scve version)
[[ $want != "$before" ]]
for _ in $(seq 60); do
  [[ $(running scve-server) == "$want" && $(running scve-agent) == "$want" ]] && break
  sleep 2
done
sleep 5
touch "$tmp/stop"; wait
echo "manager: $before -> $(running scve-server), PID $server -> $(pid scve-server)"
echo "agent: $(running scve-agent), PID $agent -> $(pid scve-agent)"
[[ $(running scve-server) == "$want" && $(running scve-agent) == "$want" ]]
[[ $(pid scve-server) == "$server" && $(pid scve-agent) == "$agent" ]]
cat "$tmp"/requests.* | awk '{n++; if ($1 != "200") {bad++; print "failed:", $0} if ($2 > max) max = $2}
  END {printf "%d requests, %d failed, slowest %.2f s\n", n, bad, max; exit bad > 0 || n < 50}'
curl -ksf -b "$tmp/jar" "$url/api/v1/me" -o /dev/null
echo "still signed in"

owned() { [[ -z $(find /var/lib/scve-server ! -user scve-server) ]] || { find /var/lib/scve-server ! -user scve-server -ls; return 1; }; }
systemctl restart scve-server
for _ in $(seq 60); do curl -ksf "$url/" -o /dev/null && break; sleep 1; done
[[ $(stat -c %U "/proc/$(pid scve-server)") == scve-server ]]
owned
# Sessions are only handed over to a new version, not kept over a restart.
curl -ksf -c "$tmp/jar" -H 'Content-Type: application/json' -d @"$tmp/login" "$url/api/v1/session" -o /dev/null
# A command of root must not leave files that the manager cannot read.
/usr/bin/scve db update --data /var/lib/scve-server/vulndb --ecosystem "$eco" >/dev/null
owned
curl -ksf -b "$tmp/jar" "$url/api/v1/hosts" -o "$tmp/hosts"
grep -q '"agent_version":"[^"]' "$tmp/hosts"
echo "after a restart: user scve-server, same password, same hosts"

# Back up the running manager, lose its data, restore it. The agent goes on.
/usr/bin/scve serve backup "$tmp/backup.tar.gz"
owned
[[ $(stat -c '%U %a' "$tmp/backup.tar.gz") == "root 600" ]]
curl -ksf -b "$tmp/jar" "$url/api/v1/me" -o /dev/null
systemctl stop scve-server
rm -rf /var/lib/scve-server
/usr/bin/scve serve restore "$tmp/backup.tar.gz" --data /var/lib/scve-server
/usr/bin/scve db update --data /var/lib/scve-server/vulndb --ecosystem "$eco" >/dev/null
systemctl start scve-server
for _ in $(seq 60); do curl -ksf "$url/" -o /dev/null && break; sleep 1; done
owned
curl -ksf -c "$tmp/jar" -H 'Content-Type: application/json' -d @"$tmp/login" "$url/api/v1/session" -o /dev/null
curl -ksf -b "$tmp/jar" "$url/api/v1/emergency-stop" -o "$tmp/stop.json"
grep -q '"on":true' "$tmp/stop.json"
seen() { curl -ksf -b "$tmp/jar" "$url/api/v1/hosts" | sed -n 's/.*"last_seen":"\([^"]*\)".*/\1/p'; }
last=$(seen)
systemctl restart scve-agent
for _ in $(seq 60); do [[ $(seen) != "$last" ]] && break; sleep 2; done
[[ $(seen) != "$last" ]]
echo "restored from a backup: same password, same agent, emergency stop on"
echo "UPGRADE TEST PASSED"
