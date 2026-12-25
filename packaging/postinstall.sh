#!/bin/sh
# Services are installed but never started or enabled here: the agent needs
# `scve agent enroll` first and the server needs `scve serve init-admin`.
# Running services notice the new program and continue as it (internal/handover).

# The manager server runs as its own user. Hosts without systemd-sysusers, such
# as small containers, get it from useradd.
if ! getent passwd scve-server >/dev/null 2>&1; then
	systemd-sysusers /usr/lib/sysusers.d/scve.conf >/dev/null 2>&1 || true
fi
if ! getent passwd scve-server >/dev/null 2>&1; then
	shell=/usr/sbin/nologin
	[ -x "$shell" ] || shell=/sbin/nologin
	useradd --system --user-group --no-create-home --home-dir /var/lib/scve-server \
		--shell "$shell" --comment "scve manager server" scve-server >/dev/null 2>&1 ||
		echo "scve: could not create the user scve-server, which the manager server needs" >&2
fi
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
	systemctl daemon-reload >/dev/null 2>&1 || true
fi
exit 0
