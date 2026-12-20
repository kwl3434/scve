#!/bin/sh
# Stop the services before the binary is removed (not on upgrade).
case "$1" in
	remove|0|purge)
		if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
			systemctl disable --now scve-agent.service scve-server.service >/dev/null 2>&1 || true
		fi
		;;
esac
exit 0
