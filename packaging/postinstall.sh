#!/bin/sh
# Services are installed but never started or enabled here: the agent needs
# `scve agent enroll` first and the server needs `scve serve init-admin`.
# Running services notice the new program and continue as it (internal/handover).
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
	systemctl daemon-reload >/dev/null 2>&1 || true
fi
exit 0
