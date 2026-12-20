#!/usr/bin/env bash
set -euo pipefail
if ! docker pull "$IMAGE"; then
  echo "::error::Cannot pull $IMAGE. Check that this tag exists for linux/amd64 and the registry is reachable."
  exit 1
fi
docker build --build-arg "IMAGE=$IMAGE" -t scve-distro test/distros

# Downloaded artifacts lose their executable bits.
chmod +x "$RUNNER_TEMP/bin/scve"
find "$RUNNER_TEMP/bin/internal" -type f -name '*.test' -exec chmod +x {} +
docker run -d --name scve-test --privileged --cgroupns=host \
  -v /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /run --tmpfs /run/lock --tmpfs /tmp \
  -v "$GITHUB_WORKSPACE:/src:ro" -v "$RUNNER_TEMP/bin:/bin-scve:ro" \
  -v "$RUNNER_TEMP/results:/results" scve-distro

for ((i=0; i<90; i++)); do
  # degraded is a valid boot even though systemctl returns non-zero.
  state=$(timeout 5 docker exec scve-test systemctl is-system-running 2>/dev/null || true)
  case "$state" in
    running|degraded) echo "systemd is $state"; exit 0 ;;
  esac
  [[ $(docker inspect -f '{{.State.Running}}' scve-test) == true ]] || break
  sleep 1
done
echo "::error::systemd failed to boot in $IMAGE (last state: ${state:-unavailable})"
docker exec scve-test systemctl list-jobs --no-pager || true
exit 1
