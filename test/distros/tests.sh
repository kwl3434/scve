#!/usr/bin/env bash
set -euo pipefail
test -s /bin-scve/tests
# Docker mounts /tmp noexec; some tests run a program they write.
export TMPDIR=/var/tmp
failed=0
while read -r pkg; do
  echo "Testing $pkg" | tee -a /results/tests.log
  if ! (cd "/src/$pkg" && "/bin-scve/$pkg.test" -test.timeout=10m) </dev/null 2>&1 | tee -a /results/tests.log; then
    echo "Failed: $pkg" >&2
    failed=1
  fi
done < /bin-scve/tests
exit "$failed"
