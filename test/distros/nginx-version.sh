#!/usr/bin/env bash
set -euo pipefail
if command -v dpkg-query >/dev/null; then
  version=$(dpkg-query -W -f='${Version}' nginx)
else
  version=$(rpm -q --qf '%{EPOCHNUM}:%{VERSION}-%{RELEASE}' nginx)
fi
if [[ ${1:-} == check ]]; then
  echo "$version" >> /results/check-versions
  [[ $version == "$(cat /run/nginx-before)" ]]
else
  echo "$version"
fi
