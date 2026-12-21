#!/usr/bin/env bash
# pkg-version.sh PKG          print the installed version of binary package PKG
# pkg-version.sh PKG check    health check for automatic rollback: record the
#                             version and pass only if it is still the version
#                             in /run/scve-before-PKG
set -euo pipefail
pkg=$1
if command -v dpkg-query >/dev/null; then
  version=$(dpkg-query -W -f='${Version}' "$pkg")
else
  version=$(rpm -q --qf '%{EPOCHNUM}:%{VERSION}-%{RELEASE}' "$pkg")
fi
if [[ ${2:-} == check ]]; then
  echo "$version" >> "/results/check-versions-$pkg"
  [[ $version == "$(cat "/run/scve-before-$pkg")" ]]
else
  echo "$version"
fi
