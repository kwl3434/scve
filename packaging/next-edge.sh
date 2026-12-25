#!/bin/sh
# Print the next edge tag (vX.Y.Z-beta.N) from the tags in this repository.
#
# X.Y.Z is the version being prepared: the base of the newest pre-release if
# that version has no stable release yet and is newer than the newest stable
# release; otherwise the newest stable release with the minor version raised
# (v1.2.3 -> v1.3.0). N continues the beta numbers of that base.
#
# next-edge.sh --unreleased only says whether HEAD needs an edge version. It
# fails, with the reason, when a version with HEAD exists already or when
# nothing that ends up in the packages has changed since the last version.
set -eu
if [ "${1:-}" = --unreleased ]; then
  tag=$(git tag -l 'v*' --contains HEAD --sort=creatordate | head -n1)
  if [ -n "$tag" ]; then
    echo "This commit is already released: $tag"
    exit 1
  fi
  last=$(git describe --tags --match 'v*' --abbrev=0 HEAD 2>/dev/null || true)
  if [ -n "$last" ] && git diff --quiet "$last" HEAD -- cmd internal api web packaging go.mod go.sum ':(exclude)*_test.go'; then
    echo "Nothing in the packages has changed since $last."
    exit 1
  fi
  exit 0
fi
stable=$(git tag -l 'v*' | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -n1 || true)
pre=$(git tag -l 'v*-*' | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+-' | sort -V | tail -n1 || true)
pre_base=${pre%%-*}

newer() { # $1 is newer than $2 (both vX.Y.Z)
  [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -n1)" = "$1" ]
}

if [ -n "$pre" ] && ! git rev-parse -q --verify "refs/tags/$pre_base" >/dev/null &&
   { [ -z "$stable" ] || newer "$pre_base" "$stable"; }; then
  base=$pre_base
elif [ -n "$stable" ]; then
  IFS=. read -r major minor _ <<EOF
${stable#v}
EOF
  base="v$major.$((minor + 1)).0"
else
  base=v0.1.0
fi

n=$(git tag -l "$base-beta.*" | sed -n "s/^$base-beta\.\([0-9][0-9]*\)$/\1/p" | sort -n | tail -n1)
echo "$base-beta.$(( ${n:-0} + 1 ))"
