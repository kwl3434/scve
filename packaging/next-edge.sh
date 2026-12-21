#!/bin/sh
# Print the next edge tag (vX.Y.Z-beta.N) from the tags in this repository.
#
# X.Y.Z is the version being prepared: the base of the newest pre-release if
# that version has no stable release yet and is newer than the newest stable
# release; otherwise the newest stable release with the minor version raised
# (v1.2.3 -> v1.3.0). N continues the beta numbers of that base.
set -eu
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
