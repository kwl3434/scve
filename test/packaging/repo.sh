#!/usr/bin/env bash
# repo.sh   test packaging/update-repo.sh with real packages and a throwaway key
#
# Needs nfpm, apt-ftparchive, createrepo_c, rpm, rpmsign and gpg. Run it from
# the top folder of the repository. It changes nothing outside a temporary folder.
set -euo pipefail
tmp=$(mktemp -d)
trap 'gpgconf --homedir "$tmp/gpg" --kill all 2>/dev/null || true; rm -rf "$tmp"' EXIT
mkdir -m 700 "$tmp/gpg"
export GNUPGHOME=$tmp/gpg
gpg --batch --quiet --passphrase '' --quick-gen-key 'scve test <test@example.invalid>' rsa3072 sign 1d
PKG_GPG_FPR=$(gpg --with-colons --list-keys | awk -F: '$1 == "fpr" {print $10; exit}')
export PKG_GPG_FPR
fail() { echo "FAIL: $*" >&2; exit 1; }
same() { [[ $2 == "$3" ]] || fail "$1: got <$2>, want <$3>"; }

# The real package definition with another program in it.
mkdir -p "$tmp/src/packaging/.build"
cp -r packaging/. "$tmp/src/packaging/"
cp LICENSE NOTICE THIRD_PARTY_NOTICES.txt "$tmp/src/"
echo '#!/bin/sh' > "$tmp/src/packaging/.build/scve"
packages() { # VERSION DIR
  mkdir -p "$2"
  for arch in amd64 arm64; do
    for fmt in deb rpm; do
      (cd "$tmp/src" && VERSION=$1 ARCH=$arch nfpm package --config packaging/nfpm.yaml --packager $fmt --target "$2/" >/dev/null)
    done
  done
  # GitHub renames release files like this.
  for f in "$2"/*~*; do [[ ! -e $f ]] || mv "$f" "$(dirname "$f")/$(basename "$f" | tr '~' .)"; done
}
site=$tmp/site
release() { # CHANNEL VERSION
  rm -rf "$tmp/in"
  packages "$2" "$tmp/in"
  KEEP_STABLE=3 KEEP_EDGE=2 sh packaging/update-repo.sh "$1" "$tmp/in" "$site" > "$tmp/log" 2>&1 || { cat "$tmp/log"; fail "release $2"; }
}
pool() { find "$site/apt/pool/$1" "$site/rpm/$1" -maxdepth 1 -name '*.deb' -o -maxdepth 1 -name '*.rpm' | xargs -rn1 basename | sort | xargs; }
apt_index() { sed -n 's/^Version: //p' "$site/apt/dists/$1/main/binary-$2/Packages" | sort -V | xargs; }
rpm_index() { gzip -dc "$site/rpm/$1"/repodata/*-primary.xml.gz | grep -o 'ver="[^"]*" rel' | cut -d'"' -f2 | sort -Vu | xargs; }

# 0.10.0 is newer than 0.9.0, and 1.0.0-rc.1 newer than every 1.0.0-beta.
for v in 0.8.0 0.9.0 0.10.0; do release stable "$v"; done
same "nothing to remove yet" "$(apt_index stable amd64)" "0.8.0 0.9.0 0.10.0"
release stable 0.11.0
for v in 1.0.0-beta.9 1.0.0-beta.10 1.0.0-rc.1; do release edge "$v"; done

for arch in amd64 arm64; do
  same "apt stable $arch" "$(apt_index stable $arch)" "0.9.0 0.10.0 0.11.0"
  same "apt edge $arch" "$(apt_index edge $arch)" "1.0.0~beta.10 1.0.0~rc.1"
done
same "rpm stable" "$(rpm_index stable)" "0.9.0 0.10.0 0.11.0"
same "rpm edge" "$(rpm_index edge)" "1.0.0~beta.10 1.0.0~rc.1"
same "edge files" "$(pool edge)" "scve-1.0.0.beta.10-1.aarch64.rpm scve-1.0.0.beta.10-1.x86_64.rpm scve-1.0.0.rc.1-1.aarch64.rpm scve-1.0.0.rc.1-1.x86_64.rpm scve_1.0.0.beta.10_amd64.deb scve_1.0.0.beta.10_arm64.deb scve_1.0.0.rc.1_amd64.deb scve_1.0.0.rc.1_arm64.deb"
same "stable files" "$(pool stable | wc -w)" 12
grep -q '"message":"v0.11.0"' "$site/badges/stable.json" || fail "stable badge: $(cat "$site/badges/stable.json")"
grep -q '"message":"v1.0.0-rc.1"' "$site/badges/edge.json" || fail "edge badge: $(cat "$site/badges/edge.json")"

for ch in stable edge; do
  gpg --quiet --verify "$site/apt/dists/$ch/InRelease" 2>/dev/null || fail "signature of apt $ch"
  gpg --quiet --verify "$site/rpm/$ch/repodata/repomd.xml.asc" "$site/rpm/$ch/repodata/repomd.xml" 2>/dev/null || fail "signature of rpm $ch"
  # Every file in the index is there, and has the size that the index names.
  while read -r file size; do
    same "size of $file" "$(stat -c %s "$site/apt/$file")" "$size"
  done < <(awk '/^Filename:/ {f = $2} /^Size:/ {print f, $2}' "$site/apt/dists/$ch/main/binary-amd64/Packages")
done

# A run without new packages (release.yml started by hand) keeps everything.
before=$(pool stable; pool edge)
KEEP_STABLE=3 KEEP_EDGE=2 sh packaging/update-repo.sh edge "$tmp/none" "$site" >/dev/null 2>&1 || fail "run without packages"
same "run without packages" "$(pool stable; pool edge)" "$before"

# A repository that GitHub Pages would not publish, and settings that would
# remove everything, are refused.
head -c 3000000 /dev/urandom > "$site/large"
if LIMIT_MB=1 sh packaging/update-repo.sh edge "$tmp/none" "$site" > "$tmp/log" 2>&1; then fail "too large, but accepted"; fi
grep -q 'keep fewer versions' "$tmp/log" || { cat "$tmp/log"; fail "no reason given"; }
for n in 0 '' x -1; do
  if [[ -n $n ]] && KEEP_EDGE=$n sh packaging/update-repo.sh edge "$tmp/none" "$site" >/dev/null 2>&1; then fail "KEEP_EDGE=$n accepted"; fi
done
[[ -n $(pool edge) ]] || fail "packages removed by a refused run"
echo "PACKAGE REPOSITORY TEST PASSED"
