#!/bin/sh
# Build linux binaries, archives and .deb/.rpm packages into $OUT.
# usage: packaging/build.sh VERSION OUT   (VERSION without the leading v)
set -eu
version=$1; out=$2
work=$(mktemp -d)
mkdir -p "$out"
for arch in amd64 arm64; do
  name="scve_${version}_linux_${arch}"
  mkdir -p "$work/$name"
  CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -ldflags "-s -w" -o "$work/$name/scve" ./cmd/scve
  cp LICENSE NOTICE THIRD_PARTY_NOTICES.txt README.md README.ko.md README.ja.md README.zh-TW.md "$work/$name/"
  tar -C "$work" -czf "$out/$name.tar.gz" "$name"
  for fmt in deb rpm; do
    mkdir -p packaging/.build && cp "$work/$name/scve" packaging/.build/scve
    VERSION=$version ARCH=$arch nfpm package --config packaging/nfpm.yaml --packager $fmt --target "$out/"
  done
done
name="scve_${version}_windows_amd64"
mkdir -p "$work/$name"
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o "$work/$name/scve.exe" ./cmd/scve
cp LICENSE NOTICE THIRD_PARTY_NOTICES.txt README.md README.ko.md README.ja.md README.zh-TW.md "$work/$name/"
(cd "$work" && zip -qr "$out/$name.zip" "$name")
rm -rf packaging/.build
# GitHub turns "~" in the name of a release file into ".". Use its names, or
# "sha256sum -c SHA256SUMS" does not find the packages of a beta version.
(
  cd "$out"
  for f in *~*; do
    [ ! -e "$f" ] || mv "$f" "$(printf %s "$f" | tr '~' .)"
  done
  sha256sum * > SHA256SUMS
)
ls -la "$out"
