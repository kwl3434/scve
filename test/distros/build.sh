#!/usr/bin/env bash
set -euo pipefail
export GOOS=linux GOARCH=amd64 CGO_ENABLED=0
out=$1
mkdir -p "$out"
go build -o "$out/scve" ./cmd/scve

# Preserve package paths even when two packages have the same basename.
go list -f '{{.ImportPath}} {{if or .TestGoFiles .XTestGoFiles}}test{{else}}build{{end}}' ./internal/... > "$out/packages"
: > "$out/tests"
while read -r pkg kind; do
  path="internal/${pkg#*/internal/}"
  mkdir -p "$out/$(dirname "$path")"
  go test -c -o "$out/$path.test" "./$path"
  # Go compiles packages without tests but emits no executable for them.
  if [[ $kind == test ]]; then
    test -s "$out/$path.test"
    echo "$path" >> "$out/tests"
  fi
done < "$out/packages"
test -s "$out/tests"
