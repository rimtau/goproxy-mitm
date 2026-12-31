#!/usr/bin/env bash
# Build các file của một bản Release vào thư mục $1: file chạy cho từng loại chip và SHA256SUMS.
set -euo pipefail

out=${1:?usage: build-release.sh OUTDIR}
mkdir -p "$out"
out=$(cd "$out" && pwd)
cd "$(dirname "$0")/.."

files=()
for arch in amd64 arm64; do
  file=goproxy-mitm-linux-$arch
  CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -ldflags='-s -w' -o "$out/$file" ./cmd/proxy
  files+=("$file")
done
cd "$out"
sha256sum "${files[@]}" > SHA256SUMS
