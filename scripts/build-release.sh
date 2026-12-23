#!/usr/bin/env bash
# Build the release archives and their checksums into dist/.
# Usage: scripts/build-release.sh v0.1.0
set -Eeuo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
version="${1:?usage: scripts/build-release.sh <version>}"
if [[ ! "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]]; then
  echo "version must look like v1.2.3, got: $version" >&2
  exit 1
fi
if [ -e dist ]; then
  echo "dist/ already exists; remove it first" >&2
  exit 1
fi

mkdir dist
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do
  os="${target%/*}"
  arch="${target#*/}"
  name="mcp-gateway_${version#v}_${os}_${arch}"
  binary=mcp-gateway
  if [ "$os" = windows ]; then
    binary=mcp-gateway.exe
  fi
  mkdir -p "dist/$name/configs"
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath \
    -ldflags="-s -w -X main.version=$version" -o "dist/$name/$binary" ./cmd/gateway
  cp LICENSE README.md "dist/$name/"
  cp configs/policy.example.json "dist/$name/configs/"
  if [ "$os" = windows ]; then
    (cd dist && zip -qr "$name.zip" "$name")
  else
    tar -C dist -czf "dist/$name.tar.gz" "$name"
  fi
  rm -r "dist/${name:?}"
done
(cd dist && sha256sum -- *.tar.gz *.zip >checksums.txt)
