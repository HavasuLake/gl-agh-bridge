#!/bin/sh
# Builds the router package: dist/gl-agh-bridge-<version>-aarch64.tar.gz
set -e
cd "$(dirname "$0")"
VERSION="${1:-0.1.0}"
OUT="dist/gl-agh-bridge-$VERSION-aarch64"

go vet ./...
go test -race -count=1 ./...

rm -rf "$OUT" && mkdir -p "$OUT"
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -buildvcs=false \
	-ldflags "-s -w -X main.version=$VERSION" -o "$OUT/gl-agh-bridge" .
cp files/gl-agh-bridge.init files/gl-agh-bridge.conf.example files/install.sh files/uninstall.sh "$OUT/"
cp README.md LICENSE "$OUT/"
chmod 0755 "$OUT/install.sh" "$OUT/uninstall.sh" "$OUT/gl-agh-bridge.init"
(cd "$OUT" && sha256sum gl-agh-bridge > sha256sums.txt)
tar -C dist --owner=0 --group=0 -czf "$OUT.tar.gz" "$(basename "$OUT")"
echo "built $OUT.tar.gz"
