#!/bin/sh
# Build the osm binary with its version stamped from git (tag + HEAD).
# Usage: ./build.sh [output]   (default: ./osm, which ~/.local/bin/osm links to)
set -e
cd "$(dirname "$0")"
VER=$(git -C .. describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT=$(git -C .. rev-parse --short HEAD 2>/dev/null || echo "")
go build -trimpath -ldflags "-s -w -X main.version=$VER -X main.commit=$COMMIT" -o "${1:-osm}" ./cmd/osm
echo "osm $VER ($COMMIT) -> ${1:-osm}"
