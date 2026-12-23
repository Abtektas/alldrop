#!/bin/sh
# Builds every release file into dist/. Usage: ./build.sh [version]
set -e
cd "$(dirname "$0")"
mkdir -p dist
build() {
	CGO_ENABLED=0 GOOS=$1 GOARCH=$2 go build -trimpath -ldflags "-s -w -X main.version=${version}" -o "dist/$3" .
	echo "dist/$3"
}
version=${1:-dev}
build windows amd64 alldrop-windows-x64.exe
build windows arm64 alldrop-windows-arm64.exe
build darwin arm64 alldrop-macos-arm64
build darwin amd64 alldrop-macos-x64
build linux amd64 alldrop-linux-x64
build linux arm64 alldrop-linux-arm64
build linux arm alldrop-linux-arm
