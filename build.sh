#!/bin/sh
# Builds every release file into dist/. Usage: ./build.sh [version]
# Tests can add settings in EXTRA_LDFLAGS.
set -e
cd "$(dirname "$0")"
mkdir -p dist
build() {
	flags=
	if [ "$1" = windows ]; then flags="-H=windowsgui"; fi # no terminal window
	CGO_ENABLED=0 GOOS=$1 GOARCH=$2 go build -trimpath -ldflags "-s -w -X main.version=${version} $flags $EXTRA_LDFLAGS" -o "dist/$3" .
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

# The app for a double click on a Mac needs macOS's own tools.
[ "$(uname)" = Darwin ] || exit 0
app=dist/app/AllDrop.app/Contents
rm -rf dist/app
mkdir -p $app/MacOS $app/Resources dist/app/icon.iconset
lipo -create -output $app/MacOS/alldrop dist/alldrop-macos-arm64 dist/alldrop-macos-x64
number=$(echo "$version" | sed 's/^v//')
sed "s/VERSION/$number/" assets/Info.plist > $app/Info.plist
for size in 16 32 128 256 512; do
	sips -z $size $size assets/icon.png --out dist/app/icon.iconset/icon_${size}x$size.png > /dev/null
	sips -z $((size * 2)) $((size * 2)) assets/icon.png --out dist/app/icon.iconset/icon_${size}x$size@2x.png > /dev/null
done
iconutil -c icns -o $app/Resources/icon.icns dist/app/icon.iconset
# "-" is a signature without a developer. Without any, macOS calls the app damaged.
codesign --force --sign - dist/app/AllDrop.app
codesign --verify --strict dist/app/AllDrop.app
ditto -c -k --keepParent dist/app/AllDrop.app dist/AllDrop-mac.zip
echo dist/AllDrop-mac.zip
