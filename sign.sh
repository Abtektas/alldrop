#!/bin/sh
# Signs a release, so that installed AllDrops accept it as an update, and makes
# it public. GitHub's workflow leaves each release as a draft until then.
#
# It builds the programs again from the commit that is checked out here, and puts
# them in the place of GitHub's. So nobody can get a program signed by changing
# the draft. Look at the commit first: what it holds is what gets signed.
#
# Usage, on a Mac with Go, with the tag checked out: ./sign.sh v1.2.3
#
# It runs on the maker's own computer, because the private key must not be on
# GitHub: someone who takes over the account could otherwise send a program to
# everyone who uses AllDrop. If the key is lost, installed AllDrops accept no
# more updates and need a new download by hand. So keep a copy in a safe place.
set -e
version=$1
key=${ALLDROP_KEY:-$HOME/.ssh/alldrop_update}
repo=${ALLDROP_REPO:-Abtektas/alldrop}
echo "$version" | grep -Eqx 'v[0-9]+\.[0-9]+\.[0-9]+' || { echo "Usage: $0 v1.2.3" >&2; exit 1; }
cd "$(dirname "$0")"

# Only this key fits the public one in the program.
public=$(ssh-keygen -y -f "$key" | cut -d ' ' -f 2)
[ -n "$public" ] && grep -qF "\"$public\"" update.go || { echo "$key is not the key in update.go" >&2; exit 1; }

[ "$(uname)" = Darwin ] || { echo "The Mac app can only be built on a Mac" >&2; exit 1; }
[ -z "$(git status --porcelain)" ] || { echo "There are changes that are not committed" >&2; exit 1; }
[ "$(git rev-parse HEAD)" = "$(git rev-parse "refs/tags/$version^{commit}")" ] || { echo "$version is not checked out" >&2; exit 1; }
[ "$(gh release view "$version" --repo "$repo" --json isDraft --jq .isDraft)" = true ] || { echo "GitHub has no draft of $version" >&2; exit 1; }

rm -rf dist
unset EXTRA_LDFLAGS GOFLAGS
GOTOOLCHAIN=go1.27.5+auto ./build.sh "$version"
rm -r dist/app
(cd dist && shasum -a 256 -- * > SHA256SUMS)

dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
{ echo "$version"; cat dist/SHA256SUMS; } > "$dir/update.txt"
ssh-keygen -q -Y sign -f "$key" -n alldrop-update "$dir/update.txt"
cat "$dir/update.txt.sig" >> "$dir/update.txt"
gh release upload "$version" dist/* "$dir/update.txt" --repo "$repo" --clobber
gh release edit "$version" --repo "$repo" --draft=false --latest
