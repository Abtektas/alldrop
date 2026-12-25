#!/bin/sh
# Signs a release, so that installed AllDrops accept it as an update, and makes
# it public. GitHub's workflow leaves each release as a draft until then.
#
# Usage: ./sign.sh v1.2.3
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

dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
gh release download "$version" --repo "$repo" --dir "$dir"
(cd "$dir" && shasum -a 256 -c SHA256SUMS)
{ echo "$version"; cat "$dir/SHA256SUMS"; } > "$dir/update.txt"
ssh-keygen -q -Y sign -f "$key" -n alldrop-update "$dir/update.txt"
cat "$dir/update.txt.sig" >> "$dir/update.txt"
gh release upload "$version" "$dir/update.txt" --repo "$repo"
gh release edit "$version" --repo "$repo" --draft=false --latest
