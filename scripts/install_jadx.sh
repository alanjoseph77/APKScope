#!/usr/bin/env sh
# Install the jadx CLI into ./tools/jadx (or $1) and print the PATH line to add.
set -eu
version="${JADX_VERSION:-1.5.7}"
dest="${1:-$(pwd)/tools/jadx}"
mkdir -p "$dest"
tmp="$(mktemp -d)"
curl -fsSL -o "$tmp/jadx.zip" "https://github.com/skylot/jadx/releases/download/v${version}/jadx-${version}.zip"
unzip -q -o "$tmp/jadx.zip" -d "$dest"
rm -rf "$tmp"
chmod +x "$dest/bin/jadx"
echo "jadx $version installed. Add it to PATH:"
echo "  export PATH=\"$dest/bin:\$PATH\""
