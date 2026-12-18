#!/usr/bin/env sh
# Download two small open-source APKs from the androguard test suite (Apache-2.0)
# into tests/fixtures/apks so the integration tests run. They are not committed.
set -eu
dest="$(dirname "$0")/../tests/fixtures/apks"
mkdir -p "$dest"
base="https://raw.githubusercontent.com/androguard/androguard/master/tests/data/APK"
for f in TestActivity.apk a2dp.Vol_137.apk; do
  curl -fsSL -o "$dest/$f" "$base/$f"
  echo "fetched $f"
done
