#!/bin/sh
set -eu
cd "$(dirname "$0")"
aapt="$ANDROID_HOME/build-tools/37.0.0/aapt2"
tmp=$(mktemp -d)
trap 'rm -f "$tmp/resources.zip"; rmdir "$tmp"' EXIT
"$aapt" compile --dir res -o "$tmp/resources.zip"
"$aapt" link -I "$ANDROID_HOME/platforms/android-37.1/android.jar" \
    --manifest AndroidManifest.xml -A assets "$tmp/resources.zip" \
    -o ../shared/src/commonMain/composeResources/files/summit.apk
