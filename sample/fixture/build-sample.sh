#!/bin/sh
set -eu
cd "$(dirname "$0")"
tools="$ANDROID_HOME/build-tools/37.0.0"
android="$ANDROID_HOME/platforms/android-37.1/android.jar"
apk=../shared/src/commonMain/composeResources/files/summit.apk
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
"$tools/aapt2" compile --dir res -o "$tmp/resources.zip"
"$tools/aapt2" link -I "$android" --manifest AndroidManifest.xml -A assets "$tmp/resources.zip" -o "$apk"
javac --release 11 -cp "$android" -d "$tmp" MainActivity.java Trail.java
for name in MainActivity Trail; do
    mkdir "$tmp/$name"
    "$tools/d8" --min-api 24 --lib "$android" --output "$tmp/$name" "$tmp/io/github/deanalvero/apkatlas/fixture/$name.class"
done
for bits in 32 64; do
    gcc -m"$bits" -Os -s -shared -fPIC -nostdlib -Wl,--build-id=none -o "$tmp/trail$bits.so" trail.c
done
python3 - "$apk" "$tmp" <<'PY'
import pathlib, sys, zipfile
root = pathlib.Path(sys.argv[2])
with zipfile.ZipFile(sys.argv[1], "a") as apk:
    for source, name, method in [
        ("MainActivity/classes.dex", "classes.dex", zipfile.ZIP_DEFLATED),
        ("Trail/classes.dex", "classes2.dex", zipfile.ZIP_STORED),
        ("trail32.so", "lib/x86/libtrail.so", zipfile.ZIP_DEFLATED),
        ("trail64.so", "lib/x86_64/libtrail.so", zipfile.ZIP_DEFLATED),
    ]:
        apk.writestr(zipfile.ZipInfo(name), (root / source).read_bytes(), compress_type=method)
PY
