#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Build two disposable, unsigned inputs. Neither contains a real ad library.
set -euo pipefail
: "${ANDROID_HOME:?Android SDK required}" "${REVERSELAB_JADX_JAR:?JADX jar required}" "${JAVA_HOME:?JDK required}"
repo=$(cd "$(dirname "$0")/.." && pwd)
build_tools=$(find "$ANDROID_HOME/build-tools" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -1)
platform=$(find "$ANDROID_HOME/platforms" -name android.jar | sort -V | tail -1)
test -x "$build_tools/d8" && test -r "$platform"
export REVERSELAB_AAPT2="$build_tools/aapt2"
work=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/reverselab.XXXXXXXX")
cd "$work"
mkdir samples
export REVERSELAB_SAMPLES="$work/samples"
cat > AndroidManifest.xml <<'XML'
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="org.example.reverselab">
  <uses-permission android:name="android.permission.INTERNET" />
  <application android:hasCode="false">
    <activity android:name=".MainActivity" />
  </application>
</manifest>
XML
"$REVERSELAB_AAPT2" link -I "$platform" --manifest AndroidManifest.xml -o samples/empty.apk
cat > ReverseLabFixture.java <<'JAVA'
package com.google.android.gms.ads;
public final class ReverseLabFixture {}
JAVA
"$JAVA_HOME/bin/javac" --release 11 -d . ReverseLabFixture.java
"$build_tools/d8" --min-api 24 --lib "$platform" --output . com/google/android/gms/ads/ReverseLabFixture.class
cp samples/empty.apk samples/marker.apk
zip -q samples/marker.apk classes.dex
sha256sum samples/*.apk > hashes
node "$repo/bin/reverselab.mjs" doctor
node "$repo/bin/reverselab.mjs" apk empty.apk > result.json
node "$repo/scripts/check-android.mjs"
sha256sum --check hashes
