#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

: "${ANDROID_HOME:?ANDROID_HOME must point at the Android SDK}"
ANDROID_NDK_HOME="${ANDROID_NDK_HOME:-$ANDROID_HOME/ndk/30.0.16248370}"
if [ ! -d "$ANDROID_NDK_HOME" ]; then
  echo "ANDROID_NDK_HOME does not exist: $ANDROID_NDK_HOME" >&2
  exit 1
fi
export ANDROID_SDK_ROOT="$ANDROID_HOME"
export ANDROID_NDK_HOME
export ANDROID_NDK_ROOT="$ANDROID_NDK_HOME"

export ANDROID_PLATFORM="${ANDROID_PLATFORM:-android-34}"
export ANDROID_BUILD_TOOLS_VERSION="${ANDROID_BUILD_TOOLS_VERSION:-34.0.0}"
export ANDROID_JAR="${ANDROID_JAR:-$ANDROID_HOME/platforms/$ANDROID_PLATFORM/android.jar}"
export ANDROID_D8_JAR="${ANDROID_D8_JAR:-$ANDROID_HOME/build-tools/$ANDROID_BUILD_TOOLS_VERSION/lib/d8.jar}"

printf 'sdk.dir=%s\n' "${ANDROID_HOME//\\//}" > android/local.properties

rm -f android/app/build/outputs/apk/release/app-release*.apk
( cd android && ./gradlew --no-daemon assembleRelease )

mkdir -p dist/android
apk="android/app/build/outputs/apk/release/app-release.apk"
[ -f "$apk" ] || apk="android/app/build/outputs/apk/release/app-release-unsigned.apk"
cp "$apk" dist/android/hush-app.apk
cargo tree --locked --prefix none --manifest-path crates/app-client-android/Cargo.toml > dist/android/dependencies-hush-android.txt
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum dist/android/hush-app.apk dist/android/dependencies-hush-android.txt
else
  shasum -a 256 dist/android/hush-app.apk dist/android/dependencies-hush-android.txt
fi > dist/android/SHA256SUMS-android.txt
