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

platform="${ANDROID_PLATFORM:-android-34}"
build_tools="${ANDROID_BUILD_TOOLS_VERSION:-34.0.0}"
export ANDROID_PLATFORM="$platform"
export ANDROID_BUILD_TOOLS_VERSION="$build_tools"
export ANDROID_JAR="${ANDROID_JAR:-$ANDROID_HOME/platforms/$platform/android.jar}"
export ANDROID_D8_JAR="${ANDROID_D8_JAR:-$ANDROID_HOME/build-tools/$build_tools/lib/d8.jar}"

printf 'sdk.dir=%s\n' "${ANDROID_HOME//\\//}" > android/local.properties

( cd android && ./gradlew --no-daemon assembleRelease )

mkdir -p dist/android
cp android/app/build/outputs/apk/release/app-release.apk dist/android/hush-app.apk
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum dist/android/hush-app.apk > dist/android/hush-app.apk.sha256
else
  shasum -a 256 dist/android/hush-app.apk > dist/android/hush-app.apk.sha256
fi
