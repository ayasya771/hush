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
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || date +%s)}"
export CARGO_INCREMENTAL=0
REMAP="--remap-path-prefix=$root=/src"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="${CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS:-} $REMAP"
export CARGO_TARGET_X86_64_LINUX_ANDROID_RUSTFLAGS="${CARGO_TARGET_X86_64_LINUX_ANDROID_RUSTFLAGS:-} $REMAP"

printf 'sdk.dir=%s\n' "${ANDROID_HOME//\\//}" > android/local.properties

rm -rf android/app/src/main/jniLibs android/app/build/outputs/apk/release/app-*.apk
( cd android && ./gradlew --no-daemon assembleRelease )

rm -rf dist/android && mkdir -p dist/android
apk_arm64="android/app/build/outputs/apk/release/app-arm64-v8a-release.apk"
[ -f "$apk_arm64" ] || apk_arm64="android/app/build/outputs/apk/release/app-arm64-v8a-release-unsigned.apk"
cp "$apk_arm64" dist/android/hush-app.apk
apk_x64="android/app/build/outputs/apk/release/app-x86_64-release.apk"
[ -f "$apk_x64" ] || apk_x64="android/app/build/outputs/apk/release/app-x86_64-release-unsigned.apk"
cp "$apk_x64" dist/android/hush-app-x86_64.apk
cargo tree --locked --prefix none --manifest-path crates/app-client-android/Cargo.toml > dist/android/dependencies-hush-android.txt
(
  cd dist/android
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum hush-app.apk hush-app-x86_64.apk dependencies-hush-android.txt
  else
    shasum -a 256 hush-app.apk hush-app-x86_64.apk dependencies-hush-android.txt
  fi > SHA256SUMS-android.txt
)
