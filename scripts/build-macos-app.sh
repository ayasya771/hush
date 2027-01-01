#!/usr/bin/env bash

set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUTPUT_DIR="$ROOT/dist/macos"
TARGET="aarch64-apple-darwin"
MINIMUM_MACOS="14.0"
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -n1 | tr -d '\r')
PACKAGE="hush-${VERSION}-macos-arm64.zip"
DMG="hush-${VERSION}-macos-arm64.dmg"
PKG="hush-${VERSION}-macos-arm64.pkg"

cd "$ROOT"
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT

echo "Building $TARGET"
export MACOSX_DEPLOYMENT_TARGET="$MINIMUM_MACOS"
rustup target add "$TARGET"
cargo build --release --locked -p app-client -p core-relay --target "$TARGET"
TARGET_ROOT="${CARGO_TARGET_DIR:-$ROOT/target}"
RELEASE_DIR="$TARGET_ROOT/$TARGET/release"

APP="$STAGE/hush.app"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$RELEASE_DIR/app-client" "$APP/Contents/MacOS/hush"
cp "$RELEASE_DIR/core-relay" "$APP/Contents/MacOS/hush-relay"
cp "$ROOT/installer/assets/hush.icns" "$APP/Contents/Resources/hush.icns"
cp "$ROOT/LICENSE" "$APP/Contents/Resources/LICENSE"

cat > "$APP/Contents/Info.plist" <<PLIST_EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleDisplayName</key>
    <string>hush</string>
    <key>CFBundleExecutable</key>
    <string>hush</string>
    <key>CFBundleIconFile</key>
    <string>hush</string>
    <key>CFBundleIdentifier</key>
    <string>dev.hush.Hush</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>hush</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>${VERSION}</string>
    <key>CFBundleVersion</key>
    <string>${VERSION}</string>
    <key>LSApplicationCategoryType</key>
    <string>public.app-category.social-networking</string>
    <key>LSMinimumSystemVersion</key>
    <string>${MINIMUM_MACOS}</string>
    <key>NSCameraUsageDescription</key>
    <string>hush uses the camera so the people in your call can see you.</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSLocalNetworkUsageDescription</key>
    <string>hush looks for the people you call on your own network, so you can talk to them directly.</string>
    <key>NSMicrophoneUsageDescription</key>
    <string>hush uses the microphone so the people in your call can hear you.</string>
    <key>NSScreenCaptureUsageDescription</key>
    <string>hush shows your screen or a window to the people in your call, only while you share it.</string>
</dict>
</plist>
PLIST_EOF
plutil -lint "$APP/Contents/Info.plist"

xattr -cr "$APP"
codesign --force --sign - --identifier dev.hush.Hush.relay "$APP/Contents/MacOS/hush-relay"
codesign --force --sign - "$APP"
codesign --verify --deep --strict --verbose=2 "$APP"

rm -rf "$OUTPUT_DIR"
mkdir -p "$OUTPUT_DIR"

ditto -c -k --norsrc --noextattr --noqtn --noacl --keepParent "$APP" "$OUTPUT_DIR/$PACKAGE"

DMG_ROOT="$STAGE/dmg"
mkdir -p "$DMG_ROOT"
ditto "$APP" "$DMG_ROOT/hush.app"
ln -s /Applications "$DMG_ROOT/Applications"
hdiutil create -volname "hush" -srcfolder "$DMG_ROOT" -ov -format UDZO "$OUTPUT_DIR/$DMG"
hdiutil verify "$OUTPUT_DIR/$DMG"

PKG_ROOT="$STAGE/pkg"
mkdir -p "$PKG_ROOT/Applications"
ditto "$APP" "$PKG_ROOT/Applications/hush.app"
pkgbuild --root "$PKG_ROOT" --identifier dev.hush.Hush.pkg --version "$VERSION" --install-location / --ownership recommended "$OUTPUT_DIR/$PKG"
pkgutil --payload-files "$OUTPUT_DIR/$PKG" > "$STAGE/pkg-files.txt"
grep -q 'Applications/hush.app/Contents/MacOS/hush$' "$STAGE/pkg-files.txt"

cargo tree --locked --prefix none --target "$TARGET" > "$OUTPUT_DIR/dependencies-hush-macos-arm64.txt"
(cd "$OUTPUT_DIR" && shasum -a 256 "$PACKAGE" "$DMG" "$PKG" > SHA256SUMS-macos.txt)
echo "Created $OUTPUT_DIR/$PACKAGE, $DMG and $PKG"
