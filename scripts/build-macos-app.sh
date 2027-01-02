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
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$ROOT" log -1 --format=%ct 2>/dev/null || date +%s)}"
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$ROOT=/hush"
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
cp "$ROOT/THIRD-PARTY-NOTICES.md" "$APP/Contents/Resources/THIRD-PARTY-NOTICES.md"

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
    <key>CFBundleURLTypes</key>
    <array>
        <dict>
            <key>CFBundleURLName</key>
            <string>dev.hush.Hush.url</string>
            <key>CFBundleURLSchemes</key>
            <array>
                <string>hush</string>
            </array>
        </dict>
    </array>
</dict>
</plist>
PLIST_EOF
plutil -lint "$APP/Contents/Info.plist"

xattr -cr "$APP"
KEYCHAIN_PATH=""
cleanup_sign() {
    if [[ -n "${KEYCHAIN_PATH:-}" && -f "$KEYCHAIN_PATH" ]]; then
        security delete-keychain "$KEYCHAIN_PATH" 2>/dev/null || true
    fi
    rm -rf "$STAGE"
}
trap cleanup_sign EXIT

if [[ -n "${APPLE_SIGN_IDENTITY:-}" && -n "${APPLE_SIGN_P12_BASE64:-}" && -n "${APPLE_SIGN_PASSWORD:-}" ]]; then
    KEYCHAIN_PATH="$STAGE/hush-sign.keychain-db"
    P12_PATH="$STAGE/cert.p12"
    printf '%s' "$APPLE_SIGN_P12_BASE64" | base64 -d > "$P12_PATH"
    security create-keychain -p "hush-tmp" "$KEYCHAIN_PATH"
    security default-keychain -s "$KEYCHAIN_PATH"
    security unlock-keychain -p "hush-tmp" "$KEYCHAIN_PATH"
    security import "$P12_PATH" -k "$KEYCHAIN_PATH" -P "$APPLE_SIGN_PASSWORD" -T /usr/bin/codesign -T /usr/bin/productsign
    security set-key-partition-list -S apple-tool:,apple: -s -k "hush-tmp" "$KEYCHAIN_PATH"
    rm -f "$P12_PATH"
    codesign --force --options runtime --timestamp --entitlements "$ROOT/installer/macos-entitlements.plist" --sign "$APPLE_SIGN_IDENTITY" --identifier dev.hush.Hush.relay "$APP/Contents/MacOS/hush-relay"
    codesign --force --options runtime --timestamp --entitlements "$ROOT/installer/macos-entitlements.plist" --sign "$APPLE_SIGN_IDENTITY" "$APP"
else
    codesign --force --sign - --identifier dev.hush.Hush.relay "$APP/Contents/MacOS/hush-relay"
    codesign --force --sign - "$APP"
fi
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

if [[ -n "${APPLE_SIGN_IDENTITY:-}" && -n "${APPLE_NOTARY_KEY_JSON:-}" ]]; then
    NOTARY_KEY="$STAGE/notary-key.json"
    printf '%s' "$APPLE_NOTARY_KEY_JSON" > "$NOTARY_KEY"
    xcrun notarytool submit "$OUTPUT_DIR/$DMG" --key "$NOTARY_KEY" --wait
    xcrun stapler staple "$OUTPUT_DIR/$DMG"
    rm -f "$NOTARY_KEY"
fi

cargo tree --locked --prefix none --target "$TARGET" > "$OUTPUT_DIR/dependencies-hush-macos-arm64.txt"
( cd "$OUTPUT_DIR" && shasum -a 256 hush-* dependencies-* > SHA256SUMS-macos.txt )
(cd "$OUTPUT_DIR" && shasum -a 256 "$PACKAGE" "$DMG" "$PKG" > SHA256SUMS-macos.txt)
echo "Created $OUTPUT_DIR/$PACKAGE, $DMG and $PKG"
