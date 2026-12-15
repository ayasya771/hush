#!/bin/bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUTPUT_DIR="$ROOT/dist/linux"
TARGETS=(
    "x86_64-unknown-linux-gnu|hush-x86_64.AppImage"
    "aarch64-unknown-linux-gnu|hush-arm64.AppImage"
)
mkdir -p "$OUTPUT_DIR"
for TARGET_ENTRY in "${TARGETS[@]}"; do
    IFS="|" read -r TARGET OUTPUT <<< "$TARGET_ENTRY"
    echo "Building $TARGET"
    rustup target add "$TARGET"
    cargo build --release --locked -p app-client -p core-relay --target "$TARGET"
    RELEASE_DIR="$ROOT/target/$TARGET/release"
    CLIENT="$RELEASE_DIR/app-client"
    RELAY="$RELEASE_DIR/core-relay"
    if [[ ! -f "$CLIENT" || ! -f "$RELAY" ]]; then
        echo "Binaries not found for $TARGET"
        exit 1
    fi
    STAGE=$(mktemp -d)
    PAYLOAD="$STAGE/payload"
    mkdir -p "$PAYLOAD"
    cp "$CLIENT" "$PAYLOAD/hush"
    cp "$RELAY" "$PAYLOAD/hush-relay"
    cp "$ROOT/LICENSE" "$PAYLOAD/readme.txt"
    cp "$ROOT/web/join.html" "$PAYLOAD/join.html"
    APPDIR="$STAGE/AppDir"
    mkdir -p "$APPDIR/usr/bin"
    mkdir -p "$APPDIR/usr/share/applications"
    mkdir -p "$APPDIR/usr/share/icons/hicolor/256x256/apps"
    cp "$CLIENT" "$APPDIR/usr/bin/hush"
    cp "$RELAY" "$APPDIR/usr/bin/hush-relay"
    cp "$ROOT/LICENSE" "$APPDIR/readme.txt"
    cat > "$APPDIR/AppRun" << 'EORUN'
#!/bin/bash
HERE=$(dirname "$(readlink -f "$0")")
export LD_LIBRARY_PATH="$HERE/usr/lib:$LD_LIBRARY_PATH"
exec "$HERE/usr/bin/hush" "$@"
EORUN
    chmod +x "$APPDIR/AppRun"
    cat > "$APPDIR/usr/share/applications/hush.desktop" << 'EODESK'
[Desktop Entry]
Type=Application
Name=hush
Exec=hush
Icon=hush
Comment=Encrypted peer-to-peer calls
Categories=Network;InstantMessaging;
Terminal=false
EODESK
    cp "$ROOT/crates/app-client/ui/lobby-signature-light.svg" "$APPDIR/usr/share/icons/hicolor/256x256/apps/hush.svg"
    APPIMAGETOOL="$STAGE/appimagetool-x86_64.AppImage"
    if [[ ! -f "$APPIMAGETOOL" ]]; then
        wget -q "https://github.com/AppImage/AppImageKit/releases/download/continuous/appimagetool-x86_64.AppImage" -O "$APPIMAGETOOL"
        chmod +x "$APPIMAGETOOL"
    fi
    ARCH=$(echo "$TARGET" | cut -d"-" -f1)
    export ARCH
    "$APPIMAGETOOL" "$APPDIR" "$OUTPUT_DIR/$OUTPUT"
    echo "Created $OUTPUT_DIR/$OUTPUT"
    rm -rf "$STAGE"
done
echo "Build complete. Artifacts:"
ls -la "$OUTPUT_DIR"