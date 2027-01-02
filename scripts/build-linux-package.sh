#!/usr/bin/env bash

set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUTPUT_DIR="$ROOT/dist/linux"
TARGETS=(
    "x86_64-unknown-linux-gnu|amd64|x86_64"
    "aarch64-unknown-linux-gnu|arm64|aarch64"
)
TARGET_FILTER="${1:-}"
mkdir -p "$OUTPUT_DIR"

VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -n1 | tr -d '\r')
APP_NAME="hush"
HOST_ARCH=$(uname -m)
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$ROOT" log -1 --format=%ct 2>/dev/null || date +%s)}"
export CARGO_INCREMENTAL=0
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$ROOT=/hush"

write_launcher() {
    cat > "$1" <<EOF
#!/usr/bin/env bash
DIR="\$(cd "\$(dirname "\${BASH_SOURCE[0]}")" && pwd)"
exec "\$DIR/usr/bin/$2" "\$@"
EOF
    chmod +x "$1"
}

fetch_tool() {
    local path="$1" url="$2"
    if [[ ! -x "$path" ]]; then
        wget -q "$url" -O "$path"
        chmod +x "$path"
    fi
}

cd "$ROOT"
TOOLS=$(mktemp -d -t hush-linux-tools-XXXXXX)
trap 'rm -rf "$TOOLS" "${STAGE:-}"' EXIT

for TARGET_ENTRY in "${TARGETS[@]}"; do
    IFS="|" read -r TARGET DEB_ARCH RPM_ARCH <<< "$TARGET_ENTRY"
    if [ -n "$TARGET_FILTER" ] && [[ "$TARGET" != "$TARGET_FILTER"* ]]; then continue; fi
    echo "Building $TARGET"
    ARCH="${TARGET%%-*}"
    rustup target add "$TARGET" 2>/dev/null || true
    cargo build --release --locked -p app-client -p core-relay --target "$TARGET"
    TARGET_ROOT="${CARGO_TARGET_DIR:-$ROOT/target}"
    RELEASE_DIR="$TARGET_ROOT/$TARGET/release"
    CLIENT="$RELEASE_DIR/app-client"
    RELAY="$RELEASE_DIR/core-relay"
    if [[ ! -f "$CLIENT" || ! -f "$RELAY" ]]; then
        echo "Binaries not found for $TARGET"
        exit 1
    fi

    STAGE=$(mktemp -d -t hush-linux-XXXXXX)

    PAYLOAD_DIR="$STAGE/payload"
    mkdir -p "$PAYLOAD_DIR/usr/"{bin,share/applications,share/icons/hicolor/scalable/apps,share/doc/$APP_NAME,share/metainfo}

    cp "$CLIENT" "$PAYLOAD_DIR/usr/bin/hush"
    cp "$RELAY" "$PAYLOAD_DIR/usr/bin/hush-relay"
    chmod +x "$PAYLOAD_DIR/usr/bin/hush" "$PAYLOAD_DIR/usr/bin/hush-relay"

    cp "$ROOT/LICENSE" "$PAYLOAD_DIR/usr/share/doc/$APP_NAME/"
    cp "$ROOT/THIRD-PARTY-NOTICES.md" "$PAYLOAD_DIR/usr/share/doc/$APP_NAME/" 2>/dev/null || true
    cp "$ROOT/README.md" "$PAYLOAD_DIR/usr/share/doc/$APP_NAME/" 2>/dev/null || true
    cp "$ROOT/CHANGELOG.md" "$PAYLOAD_DIR/usr/share/doc/$APP_NAME/" 2>/dev/null || true

    cat > "$PAYLOAD_DIR/usr/share/applications/$APP_NAME.desktop" <<'DESKTOP_EOF'
[Desktop Entry]
Type=Application
Name=Hush
GenericName=Encrypted Video Calls
Comment=Private peer-to-peer video calls with end-to-end encryption
Exec=hush %u
Icon=hush
Terminal=false
Categories=Network;InstantMessaging;VideoConference;
Keywords=video;call;encrypted;privacy;p2p;webrtc;
MimeType=x-scheme-handler/hush;
StartupNotify=true
StartupWMClass=hush
DESKTOP_EOF

    cp "$ROOT/docs/assets/logo/hush-app-icon.svg" "$PAYLOAD_DIR/usr/share/icons/hicolor/scalable/apps/hush.svg"

    cat > "$PAYLOAD_DIR/usr/share/metainfo/$APP_NAME.metainfo.xml" <<META_EOF
<?xml version="1.0" encoding="UTF-8"?>
<component type="desktop-application">
  <id>dev.hush.Hush</id>
  <name>Hush</name>
  <summary>Private peer-to-peer video calls</summary>
  <description>
    <p>Hush lets you talk to the people you choose, face to face, with nobody else listening in and nothing left behind.</p>
    <p>There is no account to create. There is no password to remember. There is no call history, no recording, and no profile sitting on a server waiting to be looked at.</p>
    <ul>
      <li>End-to-end encrypted calls</li>
      <li>No accounts, no phone numbers, no email required</li>
      <li>No call history, no recordings, no saved media</li>
      <li>Open source under the Apache-2.0 license</li>
    </ul>
  </description>
  <url type="homepage">https://github.com/ayasya771/hush</url>
  <url type="bugtracker">https://github.com/ayasya771/hush/issues</url>
  <url type="help">https://github.com/ayasya771/hush#reporting-a-problem</url>
  <project_license>Apache-2.0</project_license>
  <launchable type="desktop-id">hush.desktop</launchable>
  <provides>
    <binary>hush</binary>
    <binary>hush-relay</binary>
  </provides>
  <screenshots>
    <screenshot type="default">
      <image>https://raw.githubusercontent.com/ayasya771/hush/main/docs/assets/og-image.png</image>
      <caption>Main call window</caption>
    </screenshot>
  </screenshots>
  <releases>
    <release version="$VERSION" date="$(date -u -d "@$SOURCE_DATE_EPOCH" +%Y-%m-%d 2>/dev/null || date -u +%Y-%m-%d)"/>
  </releases>
</component>
META_EOF

    echo "Creating tar.gz package..."
    TAR_NAME="${APP_NAME}-${VERSION}-linux-${ARCH}"
    TAR_DIR="$STAGE/$TAR_NAME"
    cp -r "$PAYLOAD_DIR" "$TAR_DIR"

    write_launcher "$TAR_DIR/hush" hush
    write_launcher "$TAR_DIR/hush-relay" hush-relay

    cp "$ROOT/LICENSE" "$TAR_DIR/"
    cp "$ROOT/THIRD-PARTY-NOTICES.md" "$TAR_DIR/" 2>/dev/null || true
    cp "$ROOT/README.md" "$TAR_DIR/" 2>/dev/null || true
    cp "$ROOT/CHANGELOG.md" "$TAR_DIR/" 2>/dev/null || true

    tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner -cf - -C "$STAGE" "$TAR_NAME" | gzip -n > "$OUTPUT_DIR/${TAR_NAME}.tar.gz"
    echo "Created $OUTPUT_DIR/${TAR_NAME}.tar.gz"

    echo "Creating AppImage..."
    APPDIR="$STAGE/AppDir"
    cp -r "$PAYLOAD_DIR" "$APPDIR"
    rm -rf "$APPDIR/usr/share/doc"
    cat > "$APPDIR/AppRun" <<'APPRUN_EOF'
#!/usr/bin/env bash
HERE="$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")"
export PATH="$HERE/usr/bin:$PATH"
exec "$HERE/usr/bin/hush" "$@"
APPRUN_EOF
    chmod +x "$APPDIR/AppRun"
    cp "$APPDIR/usr/share/applications/$APP_NAME.desktop" "$APPDIR/"
    cp "$APPDIR/usr/share/icons/hicolor/scalable/apps/hush.svg" "$APPDIR/hush.svg" 2>/dev/null || true

    APPIMAGETOOL="$TOOLS/appimagetool-${HOST_ARCH}.AppImage"
    fetch_tool "$APPIMAGETOOL" "https://github.com/AppImage/AppImageKit/releases/download/continuous/appimagetool-${HOST_ARCH}.AppImage"
    export ARCH
    APPIMAGE_RUNTIME_ARGS=()
    if [[ "$ARCH" != "$HOST_ARCH" ]]; then
        RUNTIME="$TOOLS/runtime-${ARCH}"
        fetch_tool "$RUNTIME" "https://github.com/AppImage/AppImageKit/releases/download/continuous/runtime-${ARCH}"
        APPIMAGE_RUNTIME_ARGS=(--runtime-file "$RUNTIME")
    fi
    APPIMAGE_NAME="${APP_NAME}-${VERSION}-linux-${ARCH}.AppImage"
    "$APPIMAGETOOL" "${APPIMAGE_RUNTIME_ARGS[@]}" "$APPDIR" "$OUTPUT_DIR/$APPIMAGE_NAME"
    echo "Created $OUTPUT_DIR/$APPIMAGE_NAME"

    if command -v dpkg-deb >/dev/null 2>&1; then
        echo "Creating .deb package..."
        DEB_DIR="$STAGE/deb"
        cp -r "$PAYLOAD_DIR" "$DEB_DIR"
        mkdir -p "$DEB_DIR/DEBIAN"
        INSTALLED_SIZE=$(du -sk "$DEB_DIR" | cut -f1)
        cat > "$DEB_DIR/DEBIAN/control" <<CONTROL_EOF
Package: $APP_NAME
Version: $VERSION
Architecture: $DEB_ARCH
Maintainer: Hush Developers <dev@hush.example>
Installed-Size: $INSTALLED_SIZE
Section: net
Priority: optional
Homepage: https://github.com/ayasya771/hush
Description: Private peer-to-peer video calls
 Hush lets you talk to the people you choose, face to face, with nobody else
 listening in and nothing left behind. No accounts, no phone numbers, no email
 required. End-to-end encrypted. No history.
Depends: libc6 (>= 2.39), libglib2.0-0t64 (>= 2.64) | libglib2.0-0 (>= 2.64), libgtk-3-0t64 (>= 3.24) | libgtk-3-0 (>= 3.24), libgdk-pixbuf-2.0-0 (>= 2.40), libasound2t64 (>= 1.2) | libasound2 (>= 1.2), libpulse0 (>= 14), libpipewire-0.3-0t64 (>= 0.3) | libpipewire-0.3-0 (>= 0.3), libv4l-0 (>= 1.20), libudev1 (>= 245), libfontconfig1, libgbm1, libxcb1, libegl1, libgl1, libx11-6, libx11-xcb1, libxcursor1, libxi6, libxrender1, libxkbcommon0, libxkbcommon-x11-0, libwayland-client0, libwayland-egl1
CONTROL_EOF
        cat > "$DEB_DIR/DEBIAN/postinst" <<'POSTINST_EOF'
#!/bin/bash
set -e
update-desktop-database /usr/share/applications 2>/dev/null || true
update-mime-database /usr/share/mime 2>/dev/null || true
gtk-update-icon-cache -f /usr/share/icons/hicolor 2>/dev/null || true
POSTINST_EOF
        chmod +x "$DEB_DIR/DEBIAN/postinst"
        cat > "$DEB_DIR/DEBIAN/prerm" <<'PRERM_EOF'
#!/bin/bash
set -e
update-desktop-database /usr/share/applications 2>/dev/null || true
gtk-update-icon-cache -f /usr/share/icons/hicolor 2>/dev/null || true
PRERM_EOF
        chmod +x "$DEB_DIR/DEBIAN/prerm"
        dpkg-deb --build "$DEB_DIR" "$OUTPUT_DIR/${APP_NAME}_${VERSION}-1_${DEB_ARCH}.deb"
        echo "Created $OUTPUT_DIR/${APP_NAME}_${VERSION}-1_${DEB_ARCH}.deb"
    else
        echo "dpkg-deb not found, skipping .deb creation"
    fi

    if command -v rpmbuild >/dev/null 2>&1 && [ "$RPM_ARCH" = "$HOST_ARCH" ]; then
        echo "Creating .rpm package..."
        RPM_ROOT="$STAGE/rpmbuild"
        mkdir -p "$RPM_ROOT"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}
        cat > "$RPM_ROOT/SPECS/$APP_NAME.spec" <<SPEC_EOF
Name:           $APP_NAME
Version:        $VERSION
Release:        1%{?dist}
Summary:        Private peer-to-peer video calls
License:        Apache-2.0
URL:            https://github.com/ayasya771/hush
Source0:        %{name}-%{version}.tar.gz

BuildArch:      $RPM_ARCH
Requires:       glibc >= 2.39, glib2 >= 2.64, gtk3 >= 3.24, gdk-pixbuf2 >= 2.40, alsa-lib >= 1.2, pulseaudio-libs >= 14, pipewire-libs >= 0.3, libv4l >= 1.20, systemd-libs >= 245, libglvnd-egl, libglvnd-glx, libX11, libX11-xcb, libXcursor, libXi, libXrender, libxkbcommon, libxkbcommon-x11, libwayland-client, libwayland-egl

%description
Hush lets you talk to the people you choose, face to face, with nobody else
listening in and nothing left behind. There is no account to create. There is
no password to remember. There is no call history, no recording, and no profile
sitting on a server waiting to be looked at.

%prep
%setup -q -n %{name}-%{version}-linux-${ARCH}

%build

%install
rm -rf %{buildroot}
mkdir -p %{buildroot}/usr/bin
mkdir -p %{buildroot}/usr/share/applications
mkdir -p %{buildroot}/usr/share/icons/hicolor/scalable/apps
mkdir -p %{buildroot}/usr/share/doc/%{name}
mkdir -p %{buildroot}/usr/share/metainfo

cp usr/bin/* %{buildroot}/usr/bin/
cp usr/share/applications/* %{buildroot}/usr/share/applications/
cp usr/share/icons/hicolor/scalable/apps/* %{buildroot}/usr/share/icons/hicolor/scalable/apps/ 2>/dev/null || true
cp usr/share/doc/%{name}/* %{buildroot}/usr/share/doc/%{name}/ 2>/dev/null || true
cp usr/share/metainfo/* %{buildroot}/usr/share/metainfo/ 2>/dev/null || true

%post
update-desktop-database &>/dev/null || true
gtk-update-icon-cache -f /usr/share/icons/hicolor &>/dev/null || true

%postun
update-desktop-database &>/dev/null || true
gtk-update-icon-cache -f /usr/share/icons/hicolor &>/dev/null || true

%files
%license LICENSE
%doc README.md CHANGELOG.md
%{_bindir}/hush
%{_bindir}/hush-relay
%{_datadir}/applications/hush.desktop
%{_datadir}/icons/hicolor/scalable/apps/hush.svg
%{_datadir}/doc/%{name}/
%{_datadir}/metainfo/hush.metainfo.xml

%changelog
* $(date +"%a %b %d %Y") Hush Developers <dev@hush.example> - $VERSION-1
- Initial release
SPEC_EOF
        tar -czf "$RPM_ROOT/SOURCES/${APP_NAME}-${VERSION}.tar.gz" -C "$STAGE" "$TAR_NAME"
        rpmbuild --define "_topdir $RPM_ROOT" -bb "$RPM_ROOT/SPECS/$APP_NAME.spec"
        cp "$RPM_ROOT/RPMS/$RPM_ARCH/${APP_NAME}-${VERSION}-1"*.rpm "$OUTPUT_DIR/"
        echo "Created RPM packages in $OUTPUT_DIR/"
    else
        echo "rpmbuild not found or target architecture $RPM_ARCH differs from host $HOST_ARCH, skipping .rpm creation"
    fi

    echo "Generating checksums..."
    (
        cd "$OUTPUT_DIR"
        FILES=$(find . -maxdepth 1 -type f ! -name SHA256SUMS -printf '%f\n' | sort)
        sha256sum $FILES > SHA256SUMS 2>/dev/null || shasum -a 256 $FILES > SHA256SUMS
    )
    rm -rf "$STAGE"
done

echo ""
echo "Build complete! Packages in $OUTPUT_DIR:"
ls -la "$OUTPUT_DIR"