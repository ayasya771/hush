#!/usr/bin/env bash
# Build script for Linux packages (x86_64 and aarch64)
# Usage: ./build-linux-packages.sh [x86_64|aarch64]
# Supports: AppImage, .deb, .rpm, tar.gz

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# Architecture argument (default: x86_64)
ARCH="${1:-x86_64}"

case "$ARCH" in
  x86_64) TARGET="x86_64-unknown-linux-gnu"; DEB_ARCH="amd64"; RPM_ARCH="x86_64";;
  aarch64) TARGET="aarch64-unknown-linux-gnu"; DEB_ARCH="arm64"; RPM_ARCH="aarch64";;
  *) echo "Usage: $0 [x86_64|aarch64]"; exit 1;;
esac

# Configuration
APP_NAME="hush"
VERSION=$(grep '^version = ' Cargo.toml | head -n1 | sed 's/version = "//' | sed 's/"//')
DIST_DIR="$ROOT/dist/linux-$ARCH"
BUILD_DIR="$ROOT/target/$TARGET/release"
STAGE_DIR="$(mktemp -d -t hush-linux-$ARCH-XXXXXX)"

cleanup() {
    rm -rf "$STAGE_DIR"
}
trap cleanup EXIT

echo "Building Hush $VERSION for Linux ($ARCH)..."

# Install target if needed
rustup target add "$TARGET" 2>/dev/null || true

# Build release binaries
echo "Building release binaries..."
cargo build --release --locked -p app-client -p core-relay --target "$TARGET"

# Verify binaries exist
CLIENT_BIN="$BUILD_DIR/app-client"
RELAY_BIN="$BUILD_DIR/core-relay"
if [ ! -f "$CLIENT_BIN" ] || [ ! -f "$RELAY_BIN" ]; then
    echo "Error: Binaries not found" >&2
    exit 1
fi

# Create staging structure
PAYLOAD_DIR="$STAGE_DIR/payload"
mkdir -p "$PAYLOAD_DIR/usr/bin"
mkdir -p "$PAYLOAD_DIR/usr/share/applications"
mkdir -p "$PAYLOAD_DIR/usr/share/icons/hicolor/scalable/apps"
mkdir -p "$PAYLOAD_DIR/usr/share/doc/$APP_NAME"
mkdir -p "$PAYLOAD_DIR/usr/share/metainfo"

# Copy binaries
cp "$CLIENT_BIN" "$PAYLOAD_DIR/usr/bin/hush"
cp "$RELAY_BIN" "$PAYLOAD_DIR/usr/bin/hush-relay"
chmod +x "$PAYLOAD_DIR/usr/bin/hush" "$PAYLOAD_DIR/usr/bin/hush-relay"

# Copy license and docs
cp "$ROOT/LICENSE" "$PAYLOAD_DIR/usr/share/doc/$APP_NAME/"
cp "$ROOT/README.md" "$PAYLOAD_DIR/usr/share/doc/$APP_NAME/" 2>/dev/null || true
cp "$ROOT/CHANGELOG.md" "$PAYLOAD_DIR/usr/share/doc/$APP_NAME/" 2>/dev/null || true

# Create desktop entry
cat > "$PAYLOAD_DIR/usr/share/applications/$APP_NAME.desktop" <<'DESKTOP_EOF'
[Desktop Entry]
Type=Application
Name=Hush
GenericName=Encrypted Video Calls
Comment=Private peer-to-peer video calls with end-to-end encryption
Exec=hush
Icon=hush
Terminal=false
Categories=Network;InstantMessaging;VideoConference;
Keywords=video;call;encrypted;privacy;p2p;webrtc;
StartupNotify=true
StartupWMClass=hush
DESKTOP_EOF

# Copy icon
if [ -f "$ROOT/landing/assets/logo/hush-app-icon.svg" ]; then
    cp "$ROOT/landing/assets/logo/hush-app-icon.svg" "$PAYLOAD_DIR/usr/share/icons/hicolor/scalable/apps/hush.svg"
fi

# Create AppStream metainfo file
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
      <li>Nothing stored - when everyone leaves, the call is gone</li>
      <li>Open source and free for personal use</li>
    </ul>
  </description>
  <url type="homepage">https://github.com/ayasya771/hush</url>
  <url type="bugtracker">https://github.com/ayasya771/hush/issues</url>
  <url type="help">https://github.com/ayasya771/hush#reporting-a-problem</url>
  <project_license>LicenseRef-Hush-Personal-Use</project_license>
  <launchable type="desktop-id">hush.desktop</launchable>
  <provides>
    <binary>hush</binary>
    <binary>hush-relay</binary>
  </provides>
  <screenshots>
    <screenshot type="default">
      <image>https://raw.githubusercontent.com/ayasya771/hush/main/landing/preview-desktop.png</image>
      <caption>Main call window</caption>
    </screenshot>
  </screenshots>
  <releases>
    <release version="$VERSION" date="$(date +%Y-%m-%d)"/>
  </releases>
</component>
META_EOF

mkdir -p "$DIST_DIR"

# Create tar.gz archive (generic Linux package)
echo "Creating tar.gz package..."
TAR_NAME="${APP_NAME}-${VERSION}-linux-${ARCH}"
TAR_DIR="$STAGE_DIR/$TAR_NAME"
mkdir -p "$TAR_DIR"
cp -r "$PAYLOAD_DIR"/* "$TAR_DIR/"

# Create launcher scripts
cat > "$TAR_DIR/hush" <<'LAUNCHER_EOF'
#!/usr/bin/env bash
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export LD_LIBRARY_PATH="$DIR/lib:$LD_LIBRARY_PATH"
exec "$DIR/usr/bin/hush" "$@"
LAUNCHER_EOF
chmod +x "$TAR_DIR/hush"

cat > "$TAR_DIR/hush-relay" <<'LAUNCHER_EOF'
#!/usr/bin/env bash
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export LD_LIBRARY_PATH="$DIR/lib:$LD_LIBRARY_PATH"
exec "$DIR/usr/bin/hush-relay" "$@"
LAUNCHER_EOF
chmod +x "$TAR_DIR/hush-relay"

cp "$ROOT/LICENSE" "$TAR_DIR/"
cp "$ROOT/README.md" "$TAR_DIR/" 2>/dev/null || true

cd "$STAGE_DIR"
tar -czf "$DIST_DIR/${TAR_NAME}.tar.gz" "$TAR_NAME"
echo "Created $DIST_DIR/${TAR_NAME}.tar.gz"

# Create AppImage (if appimagetool is available)
if command -v appimagetool >/dev/null 2>&1; then
    echo "Creating AppImage..."
    APPDIR="$STAGE_DIR/AppDir"
    mkdir -p "$APPDIR/usr/bin"
    mkdir -p "$APPDIR/usr/share/applications"
    mkdir -p "$APPDIR/usr/share/icons/hicolor/scalable/apps"
    mkdir -p "$APPDIR/usr/share/metainfo"
    cp -r "$PAYLOAD_DIR"/* "$APPDIR/"
    cat > "$APPDIR/AppRun" <<'APPRUN_EOF'
#!/usr/bin/env bash
HERE="$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")"
export LD_LIBRARY_PATH="$HERE/usr/lib:$HERE/lib:$LD_LIBRARY_PATH"
export PATH="$HERE/usr/bin:$PATH"
exec "$HERE/usr/bin/hush" "$@"
APPRUN_EOF
    chmod +x "$APPDIR/AppRun"
    cp "$APPDIR/usr/share/applications/$APP_NAME.desktop" "$APPDIR/"
    cp "$APPDIR/usr/share/icons/hicolor/scalable/apps/hush.svg" "$APPDIR/hush.svg" 2>/dev/null || true
    ARCH="$ARCH" appimagetool "$APPDIR" "$DIST_DIR/${APP_NAME}-${VERSION}-${ARCH}.AppImage"
    echo "Created $DIST_DIR/${APP_NAME}-${VERSION}-${ARCH}.AppImage"
else
    echo "appimagetool not found, skipping AppImage creation"
fi

# Create .deb package (if dpkg-deb is available)
if command -v dpkg-deb >/dev/null 2>&1; then
    echo "Creating .deb package..."
    DEB_DIR="$STAGE_DIR/deb"
    mkdir -p "$DEB_DIR/DEBIAN"
    mkdir -p "$DEB_DIR/usr/bin"
    mkdir -p "$DEB_DIR/usr/share/applications"
    mkdir -p "$DEB_DIR/usr/share/icons/hicolor/scalable/apps"
    mkdir -p "$DEB_DIR/usr/share/doc/$APP_NAME"
    mkdir -p "$DEB_DIR/usr/share/metainfo"
    cp -r "$PAYLOAD_DIR"/* "$DEB_DIR/"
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
 required. End-to-end encrypted. Nothing stored.
Depends: libc6 (>= 2.31), libglib2.0-0 (>= 2.64), libgtk-3-0 (>= 3.24), libwebkit2gtk-4.0-37 (>= 2.32), libayatana-appindicator3-1 (>= 0.5), libgdk-pixbuf-2.0-0 (>= 2.40), libasound2 (>= 1.2), libpulse0 (>= 14), libv4l-0 (>= 1.20), libudev1 (>= 245)
Recommends: gstreamer1.0-plugins-base, gstreamer1.0-plugins-good, gstreamer1.0-plugins-bad, gstreamer1.0-libav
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
    dpkg-deb --build "$DEB_DIR" "$DIST_DIR/${APP_NAME}_${VERSION}-1_${DEB_ARCH}.deb"
    echo "Created $DIST_DIR/${APP_NAME}_${VERSION}-1_${DEB_ARCH}.deb"
else
    echo "dpkg-deb not found, skipping .deb creation"
fi

# Create .rpm package (if rpmbuild is available)
if command -v rpmbuild >/dev/null 2>&1; then
    echo "Creating .rpm package..."
    RPM_ROOT="$STAGE_DIR/rpmbuild"
    mkdir -p "$RPM_ROOT"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}
    cat > "$RPM_ROOT/SPECS/$APP_NAME.spec" <<SPEC_EOF
Name:           $APP_NAME
Version:        $VERSION
Release:        1%{?dist}
Summary:        Private peer-to-peer video calls
License:        LicenseRef-Hush-Personal-Use
URL:            https://github.com/ayasya771/hush
Source0:        %{name}-%{version}.tar.gz

BuildArch:      $RPM_ARCH
Requires:       glibc >= 2.31, glib2 >= 2.64, gtk3 >= 3.24, webkit2gtk3 >= 2.32, libayatana-appindicator-gtk3 >= 0.5, gdk-pixbuf2 >= 2.40, alsa-lib >= 1.2, pulseaudio-libs >= 14, libv4l >= 1.20, systemd-libs >= 245
Recommends:     gstreamer1-plugins-base, gstreamer1-plugins-good, gstreamer1-plugins-bad-free, gstreamer1-libav

%description
Hush lets you talk to the people you choose, face to face, with nobody else
listening in and nothing left behind. There is no account to create. There is
no password to remember. There is no call history, no recording, and no profile
sitting on a server waiting to be looked at.

%prep
%setup -q -n %{name}-%{version}-linux-$ARCH

%build
# Nothing to build, binaries are pre-compiled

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
    cd "$STAGE_DIR"
    tar -czf "$RPM_ROOT/SOURCES/${APP_NAME}-${VERSION}.tar.gz" "$TAR_NAME"
    rpmbuild --define "_topdir $RPM_ROOT" -bb "$RPM_ROOT/SPECS/$APP_NAME.spec"
    cp "$RPM_ROOT/RPMS/$RPM_ARCH/${APP_NAME}-${VERSION}-1"*.rpm "$DIST_DIR/"
    echo "Created RPM packages in $DIST_DIR/"
else
    echo "rpmbuild not found, skipping .rpm creation"
fi

# Generate checksums
echo "Generating checksums..."
cd "$DIST_DIR"
sha256sum * > SHA256SUMS 2>/dev/null || shasum -a 256 * > SHA256SUMS

echo ""
echo "Build complete! Packages in $DIST_DIR:"
ls -la "$DIST_DIR"