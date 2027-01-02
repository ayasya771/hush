# Hush on ChromeOS

ChromeOS can run hush in two ways: the Android app on supported Chromebooks, or the
Linux build inside the Linux development environment (Crostini).

## Option A: the Android app

1. Download `hush-app.apk` from the releases page or the project downloads.
2. Open it on the Chromebook and allow installs from this source.
3. Allow camera and microphone when asked.

The APK needs Android 7.0 or later and is built for arm64-v8a and x86_64.
Configure custom relays directly in **Relay & Zero-Trace Privacy** or via a `hush://relay?...` link/QR code (stored in AndroidKeyStore).

## Option B: the Linux build (Crostini)

1. Open Settings, then Developers, then turn on the Linux development environment.
2. Download the package for your processor from the project downloads:
   - `hush-1.0.0-linux-x86_64.AppImage` for Intel and AMD Chromebooks
   - `hush-1.0.0-linux-aarch64.AppImage` for ARM Chromebooks
   - `hush_1.0.0-1_amd64.deb` for the installed Debian package on x86_64
   - `hush-1.0.0-linux-x86_64.tar.gz` or `hush-1.0.0-linux-aarch64.tar.gz` for a manual install
3. Make the AppImage executable and run it:

   ```bash
   chmod +x hush-1.0.0-linux-x86_64.AppImage
   ./hush-1.0.0-linux-x86_64.AppImage
   ```

   For the Debian package:

   ```bash
   sudo apt install ./hush_1.0.0-1_amd64.deb
   hush
   ```

   On an ARM Chromebook (`uname -m` prints `aarch64`), use
   `hush-1.0.0-linux-aarch64.AppImage` in place of the x86_64 AppImage. The `.deb`
   package is available for x86_64; on ARM use the AppImage or the tar.gz bundle.

The AppImage needs FUSE (`sudo apt install fuse libfuse2`). The tar.gz bundle is
already set up to run with `./hush` inside the extracted folder.

The app starts maximized with the taskbar or shelf visible on ChromeOS, Windows, and Linux.
Double-click the background or a video tile to switch to full screen (the taskbar hides
and the window takes focus); double-click again to return to the maximized window.
Press Alt+F4 to close it, or use the window controls of the desktop environment.

## Camera and microphone

ChromeOS asks for camera and microphone access the first time a call starts. Allow
both. If access was refused, open ChromeOS Settings, then Linux, and enable camera
and microphone access for the Linux container, then restart the app.

## Network and relay

hush finds other people on the same network directly. To connect across networks,
use **Relay & Zero-Trace Privacy** in the lobby to paste or scan a `hush://relay?...` URI, or set `HUSH_RELAY_ADDR` and, when the relay uses one, `HUSH_RELAY_KEY`, before starting it from the terminal:

```bash
HUSH_RELAY_ADDR=203.0.113.10:3478 HUSH_RELAY_KEY=<64 hex characters> hush
```

Replace `203.0.113.10` with the relay's real numeric IP address. The current
client does not accept a hostname or URL here.

You can run the relay in the Linux container for personal use:

```bash
HUSH_RELAY_KEY=<64 hex characters> hush-relay 0.0.0.0:3478
```

The relay listens on UDP 3478. Give both people the address of the relay. The key
must match on the relay and on every client; without it, hush uses the older
unauthenticated relay mode. See `DEPLOYMENT.md` for the full relay guide.

## Known limitations on ChromeOS

- Hardware acceleration depends on the Chromebook; some models may use a software fallback.
- The Linux package may not show an app indicator on the ChromeOS shelf; use the app window.
- Screen sharing is supported on Windows and Linux desktop; it may not capture the
  ChromeOS desktop from inside the Linux container.
- Auto-start on ChromeOS login is not provided.

## Troubleshooting

### Camera not detected

```bash
v4l2-ctl --list-devices
```

If the list is empty, grant camera access in ChromeOS Settings, then restart the Linux
container (right-click the terminal, Shut down Linux, and reopen it).

### Microphone not working

```bash
pactl list sources short
pulseaudio -k && pulseaudio --start
```

### AppImage will not run

```bash
sudo apt install fuse libfuse2
```

### Screen sharing shows a black screen

Screen capture needs a desktop session that exposes the display to the Linux
container. If it captures a black screen, use the Windows or Linux desktop build for
screen sharing.

## Building

The Linux packages are produced by `scripts/build-linux-package.sh`; pass a target
(`x86_64-unknown-linux-gnu` or `aarch64-unknown-linux-gnu`) to build it. It writes
the AppImage, .deb and tar.gz (plus an x86_64 `.rpm`) under `dist/linux`. Building
aarch64 on an x86_64 host needs the arm64 development libraries, the
`aarch64-linux-gnu` toolchain and `PKG_CONFIG_LIBDIR` set for the target; the
release workflow in `.github/workflows/release-linux.yml` does this inside an
Ubuntu 24.04 container. The Android package is produced by
`scripts/build-android-package.sh`.
