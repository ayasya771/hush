# Hush on ChromeOS

ChromeOS can run hush in two ways: the Android app on supported Chromebooks, or the
Linux build inside the Linux development environment (Crostini).

## Option A: the Android app

1. Download the APK for your Chromebook's processor from the releases page:
   - `hush-app.apk` for ARM64 (`arm64-v8a`) Chromebooks
   - `hush-app-x86_64.apk` for Intel and AMD (`x86_64`) Chromebooks
2. Open the APK on the Chromebook and allow installs from this source.
3. Allow camera and microphone access when asked.

The split APKs require Android 7.0 or later. Configure custom relays directly in
**Relay & Zero-Trace Privacy** in the lobby, or open a `hush://relay?...` link;
pinned relay credentials are sealed in AndroidKeyStore.

## Option B: the Linux build (Crostini)

1. Open **Settings**, then **Developers**, then turn on the Linux development environment.
2. Download the package for your processor from the releases page:
   - `hush-2.0.0-linux-x86_64.AppImage` for Intel and AMD Chromebooks
   - `hush-2.0.0-linux-aarch64.AppImage` for ARM Chromebooks
   - `hush_2.0.0-1_amd64.deb` for the installed Debian package on `x86_64` (registers the `hush://` URI handler)
   - `hush-2.0.0-linux-x86_64.tar.gz` or `hush-2.0.0-linux-aarch64.tar.gz` for a manual install
3. Make the AppImage executable and run it:

   ```bash
   chmod +x hush-2.0.0-linux-x86_64.AppImage
   ./hush-2.0.0-linux-x86_64.AppImage
   ```

   For the Debian package:

   ```bash
   sudo apt install ./hush_2.0.0-1_amd64.deb
   hush
   ```

   On an ARM Chromebook (`uname -m` prints `aarch64`), use
   `hush-2.0.0-linux-aarch64.AppImage` in place of the `x86_64` AppImage. The `.deb`
   package is built for `x86_64`; on ARM use the AppImage or the `.tar.gz` bundle.

The AppImage needs FUSE (`sudo apt install fuse libfuse2`). The `.tar.gz` bundle is
ready to run with `./hush` inside the extracted folder.

The app opens directly into the call lobby maximized with the shelf visible on
ChromeOS, Windows, and Linux. Double-click the background or a video tile to switch
to full screen (hiding the shelf); double-click again to return to the maximized
window. Press Alt+F4 or use the window controls to close it.

## Camera and microphone

ChromeOS asks for camera and microphone access the first time a call starts. Allow
both. If access was refused, open **ChromeOS Settings → Linux**, enable camera and
microphone access for the Linux container, and restart the app.

## Network and relay (Protocol v4)

hush finds other people on the same local network directly and supports direct
cross-network invitations without a server. To route calls through a self-hosted
**hush-relay** (Protocol version 4, UDP 3478), open **Relay & Zero-Trace Privacy**
in the lobby to paste a checksummed `hush://relay?...` URI, display or copy its QR
card for other devices, and toggle:

- **Zero-Trace Relay Mode:** disables BitTorrent DHT, UPnP/NAT-PMP, LAN discovery,
  direct-IP failover, and automatic update checks, pinning all signaling and media
  through the relay.
- **CBR Traffic Shaping:** enables uniform packet bucket padding, timing jitter
  obfuscation, dummy cover packets, and constant-bitrate audio (DTX disabled).

You can also configure relay settings via environment variables when launching from
the Crostini terminal:

```bash
HUSH_RELAY_ADDR=203.0.113.10:3478 \
HUSH_RELAY_KEY=<64 hex characters> \
HUSH_PRIVACY_MODE=zero-trace \
HUSH_CBR_SHAPING=1 \
hush
```

Replace `203.0.113.10` with the relay's numeric IP address (`HUSH_RELAY_ADDR`
requires a numeric `IP:port` or `[IPv6]:port`, not a hostname). Optional second-hop
chaining is supported via `HUSH_RELAY_HOP2` and `HUSH_RELAY_HOP2_KEY`.

You can run `hush-relay` inside the Linux container:

```bash
HUSH_RELAY_KEY=<64 hex characters> hush-relay 0.0.0.0:3478
```

To generate a ready-to-share checksummed `hush://relay?...` URI for desktop and
Android clients:

```bash
HUSH_RELAY_KEY=<64 hex characters> hush-relay --print-uri 203.0.113.10:3478
```

The relay listens on UDP 3478 and negotiates per-client ephemeral P-384 ECDHE
transport keys. When `HUSH_RELAY_KEY` is configured, both the relay and every client
authenticate the session with the matching 64-hex key and fail closed on malformed
keys; without a key, the relay accepts unauthenticated connections. See
[DEPLOYMENT.md](../../DEPLOYMENT.md) and [SECURITY.md](../../SECURITY.md) for the
complete relay setup and threat model.

## Known limitations on ChromeOS

- Hardware acceleration depends on the Chromebook; some models use software fallback.
- Screen-capture protection (`FLAG_SECURE`) applies to the Android app on ChromeOS,
  not to the Linux/Crostini build.
- On Crostini, sealed profile credentials use Linux Secret Service (`secret-tool`)
  when a keyring daemon is active, and fall back to an ephemeral in-memory key
  otherwise.
- The Linux package does not show a ChromeOS shelf tray indicator; use the app window.
- Screen sharing from inside Crostini may capture a black screen if the container
  cannot access the ChromeOS desktop; use the Android app or a native desktop build
  when screen sharing is required.
- Auto-start on ChromeOS login is not provided.

## Troubleshooting

### Camera not detected

```bash
v4l2-ctl --list-devices
```

If the list is empty, grant camera access in ChromeOS Settings, then restart the Linux
container (right-click the terminal icon, choose **Shut down Linux**, and reopen it).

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

Screen capture requires a desktop session that exposes the host display to the Linux
container. If Crostini captures a black screen, use the Android app on ChromeOS or a
Windows/macOS/Linux desktop build.

## Building

Linux packages are built deterministically (`SOURCE_DATE_EPOCH` and remapped source
paths) by `scripts/build-linux-package.sh`; pass `x86_64-unknown-linux-gnu` or
`aarch64-unknown-linux-gnu` to produce the AppImage, `.deb`, `.tar.gz`, and native
`.rpm` under `dist/linux` (as automated in `.github/workflows/release-linux.yml`
using an Ubuntu 24.04 container). Split Android APKs (`hush-app.apk` and
`hush-app-x86_64.apk`) are built by `scripts/build-android-package.sh`. Tagged
releases publish `SHA256SUMS`, optional `minisign` signatures, and Sigstore build
provenance attestations.