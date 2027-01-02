# Hush

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo/hush-signature-reverse.svg">
  <img src="docs/assets/logo/hush-signature.svg" alt="hush" width="260">
</picture>

## Private calls. Nothing kept.

Hush is a native, open-source, end-to-end encrypted video calling app built in
Rust and Slint. It lets you talk to the people you choose, face to face, with
nobody else listening in and nothing left behind.

There is no account to create, no phone number or email to hand over, no call
history, no recording, and no profile sitting on a server. Open the app, start
a call, share a six-character code, and talk.

<p align="center">
  <a href="https://ayasya771.github.io/hush/assets/video/hush-launch.mp4">
    <img src="docs/assets/video/poster.png" alt="Watch the hush launch video" width="760">
  </a>
  <br>
  <em>Click to watch the <a href="https://ayasya771.github.io/hush/assets/video/hush-launch.mp4">hush launch video</a> (<a href="docs/assets/video/hush-launch.mp4">source file</a>)</em>
</p>

## What makes hush different

- **Post-quantum end-to-end encryption.** Calls establish keys with
  CPaceOQUAKE (CPace P-384 + ML-KEM-1024) and encrypt group media with MLS
  (`0x0014`) per-member keys and replay protection. Neither a relay nor anyone
  on the network can decrypt audio, video, or screen shares.
- **Direct by default, Zero-Trace when you need it.** Calls run directly
  between your devices on a local network or over the Internet. When you use
  your own **hush-relay**, **Zero-Trace Relay** mode disables BitTorrent DHT,
  UPnP/NAT-PMP, LAN announcements, direct-IP failover, and update checks—and
  **CBR Traffic Shaping** adds fixed-bucket padding, cover packets, timing
  jitter, and constant-bitrate audio.
- **Nothing stored.** When everyone leaves, the call is gone. There is no call
  log, no server database, and no saved media. Local device keys and pinned
  relay links are sealed in OS-backed secure storage (Windows DPAPI,
  AndroidKeyStore, macOS Keychain, or Linux Secret Service) and locked in RAM.
- **Screen-capture protection.** On Windows 10 (2004+), macOS 14+, and
  Android, hush hides its window from screenshots and screen recordings and
  displays a non-disruptive in-call warning when a capture attempt is observed,
  without interrupting the call. *(An iOS/iPadOS security bridge foundation,
  `crates/app-client-ios`, is included in the repository; a packaged iOS app is
  not yet released.)*
- **Crafted audio and video.** Pure on-device acoustic echo cancellation (NLMS
  AEC) and neural noise suppression, constant-power spatial stereo voice
  placement, hardware-friendly H.264/Opus pipelines, and smooth active-speaker
  switching for rooms up to 32 participants.
- **Open source, no strings attached.** Licensed under the Apache License 2.0
  with reproducible builds, SHA-256 checksums, and Sigstore build provenance
  attestations.

## Download

The current release is **2.0.0** (Protocol version 4) across Windows, macOS,
Linux/ChromeOS, and Android. Download installers from
**[the hush website](https://ayasya771.github.io/hush/#download)** or the
**[GitHub releases page](https://github.com/ayasya771/hush/releases)**.

| Download | Platform |
| --- | --- |
| `hush-setup-x64.exe` | Windows 64-bit (`x86_64`) |
| `hush-setup-x86.exe` | Windows 32-bit (`i686`) |
| `hush-setup-arm64.exe` | Windows ARM64 (`aarch64`) |
| `hush-2.0.0-macos-arm64.dmg` / `.pkg` / `.zip` | macOS 14+ on Apple Silicon (M1 or later) |
| `hush-2.0.0-linux-x86_64.AppImage` | Linux `x86_64` and Intel/AMD ChromeOS (no install) |
| `hush-2.0.0-linux-aarch64.AppImage` | Linux `aarch64` (ARM Chromebooks, Raspberry Pi 4/5) |
| `hush_2.0.0-1_amd64.deb` / `hush_2.0.0-1_arm64.deb` | Debian 12+ and Ubuntu 24.04+ |
| `hush-2.0.0-1.*.rpm` | Fedora / RPM distributions (releases page) |
| `hush-app.apk` | Android 7.0+ ARM64 (`arm64-v8a`) |
| `hush-app-x86_64.apk` | Android 7.0+ / ChromeOS (`x86_64`) |

- **Windows:** Run the installer; both `hush.exe` and `hush-relay.exe` are
  installed and the `hush://` URL handler is registered automatically. If a
  build is unsigned, choose **More info → Run anyway**.
- **macOS:** Open the `.dmg`, `.pkg`, or `.zip` and place **hush** in
  **Applications** (`hush-relay` is bundled at
  `hush.app/Contents/MacOS/hush-relay`). If a build is not notarized, allow it
  under **System Settings → Privacy & Security → Open Anyway**.
- **Linux & ChromeOS:** Install the `.deb`/`.rpm` package (which registers the
  `hush://` URI handler), or make the AppImage executable
  (`chmod +x ~/Downloads/hush-2.0.0-linux-*.AppImage`; requires `libfuse2`).
  See the [ChromeOS guide](installer/chromeos/INSTALL.md) for Crostini and
  Android-on-ChromeOS setup.
- **Android:** Install the APK matching your device architecture (`hush-app.apk`
  for most phones; `hush-app-x86_64.apk` for `x86_64` Chromebooks/emulators)
  and grant camera and microphone permissions when prompted.

### Verify a download

Compare the file's SHA-256 hash against the matching `SHA256SUMS-*` file on
the release (or [SHA256SUMS.txt](https://ayasya771.github.io/hush/downloads/SHA256SUMS.txt)
for website downloads):

```powershell
# Windows PowerShell
Get-FileHash ~\Downloads\hush-setup-x64.exe
```

```sh
# Linux
sha256sum ~/Downloads/hush-2.0.0-linux-x86_64.AppImage

# macOS
shasum -a 256 ~/Downloads/hush-2.0.0-macos-arm64.dmg
```

Tagged GitHub releases also publish Sigstore build provenance attestations and
optional `.minisig` checksum signatures:

```sh
# Verify Sigstore build provenance via GitHub CLI
gh attestation verify ~/Downloads/hush-2.0.0-linux-x86_64.AppImage -R ayasya771/hush
```

## How to use hush

### Start a call

1. Open hush—it launches directly into the call lobby.
2. Enter the display name other participants will see.
3. Press **New meeting**.
4. Share the six-character meeting code shown in the top bar. The share button
   copies the code on desktop and opens the system share sheet on Android.

### Join a call

1. Open hush and enter your display name.
2. Type the six-character meeting code exactly as shown (case and symbols
   matter).
3. Hush joins automatically on the sixth character.

Once someone joins, the meeting code rotates on every join or leave event and
every ten minutes. Always share the currently displayed code to admit new
participants.

### Call someone far away (serverless P2P)

When **Zero-Trace Relay** mode is off, you can invite guests outside your local
network without running any server:

1. Start a call and press the globe icon beside the meeting code.
2. Choose how your devices find each other:
   - **Quick invitation:** Uses public BitTorrent DHT nodes to exchange
     addresses. Those nodes see both sides' IP addresses, never call content.
   - **Only through my chat:** No DHT nodes are contacted. Your guest sends a
     short encrypted reply back through your chat, which you paste in hush
     (requires UPnP/NAT-PMP or IPv6 on one side).
3. Send the invitation in any chat (valid for 2 hours). Your guest copies it,
   opens hush, and chooses **Got an invitation? Paste it here**.

Direct calls expose participant IP addresses between host and guests (or your
VPN IP if your VPN is active before starting/joining). If both sides sit behind
strict NATs or the same VPN exit, use a different network/server on one side or
connect through a relay.

### Group calls (up to 32 participants)

- Rooms support up to **32 participants**. Above 9 participants, hush displays
  the cameras of the most recent active speakers.
- **Without a relay:** The call starter forwards encrypted media to peers
  (~5 Mbit/s upload for 4 people, 9 for 8, 18 for 16, and 30 for 32 with all
  cameras on) and reduces active cameras on constrained links to protect voice.
- **With a Protocol v4 relay:** `hush-relay` acts as an untrusted,
  payload-blind Selective Forwarding Unit (SFU), filtering camera layers to
  each viewer's active speakers while preserving audio, screen shares, and room
  control frames—removing the starter's 30 Mbit/s upload bottleneck.

### Leave and rejoin

- Press **Leave** to exit; the remaining participants stay connected. When
  everyone leaves, the room ceases to exist.
- On Android, calls continue in the background while you switch apps until you
  hang up.
- To rejoin an ongoing call, enter its code again: on the same device, any code
  seen in that call works until you leave another call or close hush; on
  another device, the last displayed code works for five minutes.
- If the starter leaves in **Standard** mode, another participant takes over as
  host (receiving peer addresses to keep the room connected). In **Zero-Trace
  Relay** mode, host failover stays strictly relay-only with no direct-IP
  disclosure.

### Window, media, and verification controls

- **Window size:** Desktop opens maximized with the taskbar/shelf visible;
  double-click the background or any tile to toggle full screen. Android runs
  full screen.
- **Camera, mic & screen sharing:** Toggle mic, camera (plus front/back switch
  on Android), and screen/window sharing from the dock. On Android, hush stays
  hidden while sharing—switch to the app you want others to see.
- **Verify (SAS):** Open **Verify** in a call to compare the 40-digit security
  code (two lines of four 5-digit groups). The code is cryptographically bound
  to the room, protocol version, MLS epoch, and every current participant's
  keys, detecting any man-in-the-middle attempt by a relay or failover host.

## Running your own relay (Protocol v4)

`hush-relay` is bundled with Windows installers, Linux packages, and the macOS
app (`hush.app/Contents/MacOS/hush-relay`) and listens on **UDP 3478**. Both
clients and relays must run **Protocol version 4** (legacy v3 `P2C3` clients
receive an explicit upgrade notice instead of timing out as a missed call).

### One-tap URI & QR onboarding (desktop and Android)

Print a checksummed, ready-to-share `hush://relay?...` link directly from your
relay:

```sh
HUSH_RELAY_KEY=<64 hex characters> hush-relay --print-uri 203.0.113.10:3478
```

Open **Relay & Zero-Trace Privacy** in the lobby on Windows, macOS, Linux, or
Android to:

- Paste or open a `hush://relay?...` URI (or share its scannable QR card with
  another device).
- Toggle **Zero-Trace Relay Mode** (disables DHT, UPnP/NAT-PMP, LAN discovery,
  direct-IP failover, and automatic GitHub update checks; negotiates
  per-client P-384 ECDHE relay session keys).
- Toggle **CBR Traffic Shaping** (pads packets to uniform size buckets, sends
  dummy cover packets, adds bounded timing jitter on UDP 3478, and disables
  audio DTX).

Pinned relay credentials are sealed using your operating system's secure
storage (Windows DPAPI, AndroidKeyStore AES-GCM, macOS Keychain, or Linux
Secret Service with an ephemeral in-memory fallback).

### Desktop environment-variable overrides

Headless or scripted desktop launches can override relay settings via
environment variables (malformed keys fail closed):

- `HUSH_RELAY_ADDR=<IP:port>` — numeric IPv4/IPv6 relay address
- `HUSH_RELAY_KEY=<64 hex chars>` — shared 32-byte transport authentication key
- `HUSH_RELAY_HOP2=<IP:port>` & `HUSH_RELAY_HOP2_KEY=<64 hex chars>` — optional
  second-hop relay chaining
- `HUSH_PRIVACY_MODE=zero-trace` — enforce Zero-Trace Relay mode
- `HUSH_CBR_SHAPING=1` — enable CBR padding, cover packets, and timing jitter

For a full walkthrough covering key generation, firewall rules, `systemd`,
upgrades, and troubleshooting, see **[DEPLOYMENT.md](DEPLOYMENT.md)**.

## License, trademarks, and security

- **License:** Hush is open-source software licensed under the
  [Apache License, Version 2.0](LICENSE). Third-party dependency notices are
  listed in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
- **Trademarks:** The **hush** name, wordmark, and icons are governed
  separately by [TRADEMARKS.md](TRADEMARKS.md).
- **Security:** Read [SECURITY.md](SECURITY.md) for the full threat model,
  known limits, and private vulnerability reporting instructions.