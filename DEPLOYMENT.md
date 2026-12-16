# Operating a hush relay

The relay brokers encrypted meeting frames. It never holds call keys and
cannot read media or control payload plaintext.

## Exposure

The relay speaks UDP. Publish exactly one port:

| Port | Protocol | Purpose |
| --- | --- | --- |
| 3478 | UDP | Meeting frames and cookie challenges |

Clients also discover peers on the local network over multicast UDP 239.255.42.99.
That traffic stays on the local segment and must not be forwarded.

Do not expose the relay through a TCP to UDP tunnel. Frame ordering and
address validation depend on the datagram path.

## Running

```
hush-relay 0.0.0.0:3478
```

The process prints one startup line with its version, protocol version, and the
bound address. It then runs until it receives a termination signal. There is
no state to flush, so a restart is safe.

Run it under a supervisor with automatic restart:

```
[Unit]
Description=hush relay
After=network-online.target

[Service]
ExecStart=/opt/hush/hush-relay 0.0.0.0:3478
Restart=always
RestartSec=2
User=hush
Group=hush
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6
MemoryMax=256M

[Install]
WantedBy=multi-user.target
```

## Sizing

Each live slot holds a host address, registrants, and pending joiners. The
relay keeps at most 4096 live slots and at most 256 slots per source address.
A slot expires when its room goes idle.

The relay keeps no transcripts. Memory use is dominated by the reassembly
buffers, which are capped at 64 pending messages and 4 per source, each at
most 16 chunks.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `HUSH_RELAY_BIND` | `0.0.0.0:3478` | Listen address |
| `HUSH_RELAY_JOIN_BURST` | 30 | Join requests per burst |
| `HUSH_RELAY_JOIN_REFILL_MS` | 2000 | Join burst refill period |
| `HUSH_RELAY_SLOT_BURST` | 20 | Slot registrations per burst |
| `HUSH_RELAY_SLOT_REFILL_MS` | 3000 | Slot burst refill period |
| `HUSH_RELAY_MAX_LIVE_SLOTS` | 256 | Live slots per source |
| `HUSH_RELAY_MAX_SLOTS` | 4096 | Live slots overall |
| `HUSH_RELAY_KEY` | (unset) | 64-character hex key that seals and authenticates relay control frames |

Set `HUSH_RELAY_KEY` to the same 64-character hex value on the relay and on
every client to encrypt and authenticate relay control frames with
ChaCha20-Poly1305. A relay with a key drops unauthenticated datagrams and
refuses clients that use a different key. When the key is unset, the relay
keeps the legacy plaintext control mode; use that only on a network you trust.

Raising a burst value weakens the anti-amplification guard. Keep the default
unless a measured load test requires more.

## Monitoring

The relay logs one line at startup and stays quiet afterwards. Use process
metrics rather than log scraping:

- UDP datagrams received and sent per second
- Active sockets and active slots
- Process resident memory
- Packet drops at the host firewall

A sudden rise in slots without a matching rise in client traffic usually means
a client is looping on registration.

## Upgrades

1. Build the new relay and confirm `hush-relay --version`.
2. Replace the running binary during a restart.
3. Confirm the startup line reports the expected version.

A relay and a client must agree on protocol version 3. A relay of a different
protocol version answers a mismatched peer with `UpdateNeeded` instead of
joining it, so mixed versions fail closed.

## Client configuration

Point clients at the relay with `HUSH_RELAY_ADDR`:

```
HUSH_RELAY_ADDR=relay.example.net:3478 hush
```

The client rejects an unparsable value and reports it in the status banner
instead of silently falling back to the loopback default.

When the relay uses `HUSH_RELAY_KEY`, set the same value on the client before
launch. Relay control frames are sealed before they leave the client and
opened only when they authenticate. Without the key, hush falls back to the
legacy unauthenticated relay mode.

## Testing on a slow link

Set `HUSH_NET_SIM` on the client to simulate a degraded network:

| Value | Simulated link |
| --- | --- |
| `gprs2g` | GPRS 2G |
| `edge275g` | EDGE 2G |
| `weak3g` | Weak 3G |
| `strong3g` | Strong 3G |

The value is ignored when it is not one of these names.

## Phone builds

The Android package asks the operating system for camera and microphone
access when it starts and again when a call begins. A user who refuses keeps
the call but sees a notice that the camera or microphone is blocked. The app
never captures without the operating system's permission.

## Release builds

The Windows installers are produced by `scripts/build-windows-installers.ps1`.
It needs NSIS and the `x86_64-pc-windows-msvc`, `i686-pc-windows-msvc`, and
`aarch64-pc-windows-gnullvm` Rust targets. The 64 bit installer ships the
desktop client and the relay. Set `HUSH_NSIS_DIR` when NSIS is not on the
path. The 64 bit ARM build links with the llvm-mingw toolchain, which the
script downloads on demand and keeps outside the repository.

Linux packages are produced by `scripts/build-linux-package.sh`. It builds the
x86_64 and aarch64 binaries and writes AppImage, .deb, .rpm, and tar.gz
packages under `dist/linux`, including the desktop entry, the app icon, and the
relay. ChromeOS runs the Linux package in its Linux container; see
`installer/chromeos/INSTALL.md`.

The Android package is produced by `scripts/build-android-package.sh`. It
needs the Android SDK with platform 34, build tools 34.0.0, the NDK, a JDK
17, and `cargo-ndk`. Point `ANDROID_HOME` and `ANDROID_NDK_HOME` at the
installations. The script builds the Rust libraries, assembles the release
build, and writes `dist/android/hush-app.apk` with its checksum.

Release signing material stays outside the repository. Put the keystore on
the build machine, export `HUSH_KEYSTORE_PATH`, `HUSH_KEYSTORE_PASSWORD`, and
`HUSH_KEYSTORE_ALIAS`. For the release workflow, store the keystore file as
base64 in the `HUSH_KEYSTORE_BASE64` secret, and the password and alias in
`HUSH_KEYSTORE_PASSWORD` and `HUSH_KEYSTORE_ALIAS`. The workflow writes the
keystore to a temporary path, signs the APK, and deletes it with the runner.
The keystore files, credentials, and local SDK settings are ignored by Git,
and every push is scanned for secrets.
