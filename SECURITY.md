# Security policy

## Reporting a vulnerability

Send a report to ayasya2007batta@outlook.com. Include the affected version,
the platform, the steps to reproduce, and the impact you observed.

Do not open a public issue for a vulnerability, and do not include call keys,
meeting passwords, or captured media in a report.

## What to expect

- Acknowledgement within three working days
- An assessment of severity and impact
- A fix release, or a written explanation when a change would break compatibility
- Credit in the release notes when you want it

## Supported versions

| Version | Status |
| --- | --- |
| 2.0.x | Supported (Protocol v4) |
| 1.0.x | Unsupported (Protocol v3) |

Only the latest release receives fixes. Protocol version 4 is required for
joining a meeting (v3 `P2C3` probes receive an explicit upgrade notice).

## Threat model

The relay is treated as hostile. It sees source addresses, frame sizes, and
timing. It cannot derive the meeting password, the CPaceOQUAKE session key,
the MLS group key, or the media keys.

In Protocol v4, relay datagrams between a client and the relay are protected
with ChaCha20-Poly1305 using per-client ephemeral P-384 ECDHE session keys
(`RelaySessionInit`/`RelaySessionAck`), authenticated under a shared 32-byte
`HUSH_RELAY_KEY` when configured. When both sides share the key, an observer
on the path cannot read or forge relay control frames, and sibling clients
sharing the same PSK cannot decrypt each other's relay transport envelopes.
When `HUSH_RELAY_KEY` is not set, hush keeps unauthenticated relay transport.
Enabling **Zero-Trace Relay** mode disables BitTorrent DHT, UPnP/NAT-PMP, LAN
discovery, direct-IP failover, and automatic GitHub update checks, routing all
signaling and media exclusively through the configured relay (or an optional
2-hop relay chain). Enabling **CBR Traffic Shaping** pads packets to fixed size
buckets, injects dummy cover packets, disables audio DTX, and adds bounded
timing jitter on UDP 3478 to mitigate traffic analysis; a global passive
observer may still correlate coarse session start/stop activity and endpoints.

A far call uses no server. The invitation carries a random 256-bit secret, the
time it ends, and the host's internet addresses. Whoever has the invitation can
join until it ends, so it is as sensitive as a meeting code. A quick invitation
also names a few ordinary computers of the public BitTorrent network. To find
them, hush first asks well-known entry computers of that network. The chosen ones
hold the addresses of the host's guests for a while under a random-looking number.
They see those addresses, the host's address, and when each side asks. The host
keeps asking them until the call is over, so that people who left can come back.
They cannot join, read, or change the call. They can stay silent or give wrong
addresses; then hush uses what the others say and sends a limited number of small
packets to the wrong address. In the worst case one of them can place itself
between two people and pass the encrypted call on, as a relay would. Addresses
seen on that network can be recorded by others who watch it. With "Only through my
chat" none of those computers is asked, and the guest's reply is encrypted for the
host.

In a far call the host and the guests see each other's internet address. Guests
do not see the addresses of other guests until the host leaves; the goodbye then
gives them to the two people next in line, and the addresses of those two to the
others. The two also get the invitations, so that latecomers still find the call.
Hush uses them there only if that person agreed to the strangers' computers too.
With a VPN, hush uses only the path through the VPN: it does not add an IPv6
address that would go around it and does not ask the home router for a port.
Switch the VPN on before you start or join the call. People you already talk to
know your earlier address, and an IPv6 connection that already runs can go on
beside a VPN that does not carry IPv6.

A host that is compromised can observe the media it receives and the members
it admits. A guest that is compromised can observe the media it receives until
the host removes it and a new epoch is committed.

The client trusts the operating system for camera, microphone, and screen
capture, and trusts the local filesystem and OS keystore for the profile record
that holds the sealed device identity and pinned relay URI.

## Known limits

- Relay datagrams are authenticated only when the relay and the clients share
  `HUSH_RELAY_KEY`. Without the key, an active attacker on the path can tamper
  with or impersonate the relay handshake. Even with `HUSH_RELAY_KEY`,
  Zero-Trace Relay mode, and CBR Traffic Shaping enabled, a relay operator or
  on-path observer still sees the client endpoint address and coarse session
  timing.
- To let far guests in (Standard mode only), hush asks the home router over
  UPnP or NAT-PMP to open one UDP port for the call and closes it when the call
  ends. If hush is stopped abruptly, the router may keep the port open for up
  to two hours, and some routers keep it until they are restarted.
- When one network gives every connection a new port, the other side tries up to
  3,000 ports of that address with small packets for a few seconds. The same can
  happen when someone takes over a call.
- Without a relay, the person who started the call passes on the encrypted media
  of everyone, and sees who sends how much and when.
- A nonempty malformed relay key is rejected instead of silently selecting the
  unauthenticated mode.
- The relay binds slot registration to the exact UDP endpoint already recorded
  for that sender, or to an endpoint already admitted to the room. The current
  relay protocol has no per-device proof for migrating an active registration
  after a network or socket change; another admitted room member must keep or
  re-register the slot. Room membership is capped at 32 members per room, and
  slot registrants and pending joins per slot are capped at 256 entries each to
  bound relay state and forwarding work.
- A missed call is reported after a few bounded retries inside the join window.
  No call history is kept and no callback is attempted later.
- Screen-capture protection works on Android, Windows 10 (2004 or later), and
  macOS 14+ (`NSWindow.sharingType = .none` + background capture warning watch),
  not on Linux. On iOS/iPadOS, `crates/app-client-ios` provides the
  `HushSecureContainer`, `HushCaptureMonitor`, and `HushKeychain` security
  foundation. It covers the hush window only; other windows, notifications, and
  the system UI remain capturable. hush cannot detect every recording tool or
  device camera; during a meeting it shows a separate warning for screenshot
  attempts (Print Screen, Win+Shift+S, screenshots placed on the clipboard,
  screenshot tools) and for recording attempts it can observe (Win+Alt+R/G,
  known recording tools started or brought forward, and Android 15+
  screen-recording callbacks), while its window stays hidden from capture;
  Android 14+ reports screenshots through the system screen-capture callback.
- Active device keys and secrets are locked in memory (`VirtualLock` / `mlock`
  / `MADV_DONTDUMP`) and stored under OS-backed protection (Windows DPAPI,
  AndroidKeyStore AES-GCM, macOS Keychain, or Linux Secret Service with an
  in-memory ephemeral fallback when no keyring service is available) rather than
  plaintext disk records.
- In Standard mode on Windows and Android, hush checks GitHub for a new version
  each time it starts, so GitHub sees your IP address. In Zero-Trace mode,
  automatic update checks are disabled.
- Timing side channels in the password-authenticated exchange are measured by
  the dudect suite and are not proven absent.
- On a phone, the operating system asks the user for camera and microphone
  access. The app asks again while a call is being started and tells the user
  when access is refused.

## Signing material and local files

The repository holds no keys. The Android signing key, the keystore file, the
machine's Android settings, the build output folder, and the per-device
profile file all stay outside the repository and are listed in the ignore
file. The release workflow reads signing secrets (Android keystore, Windows
Authenticode, Apple Developer ID/notarization, and optional `minisign` keys)
from the repository's secret settings and emits Sigstore build provenance
attestations alongside `SHA256SUMS` files, so signing keys are never written
into shared files.

Every push is scanned for leaked keys, tokens, and passwords. A finding fails
the build.