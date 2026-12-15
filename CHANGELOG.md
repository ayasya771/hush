# Changelog

All notable changes to hush are recorded here. The format follows
Keep a Changelog and the project uses semantic versioning.

## 1.0.0

Protocol version 3.

### Added

- CPaceOQUAKE key agreement over CPace P-384 with the sequential combiner and
  a post-quantum hybrid combiner.
- MLS group sessions with cipher suite 0x0014, per-member media keys, epoch
  authenticator security codes, and a shared meeting-code key.
- v3 control frames: `PakeInit`, `PakeResp`, `PakeFin`, `KeyPackage`,
  `Welcome`, and `Commit`.
- Relay forwarding that admits guests on `Welcome` and forwards `Commit`
  only for authenticated room members.
- Device identity that survives restarts, stored in the profile record.
- Personal-use license acceptance gate on first launch.
- `--version` and `--help` for the client and the relay.
- `HUSH_RELAY_MAX_SLOTS` for an overall cap on live relay slots.
- Continuous integration for format, lint, test, fuzz compile, and dependency
  policy, plus a tag driven release pipeline with checksums.
- Operator documentation for relay exposure, sizing, configuration, and
  upgrades.
- Three Windows installers, one per processor family, and an Android package.
- A mobile permission request that asks the operating system for camera and
  microphone access while the application is in use.

### Changed

- Transport raises the chunk ceiling from 2 to 16 and reassembles with a
  30 second inactivity window.
- Media is sealed per member with ChaCha20-Poly1305 under epoch keys.
- Removal commits are processed before the membership check.
- The host buffers a `KeyPackage` that arrives before the key exchange lands.
- The client reports an invalid `HUSH_RELAY_ADDR` value in the status banner instead
  of ignoring it.
- The client hides its console window when it owns the console, and keeps the
  window when it was started from a terminal.
- The client no longer opens a console window when it is started from the
  desktop.
- The profile folder is named `hush` instead of the old project name.
- The agreement text is shown without hash markers and in a bold face.
- The relay address variable is `HUSH_RELAY_ADDR` and the network simulator
  variable is `HUSH_NET_SIM`.

### Removed

- The SPAKE2 handshake, the wrapped room key exchange, and the single key
  media cipher.
- The v2 handshake continuation frames from the live relay path.

### Security

- Zeroization coverage for the password-authenticated exchange.
- A dudect timing suite for the password-authenticated exchange.
- Impaired network proofs for the full v3 join on 2G, EDGE, weak 3G, and
  strong 3G.
- Keystores, signing properties, local SDK settings, build output, and
  environment files are ignored by Git and never belong in the repository.
- Every push is scanned for secrets by a leak detection job, and the signing
  key is read from the repository secret settings rather than a file.
