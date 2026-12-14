# hush

Encrypted peer-to-peer calls with a relay that never sees plaintext.

hush performs a password-authenticated key exchange with CPaceOQUAKE over
CPace P-384 and a post-quantum hybrid combiner, then establishes a group
session with MLS cipher suite 0x0014. Media is sealed per member with
ChaCha20-Poly1305 under keys that rotate with every group epoch.

No accounts, no server-side logs, no plaintext on the relay.

## Components

| Crate | Role |
| --- | --- |
| `app-client` | Desktop client, Slint interface, capture and call logic |
| `core-relay` | UDP relay that brokers encrypted meeting frames |
| `core-crypto` | CPace, OQUAKE, ML-KEM, HKDF, AEAD, zeroization |
| `core-group` | MLS group lifecycle, key packages, commits, removal |
| `core-media` | Camera, screen, and voice capture and encoding |
| `core-net` | Framing, chunking, cookies, routing, impairment model |
| `core-dsp` | Voice activity, noise suppression, level metering |

## Build

Requires Rust 1.100.1 and a C toolchain for the media dependencies.

```
cargo build --release --locked -p app-client -p core-relay
```

The release profile optimises for size, enables thin LTO, aborts on panic, and
strips symbols. Debug symbols can be produced separately with
`RUSTFLAGS="-C debuginfo=2" cargo build --release --locked` when a crash
report needs to be symbolised.

## Run

```
hush-relay 0.0.0.0:3478
hush
```

The client reads `P2P_RELAY` to locate the relay and defaults to
`127.0.0.1:3478`. On first launch the client shows the personal-use license
and asks for acceptance before any meeting can be created or joined.

```
hush --version
hush --help
hush myprofile
```

A named profile keeps a separate display name, device identity, and license
record under the platform configuration directory.

## Configuration

| Variable | Component | Meaning |
| --- | --- | --- |
| `P2P_RELAY` | client | Relay address, default `127.0.0.1:3478` |
| `HUSH_RELAY_BIND` | relay | Listen address, default `0.0.0.0:3478` |
| `HUSH_RELAY_JOIN_BURST` | relay | Join requests allowed per burst |
| `HUSH_RELAY_JOIN_REFILL_MS` | relay | Join burst refill period |
| `HUSH_RELAY_SLOT_BURST` | relay | Slot registrations allowed per burst |
| `HUSH_RELAY_SLOT_REFILL_MS` | relay | Slot burst refill period |
| `HUSH_RELAY_MAX_LIVE_SLOTS` | relay | Live slots tracked per source |
| `HUSH_RELAY_MAX_SLOTS` | relay | Live slots tracked overall |

Profile location:

| Platform | Path |
| --- | --- |
| Windows | `%APPDATA%\p2p-call-v2\profile.txt` |
| macOS | `~/Library/Application Support/p2p-call-v2/profile.txt` |
| Linux | `$XDG_CONFIG_HOME/p2p-call-v2/profile.txt` or `~/.config/p2p-call-v2/profile.txt` |

## Protocol

Protocol version 3. A peer that announces a different version receives
`UpdateNeeded` and cannot join. The wire carries `PakeInit`, `PakeResp`,
`PakeFin`, `KeyPackage`, `Welcome`, and `Commit`. The relay forwards
control frames only for authenticated room members and admits a guest when the
host answers with a `Welcome`.

Large frames are split into at most 16 chunks and reassembled with a 30 second
inactivity window.

## Security model

- The meeting password is never transmitted. It authenticates the CPace
  exchange.
- The relay forwards ciphertext and cannot derive call keys.
- Media keys are derived per member and per epoch, so a removed member loses
  access to later media.
- Both peers display a matching security code after the group join. Compare it
  out of band before trusting the call.
- The relay is unauthenticated and sees addresses, timings, and frame sizes.

## Verification

```
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --no-deps -- -D warnings
cargo test --workspace --locked
cargo check --manifest-path fuzz/Cargo.toml --locked
```

The test suite includes official CPace P-384 vectors, the end to end relay
handshake, multi-member group lifecycle, impaired network proofs, zeroization
checks, and a dudect timing suite for the password-authenticated exchange.

## Documentation

- [DEPLOYMENT.md](DEPLOYMENT.md) for operating a relay
- [SECURITY.md](SECURITY.md) for reporting a vulnerability
- [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) for dependency licensing
- [CHANGELOG.md](CHANGELOG.md) for release history
- [LICENSE](LICENSE) for the personal-use license terms
