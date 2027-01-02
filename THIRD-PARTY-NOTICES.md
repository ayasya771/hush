# Third-party notices

hush is open-source software licensed under the Apache License, Version 2.0
([LICENSE](LICENSE)); brand marks are governed separately by [TRADEMARKS.md](TRADEMARKS.md).
The third-party components below remain under their own licenses.

The release pipeline lists the Rust dependency graph of the desktop binaries
in `dependencies-*.txt` files attached to tagged releases.

## Slint

The interface is built with Slint 1.19.1.

Slint is offered under three terms:

- GPL-3.0-only
- Slint Royalty Free License 2.0
- Slint Software License 3.0

This distribution uses Slint under the Slint Royalty Free License 2.0 and the
Slint Software License 3.0, and not under the GPL-3.0-only option. The GPL
option is deliberately excluded from the dependency policy in `deny.toml` so
that a future dependency change cannot silently fall back to it.

The Slint licence texts are shipped with the Slint distribution and are
reproduced in the Slint source tree under `LICENSES`.

## Direct dependencies

| Component | Version | License |
| --- | --- | --- |
| slint | 1.19.1 | Slint Royalty Free 2.0 or Slint Software 3.0 |
| arboard | 3.7.0 | MIT or Apache-2.0 |
| cpal | 0.15.3 | Apache-2.0 |
| xcap | 0.9.11 | Apache-2.0 |
| rusty-opus | 1.2.1 | BSD-3-Clause |
| rusty_h264 | 0.17.4 | BSD-2-Clause |
| nnnoiseless | 0.5.2 (default-features = false) | BSD-3-Clause |
| mls-rs | 0.58.0 | Apache-2.0 or MIT |
| mls-rs-core | 0.27.0 | Apache-2.0 or MIT |
| mls-rs-crypto-rustcrypto | 0.24.0 | Apache-2.0 or MIT |
| mls-rs-crypto-traits | 0.22.0 | Apache-2.0 or MIT |
| p384 | 0.14.0 | Apache-2.0 or MIT |
| chacha20poly1305 | 0.10.1 | Apache-2.0 or MIT |
| hkdf | 0.12.4 | MIT or Apache-2.0 |
| sha2 | 0.10.9 | MIT or Apache-2.0 |
| subtle | 2.6.1 | BSD-3-Clause |
| zeroize | 1.9.2 | Apache-2.0 or MIT |
| getrandom | 0.3.4 | MIT or Apache-2.0 |
| ringbuf | 0.5.3 | MIT or Apache-2.0 |
| socket2 | 0.5.10 | MIT or Apache-2.0 |
| thiserror | 2.0.21 | MIT or Apache-2.0 |
| raw-window-handle | 0.6.2 | MIT, Apache-2.0 or Zlib |
| cameras | 0.3.2 | MIT or Apache-2.0 |
| android-activity (Android) | 0.6.1 | MIT or Apache-2.0 |
| jni (Android) | 0.22.4 | MIT or Apache-2.0 |
| ndk (Android) | 0.9.0 | MIT or Apache-2.0 |
| oboe (Android) | 0.6.1 | Apache-2.0 |
| androidx.core (Android) | 1.13.1 | Apache-2.0 |
| Kotlin standard library (Android) | 2.4.20 | Apache-2.0 |

The website uses the Bodoni Moda, Manrope and IBM Plex Mono fonts, each under
the SIL Open Font License 1.1.

## Transitive dependencies

The transitive graph is resolved from crates.io under the licences permitted by
`deny.toml`: 0BSD, Apache-2.0, Apache-2.0 with the LLVM exception,
BSD-1-Clause, BSD-2-Clause, BSD-3-Clause, BlueOak-1.0.0, BSL-1.0, CC0-1.0,
ISC, MIT, Unicode-3.0, Unlicense, and Zlib.

The dependency policy is enforced in continuous integration with
`cargo deny check advisories bans licenses sources`.