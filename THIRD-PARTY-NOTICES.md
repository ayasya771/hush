# Third-party notices

hush is proprietary software. It is distributed under the personal-use license
in [LICENSE](LICENSE). The components below remain under their own licenses.

The complete dependency graph for a release is produced by the release
pipeline and shipped as `dependencies.txt` beside the binaries, together with
a `SHA256SUMS` file.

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
| nnnoiseless | 0.5.2 | BSD-3-Clause |
| p384 | 0.14.0 | Apache-2.0 or MIT |
| chacha20poly1305 | 0.10.1 | Apache-2.0 or MIT |
| hkdf | 0.12.4 | MIT or Apache-2.0 |
| sha2 | 0.10.9 | MIT or Apache-2.0 |
| subtle | 2.6.3 | BSD-3-Clause |
| zeroize | 1.9.2 | Apache-2.0 or MIT |
| getrandom | 0.3.4 | MIT or Apache-2.0 |
| ringbuf | 0.4.8 | MIT or Apache-2.0 |
| socket2 | 0.5.10 | MIT or Apache-2.0 |
| thiserror | 2.0.21 | MIT or Apache-2.0 |

## Transitive dependencies

The transitive graph is resolved from crates.io under the licences permitted by
`deny.toml`: 0BSD, Apache-2.0, Apache-2.0 with the LLVM exception,
BSD-1-Clause, BSD-2-Clause, BSD-3-Clause, BlueOak-1.0.0, BSL-1.0, CC0-1.0,
ISC, LGPL-2.1-or-later, MIT, Unicode-3.0, Unlicense, and Zlib.

The dependency policy is enforced in continuous integration with
`cargo deny check advisories bans licenses sources`.
