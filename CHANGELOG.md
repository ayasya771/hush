# Changelog

All notable changes to hush are recorded here. The format follows
Keep a Changelog and the project uses semantic versioning.

## Unreleased (Protocol v4 Architecture & Privacy Upgrades)

### Added

- **Protocol version 4** with bounded 32-bit `HushFrame` framing, explicit version
  negotiation, and backward `P2C3` upgrade-notice replies for v3 peers.
- **Zero-Trace Relay mode & Blinded SFU (`core-relay` + `core-net`):** disables BitTorrent
  DHT, UPnP/NAT-PMP, LAN announcements, and direct-IP failover; routes rooms via per-client
  P-384 ECDHE transport session keys (`RelaySessionInit`/`RelaySessionAck`), selective
  speaker SFU layer filtering (`SfuSubscribe` for up to 32 participants), optional 2-hop relay
  chaining (`HopForward`), and CBR packet bucket padding + dummy cover packets (`MEDIA_KIND_COVER`).
- **One-tap `hush://relay` URIs & QR onboarding + full Android parity:** checksummed
  `hush://relay?...` URIs, built-in ISO/IEC 18004 QR encoder (`core_net::qr`), Android
  `hush://` intent filters, desktop URL handlers, `hush-relay --print-uri <IP:PORT>`, and
  the in-app **Relay & Zero-Trace Privacy** sheet.
- **OS-backed secret storage & RAM locking:** `keystore.rs` (Windows DPAPI, AndroidKeyStore
  AES-GCM, macOS Keychain, Linux Secret Service / ephemeral memory fallback) and `memlock.rs`
  (`VirtualLock` / `mlock` / `MADV_DONTDUMP`).
- **Cross-platform capture protection & Apple iOS bridge foundation:** macOS 14+ window
  capture exclusion (`NSWindow.sharingType = .none`) + active capture warning watch, plus
  `crates/app-client-ios` C-ABI staticlib and `HushSecurityBridge.swift` (`HushSecureContainer`,
  `HushCaptureMonitor`, `HushKeychain`).
- **Acoustic & Spatial Media:** 256-tap decimated NLMS acoustic echo canceller in `core-dsp`
  and constant-power spatial stereo playout (`next_stereo_frame` / `push_playback_stereo`)
  in `core-media`.
- **Cryptographic group hardening:** room/version/epoch SAS binding (`bound_security_code`),
  rejection-sampled SAS formatting, monotonic media sequences + 64-packet sliding replay
  window (`seal_media_checked`/`open_media_for_room`), committer verification (`process_commit_from`),
  immediate `clear_pake_key()`, and memory-zeroized `Invitation::secret`.
- **Supply-chain & CI hardening:** dropped `clap`/`atty` (`RUSTSEC-2021-0145`,
  `RUSTSEC-2024-0375`) via `nnnoiseless` `default-features = false`, removed `LGPL-2.1-or-later`
  from `deny.toml`, fixed `ci.yml` checkout `with:`, added deterministic `SOURCE_DATE_EPOCH`
  & `--remap-path-prefix` reproducibility, Windows Authenticode & macOS Developer ID /
  notarization CI hooks, and bundled `THIRD-PARTY-NOTICES.md`.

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
- Linux packages for x86_64 and aarch64 (AppImage, .deb, tar.gz), an x86_64 `.rpm`, and a ChromeOS install guide.
- A macOS app for Apple Silicon (macOS 14 or later), shipped as a zipped `hush.app`, a drag-to-Applications `.dmg`, and an installer `.pkg`, with `hush-relay` inside the app bundle.
- `HUSH_RELAY_KEY` for authenticated, encrypted relay datagrams using ChaCha20-Poly1305.
- A bounded missed-call check: the client retries the join a few times and then reports "Call was missed" instead of waiting forever.
- The Edition VI logo kit in the application: the lobby and in-call header carry the light or dark signature for the active theme, and the window icon follows the theme too.
- Windowed-maximized as the default on Windows, Linux, and ChromeOS (taskbar visible), with double-click on the background or a video tile toggling true fullscreen; Android opens immersive fullscreen.
- Screenshots and screen recordings of the hush window are blocked on Windows 10 (2004 or later) and Android. The lobby carries no capture notice; a screenshot or screen-recording attempt during a meeting shows a separate short warning for that action while the call stays connected.
- A mobile permission request that asks the operating system for camera and
  microphone access while the application is in use.
- You can come back to a call you left by typing its code again. On the same device every code you saw in that call works until you leave another call or close hush; on another device the code that was showing when you left works for five minutes, with three wrong tries at most.
- Calls to people far away without any server. The person who started the call sends an invitation, and the devices connect directly. A few computers of the BitTorrent network help both sides find each other, or, if you prefer, only a short reply through your own chat. Works behind home routers, one strict network and VPNs, and says why when it cannot work.
- On Android, a button beside the camera button switches between the front and the back camera.
- Android phones can share their screen too. The system asks first, and the call goes on while you show another app.
- Calls with up to 32 people. With more than nine people, the cameras of those who spoke last are shown.
- When the person who started a call leaves, the others stay connected without a relay too, and an invitation sent earlier usually keeps working.
- When the line of the person who passes everything on fills up, hush notices it by the growing delay, mostly before anything gets lost. It then shows fewer cameras and sends leaner speech, so that speech stays complete.
- In calls with three or more people, missing pieces of a picture now come straight from the person who passes everything on. That is quicker and needs far less of their line.
- When the person who started a call leaves, someone who stays takes over letting people in. Until now nobody could join any more, not even the person who had started it.

### Changed

- Sharing a screen or a window starts without its sound. On Windows, a switch in the share picker turns the sound on.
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
- The agreement text is shown without hash markers, with headings and key terms in bold.
- The license was revised on 31 December 2026, with notices about emergency calls, your responsibility for a call, screen capture and privacy. hush asks you to accept it again, and the button works once you have scrolled to the end.
- The relay address variable is `HUSH_RELAY_ADDR` and the network simulator
  variable is `HUSH_NET_SIM`.
- Reduced allocation and copying in chunking, relay decryption, voice bundling,
  video conversion, CPace transcripts and ML-KEM arithmetic; network, audio and
  video buffers are reused without changing wire formats or cryptographic outputs.

### Fixed

- A ninth person could not join a call, because the message that lets someone in grew too long. It can now be up to 128 KB, enough for 32 people.
- When many people joined at the same moment, the person who started the call dropped all of them.
- On Android, nobody heard or saw you any more one minute after you opened another app during a call. The call now goes on.
- On a line that loses packets, people who joined a big call at the same moment could end up alone in it. They now catch up within about one round trip.
- Joining through a relay stays fast in big calls: everyone used to announce themselves again for each greeting of a newcomer. A relay also lets a whole group in at once now.
- The relay sends long messages in small pieces, which more routers let through, and passes on people who reached the host without the relay.
- The light and dark switch sits at the top right of the start screen. It was drawn at the top left.
- The relay no longer accepts forged or tampered datagrams when `HUSH_RELAY_KEY` is set; it seals replies and forwarded packets and drops unauthenticated input.
- A call that never connects now ends with a clear "Call was missed" notice after bounded retries instead of hanging in the join state.
- The Windows ARM64 build now embeds the application icon, matching the x64 and x86 installers.
- The Windows installer no longer flickers: theme branding is applied after the wizard window exists, and the top-right header now shows the green h app icon instead of the full wordmark on both themes.
- The Windows updater launches silently (no console windows flashing) and ignores repeated update clicks while a download or install is in progress.
- A maximized window now fills the work area correctly before the taskbar is shown; double-click enters true fullscreen and brings the window into focus.
- Capture-attempt warnings now appear only in a meeting and distinguish the two cases: "Screenshots are blocked during a meeting" and "Screen recording is blocked during a meeting". Windows detects Print Screen, Win+Shift+S, clipboard screenshots, screenshot tools, Win+Alt+R/G, and known recording tools started or brought forward; Android 14+ reports screenshots and Android 15+ reports screen recordings through system callbacks. The meeting connection is not touched.
- Linux packages use the seal-green application icon, and their metadata no longer describes the software as open source or as storing nothing.
- The `.deb` installs on Ubuntu 24.04 and the `.rpm` installs on current Fedora: both drop the WebKit and app-indicator requirements hush does not use, declare the graphics, font, and input libraries it does use, and state the glibc version they need (2.35 for the `.deb`, 2.39 for the `.rpm`).
- The ARM64 Linux build starts on glibc 2.35 and later, which covers Debian 12 and the Raspberry Pi OS and ChromeOS Linux releases built on it; it needed glibc 2.39 before.
- The AppImage and `.tar.gz` launchers no longer load libraries from the folder they are started in.
- The Windows x64 and x86 builds no longer need the Visual C++ runtime to be installed.
- The Windows updater reads the release details GitHub sends, opens the installer it downloads, and reports a failed download instead of closing hush.
- A desktop with `HUSH_RELAY_KEY` set accepts calls from its local network again, including from Android phones, which have no relay key.
- The Android app no longer closes at launch on Android 14 and later: it now declares the permission the system requires for screenshot notices.
- Screenshots and screen recordings are now really blocked on Android, from the moment hush opens and also after Android rebuilds its window; the window flag that hides hush was never applied before.
- The share button in a meeting now works. On Windows and Linux it copies the plain meeting code and shows the same tick as the copy button; on Android it opens the share sheet with the plain code. It used to make a link to a web address that does not exist, and it held up the call while it ran.
- On Linux under Wayland, a copied meeting code now reaches other apps on GNOME, KDE Plasma, and Sway, and is marked as private for clipboard managers. It used to be cleared the moment it was copied.
- Everyone is heard in a call with three or more people, and speech is no longer cut up on slow connections. Sound from each person, and from each shared screen, now waits in its own queue. It used to share one queue that dropped or overlapped it.
- hush no longer closes in the middle of a call when the connection gets slow. The speech encoder was asked for repeat data that hush never used, and stopped the app when the quality changed.
- On Linux, sharing a screen no longer sends the microphone. The switch for the screen's sound recorded the microphone there, even while it was muted. hush can share that sound on Windows only, so the switch is now shown only there.
- The icon on the Leave button is white and can be seen in both themes.
- The camera works in the Android app. The camera library hush uses has no Android support, so a phone never sent a picture. hush now opens the phone's front camera itself, turns the picture upright however the phone is held, and starts again when Android takes the camera away for a moment.
- Someone who was muted with the camera off could not send video any more. The others reported everything as lost because nothing had arrived, and hush lowered the quality until it switched video off. Silence no longer counts as loss.
- Video no longer breaks up when a device is busy. Finished frames used to be thrown away before they were sent, and the receiver skipped frames without asking for a full picture.
- A busy phone no longer sends only half of its camera pictures. Before sending a picture, hush compared two different clocks, so when the work ran on a slower part of the processor it threw away every second picture.
- After a lost picture, hush asks for a full one until it arrives. Before, a lost answer left the picture damaged for up to a few seconds.
- Phones send each camera picture before they draw your own preview, and leave the sharpening to the camera.
- Sound has less delay. It waited in up to three queues, together as long as 700 milliseconds. Now each voice has one short queue that grows only on a shaky connection, bridges small gaps, and catches up while the person is still talking.
- Android plays and records with low delay, keeps Wi-Fi awake during a call, keeps the screen on, and carries on when headphones are plugged in or out.
- Joining is fast and survives lost packets. Every step is repeated within a fraction of a second; before, a lost packet cost five seconds or the whole attempt. With a relay, a request could also go to a guest, who ignored it.
- Closing the window or going back on a phone says goodbye like the Leave button does. The others kept a frozen picture for ten seconds.
- Joining, leaving, and switching the camera no longer freeze the window while the camera and sound devices open or close.
- Lost packets are repaired instead of heard and seen. Every voice packet repeats the moment before it, up to five on a bad line, and every picture brings spare pieces from which missing ones are rebuilt; on short distances a missing piece is also sent again. Pictures leave evenly instead of in one burst. On a line that loses 5 percent, speech that is missing falls from 3 percent to 0.3 and broken pictures from 15 percent to 0.1.
- A line that always loses a little no longer pushes the quality down until only sound is left.
- Sharing a screen takes about a quarter less time per picture at 1280 by 720 and less than half the time at smaller sizes, and it no longer jumps between two sizes.
- In a call of three or more without a relay, every device sent each packet once per person to the one who passes it along, who then passed on every copy. Each packet now goes out once.
- A person in a call of three or more who missed one key update could not hear or see anything any more. The update is now sent again.
- The app lobby claim now reads "No accounts · No history" to match the documented threat model.

### Removed

- The SPAKE2 handshake, the wrapped room key exchange, and the single key
  media cipher.
- The v2 handshake continuation frames from the live relay path.

### Security

- Relay datagrams are sealed and authenticated with ChaCha20-Poly1305 when `HUSH_RELAY_KEY` is configured; unauthenticated input is dropped.
- Missed-call retries are bounded to a few attempts inside the join window, with no call history kept and no later callback.
- Zeroization coverage for the password-authenticated exchange.
- A dudect timing suite for the password-authenticated exchange.
- Impaired network proofs for the full v3 join on 2G, EDGE, weak 3G, and
  strong 3G.
- Keystores, signing properties, local SDK settings, build output, and
  environment files are ignored by Git and never belong in the repository.
- Every push is scanned for secrets by a leak detection job, and the signing
  key is read from the repository secret settings rather than a file.
