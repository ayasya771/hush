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
- Linux packages for x86_64 and aarch64 (AppImage, .deb, tar.gz), an x86_64 `.rpm`, and a ChromeOS install guide.
- `HUSH_RELAY_KEY` for authenticated, encrypted relay datagrams using ChaCha20-Poly1305.
- A bounded missed-call check: the client retries the join a few times and then reports "Call was missed" instead of waiting forever.
- The Edition VI logo kit in the application: the lobby and in-call header carry the light or dark signature for the active theme, and the window icon follows the theme too.
- Windowed-maximized as the default on Windows, Linux, and ChromeOS (taskbar visible), with double-click on the background or a video tile toggling true fullscreen; Android opens immersive fullscreen.
- Screenshots and screen recordings of the hush window are blocked on Windows 10 (2004 or later) and Android. The lobby carries no capture notice; a screenshot or screen-recording attempt during a meeting shows a separate short warning for that action while the call stays connected.
- A mobile permission request that asks the operating system for camera and
  microphone access while the application is in use.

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
- The agreement text is shown without hash markers and in a bold face.
- The relay address variable is `HUSH_RELAY_ADDR` and the network simulator
  variable is `HUSH_NET_SIM`.
- Reduced allocation and copying in chunking, relay decryption, voice bundling,
  video conversion, CPace transcripts and ML-KEM arithmetic; network, audio and
  video buffers are reused without changing wire formats or cryptographic outputs.

### Fixed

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
