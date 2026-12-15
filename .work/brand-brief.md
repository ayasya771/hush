# hush landing page: copy brief (final strings for landing/index.html)
**task-1 · copy-lead · 16 Dec 2026 · checked against the app, Edition VI kit, fact sheet and the built page**

## Decisions on the page you have
1. **Hero.** Keep the H1. Change eyebrow to `The door · v1.0.0` (the book's cover kicker; ends the repetition) and the subtitle to:
   > **Encrypted video calls on Windows and Android. One code. No accounts. No history.**
   13 words, 78 characters: category, both platforms, the mechanism and the two absences in the headline's two-beat rhythm. Your current sub repeats the eyebrow, drops "history", and "No account to make" is weaker than the brand's own "No accounts. No history." The E2EE claim is already carried verbatim in Verify, so the hero does not need "End-to-end" twice. If you must keep an encryption eyebrow: `Encrypted peer-to-peer calls` (the lockup line) + `Video calls on Windows and Android. One code. No accounts. No history.` — second best, still add history. If you want E2EE in the hero: `End-to-end encrypted video calls on Windows and Android. One code. No accounts. No history.` (16 words) with `The door · v1.0.0` above it.
2. **Relay.** Lead with the LAN-direct fact, then the relay need, then what it cannot do and what it sees. Mention Android explicitly: `The 1.0.0 Android app has no relay setting.` Do not write "Android is local-network only" as a promise (code-verified, not device-tested); "no relay setting" is the honest, sufficient line.
3. **Plain limits.** Yes. Add the unauthenticated relay address / on-path observer, the missed call, screen share Windows-only, the self-hosting licence limit, and the local profile on a shared machine. The call-visibility limit is already the lede of 02; don't repeat it. (It is not a "no logs" problem; see 4.)
4. **No logs.** Confirmed: no "No logs" claim anywhere on the page. Keep "No accounts · No history". The real app lobby reads "NO ACCOUNTS · NO LOGS · 1.0.0" (app.slint:1226) — your mockup is stylised, so don't caption it as a screenshot. The relay prints one startup line and stays quiet; OS/network logs are outside hush.
5. **Accuracy and slop.** No AI slop on the page. One real error: **"Close the door."** is not a user step (the user joins; they do not close anything) and it breaks the identity rule — the door is always shut, never opened or closed. Replace it with Join and move the closing idea below the steps. Other exact fixes follow.

## Order and job (keep the built order)
Hero (promise + platform + one action) → **01 · The room** (three steps + Verify band) → **02 · What stays in the room** (limit-first lede, four facts, Plain limits) → **03 · Download** (files, sizes, unsigned/permission/licence notes) → footer (links, security contact). Hero, Verify and Download are the three actions. No features grid, FAQ, pricing, testimonials or stock. Keep the Fig. 01/02 captions: they are the book's own sentences.

## Exact copy and edits for landing/index.html
**Hero**
- Eyebrow: `The door · v1.0.0` (replaces "End-to-end encrypted calls · Windows + Android").
- Sub: `Encrypted video calls on Windows and Android. One code. No accounts. No history.`
- Buttons: `Download for Windows` / `Download for Android` ("Get it for Android" → "Download for Android").
- Rail: `For — Windows & Android` / `Release — Version 1.0.0` / `License — Personal use`. Use `&` in mono labels, "and" in prose.
- Meta description: `Encrypted video calls on Windows and Android. One code. No accounts. No history. Nothing kept.` (og/twitter: same without "Nothing kept.").

**01 · The room**
- Title: keep `One code. / Everyone you let in.`
- Lede: `A name, a six-character code and the people you choose. Nothing to sign up for.`
- 01: `Open hush.` / `Type the name everyone will see. Press New meeting.`
- 02: `Share the code.` / `Send the six-character meeting code to the people you want in. Send it as shown; it is case-sensitive.`
- 03: `Join.` / `Type the code you were sent. Everyone who enters the same code lands in the same call.`
- Closing line under the steps: `When everyone leaves, the call is gone. Nothing is recorded or kept.`
- Verify band: `Open Verify on every screen. If these numbers match on every screen, this call is end-to-end encrypted. If they do not, end the call and start again.` ("both screens" → "every screen": calls hold more than two; add the mismatch action).

**02 · What stays in the room**
- Title: `Sealed before / it leaves.` (drop "the room"; the kicker says it).
- Lede: `hush does not hide that a call is happening. It hides what is said in it.`
- 01: `Encrypted on your device.` / `Your voice, camera and shared screen are sealed before they leave. Only the people in the room can open them.` ("Scrambled" is README-plain and fine; "Encrypted" matches the title without saying sealed twice.)
- 02: `The relay holds no keys.` / `On the same local network, hush connects directly. Across networks, it needs a relay. The relay passes sealed packets and cannot open a call. It sees addresses, packet sizes and timing.` + small: `Run your own: hush-relay on a computer that stays on; on Windows it is installed with hush. Set HUSH_RELAY_ADDR=host:3478 before starting. The 1.0.0 Android app has no relay setting.`
- 03: `Nothing from the call is written down.` / `No recordings. No call history. No saved media. When everyone leaves, the room is gone.` + small: `Local profile: your name, a device key, your theme and license acceptance. Another user with access to your files can read it. Nothing from a call.`
- 04: keep `No account to make.` / `No email, no phone number, no password. A name and a short code are all you need.`
- Plain limits: `hush does not protect a device someone else already holds, or a device that is already compromised.` / `The relay address is not authenticated. Someone on the path can see who is talking to whom and when.` / `It does not call back after a missed call; it does not know one was missed.` / `It is not a replacement for emergency services.` + small: `Screen share is Windows-only. Self-host a relay for your own calls; public, commercial or organizational relay hosting is not permitted under the license. Full list: security policy.` (link SECURITY.md).

**03 · Download**
- Title: keep `A door for / Windows and Android.`
- Lede: `Version 1.0.0. Pick the file for your computer or phone. No account, no subscription.`
- Windows rows: keep the three files, notes and sizes. Add: `Installs for your user only; no admin needed. The installers are unsigned, so Windows may warn about an unknown publisher.`
- Android: `Android 7.0 and later · 64-bit` (the APK is arm64-v8a + x86_64; 32-bit phones are not supported). Add: `Open the file on your phone and allow installs from this source. Allow camera and microphone when asked; otherwise the other side cannot see or hear you.`
- Licence: `hush is personal-use software, not open source. Accept the license on first launch. Read the license.`
- Checksums: keep the link; landing/downloads/SHA256SUMS.txt matches all four artifacts (recomputed). Do not publish dist/android/hush-app.apk.sha256 (stale).
- Footer: `Windows + Android` → `Windows & Android`; add `Security reports: ayasya2007batta@outlook.com` if there is room.

## Claims to avoid
- **Never:** anonymous, untraceable, invisible; "nothing stored / no data / no logs"; military-grade, bank-level, unbreakable, 100% secure, zero-knowledge, audited, quantum-proof; open source, source-available, free; call-anyone-anywhere, any network, no servers; iOS/Mac/Linux/web; participant counts, HD/4K/low-latency, comparisons, stats, testimonials; "latest release" or GitHub Releases; "encrypted peer-to-peer calls" except as the lockup/mockup tagline. No "Create Call", "Press Join" or "symbols": the README is stale; verify is numbers.
- **Slop ban:** seamless, effortless, bulletproof, cutting-edge, state-of-the-art, next-gen, revolutionary, game-changing, reimagined, elevate, unlock, empower, privacy-first, privacy by design, "your privacy matters", "peace of mind", "take back your privacy", "in today's world", "tired of…", "ready to…", "introducing", "meet hush", "the future of…", quietly, hush-hush, ghost, fortress, vault, shield, spy, secret, zero-trust, trustless. No "we/our"; no door wordplay ("step through", "open the door", "come in"); no exclamation marks, emoji, question headings or em-dash pileups.
- **One style call:** the book writes "hush" lowercase everywhere, even sentence-initial; the page mixes "Hush" and "hush". I recommend lowercase and changing the four sentence-initial instances; otherwise capitalise consistently. Don't mix.

## Voice, type, finish
- **Voice:** plain over clever; limit first; facts not costumes; lowercase-leaning; verbs do the work; name things as users meet them (New meeting, meeting code, Verify, relay); count people honestly; say it once. US "license"; "Windows and Android" in prose, "Windows & Android" in labels.
- **Type/finish:** Bodoni Moda 500, italic 400 seal for the turn; Manrope 400/600 16–17 px, ledes ≤ 48ch; Plex Mono 400/500 for kickers, labels, files, code, small print; codes Plex Mono Medium 0.08 em, never re-cased. Paper #F4F0E7, ink #1A1713, seal #1E4A3A, leaf #FAF8F3, vellum #EFEADF; 1 px rules; flat only; stay on paper; green only on knob, italic turns, kickers, links; ink buttons. Header signature-small (32 px renders fine); footer signature-on-seal at 30 px is below the book's medium range (40–96) — acceptable as the book's own footer does it, or bump to 40 px. One door per lockup; keep Fig. 01/02.

## Checks (not part of the brief)
- Recomputed SHA-256 for landing/downloads/{hush-app.apk, hush-setup-arm64.exe, hush-setup-x64.exe, hush-setup-x86.exe} match SHA256SUMS.txt; page sizes (6.6 / 6.3 / 6.3 / 36.2 MB) match the bytes.
- App: app.slint:1129 "New meeting", :1157 "OR JOIN WITH A CODE", :1182 "MEETING CODE", :1815 "Verify Security Code", :1860 "If these numbers match on every screen…", :1226 "NO ACCOUNTS · NO LOGS · 1.0.0"; lib.rs:57/122–139 relay env only, default 127.0.0.1:3478; lib.rs:2024–2048 auto-join at 6 chars; core-crypto:194–209 two lines × four 5-digit groups; build.gradle:61–67 minSdk 24, arm64-v8a + x86_64; core-media xcap only (no Android screen capture); hush.nsi:2/38 per-user install; LICENSE:38 relay hosting restriction; installers NotSigned; GitHub releases API [] (no release); README:32 still points at the empty releases page.
