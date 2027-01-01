# hush landing page

A static, zero-build landing page for hush, set in the Edition VI identity system
(*The door, with the Seal for its knob*): warm paper, ink, one seal-green knob, Bodoni Moda,
Manrope and IBM Plex Mono. The page is flat by design — no shadows, glows, glass or gradients.
Light is the default; a sun/moon toggle in the top-right corner switches to the night ground and
remembers that choice on the next visit.

![hush landing page — desktop preview](preview-desktop.png)

## Preview

Double-click `index.html` (fonts, illustrations and local downloads work from `file://`), or serve it:

```powershell
python -m http.server 8787 --directory docs
```

Then open <http://127.0.0.1:8787/>. There is no build step, framework, analytics or third-party request.

## What is on the page

| Section | Job |
| --- | --- |
| Hero | Signature, **Private calls. Nothing kept.**, the short subtitle `Encrypted video calls without the clutter. No accounts, no chat, no feed. Just you and your loved ones.`, and one centred **Download** button that jumps to the download section. |
| 01 · The room | Three steps (open hush, share the code, join), the "when everyone leaves" line, a Verify reminder, and a drawn lobby plate. |
| 02 · Privacy Policies | Four privacy facts with small print on the relay and the local profile, and the app-icon plate. |
| 03 · Download | Beta v1.0.0 artifacts for Windows, macOS, Linux/ChromeOS and Android, with the SHA-256 checksum link and unsigned-Windows/Gatekeeper/sideload notes. |
| Footer | On-seal signature, relay guide, licence, security policy, copyright and Back to top. It sits outside `<main>` so it is exposed as a `contentinfo` landmark. |

The page is deliberately short: no feature grid, FAQ, pricing, testimonials, stock photography or
invented social proof. Its interactions are the light/dark toggle, a scroll-triggered fade for section
heads, steps, facts, download rows and footer blocks, hover/focus states and smooth scrolling (motion
is disabled under `prefers-reduced-motion`).

## Files

| Path | Notes |
| --- | --- |
| `index.html` | Semantic page; all copy and metadata. |
| `styles.css` | Design tokens, layout, responsive rules, motion. |
| `main.js` | Light/dark toggle (light default, choice saved only on click) and the IntersectionObserver fade for content blocks. With JavaScript off or reduced motion on, all content is visible. |
| `site.webmanifest` | App name, colours and local icon paths. |
| `assets/logo/` | Kit SVGs: the five used by the inline sprite (signature small/medium/large, signature on seal, app icon), plus the two reverse variants used by the root README's dark-mode lockup. |
| `assets/fonts/` | WOFF2 subsets: Bodoni Moda roman + italic, Manrope, IBM Plex Mono 400/500, plus the three SIL OFL licence files. |
| `assets/favicon/` | Favicon, Apple touch icon and manifest icons from the kit. |
| `assets/og-image.png` | 1200 × 630 social card, built from the page's own type and palette. |
| `downloads/` | The eight beta v1.0.0 artifacts, copied from `dist/`, and `SHA256SUMS.txt`. |
| `preview-desktop.png`, `preview-mobile.png` | Full-page reference screenshots. |

## Brand & assets

- **Grounds and colour.** The page moves through the three brand grounds: paper `#F4F0E7`
  (with leaf `#FAF8F3` and vellum `#EFEADF` plates), obsidian `#161411` (plight `#F2EDE2`,
  ink II `#C9C0B1`, muted `#A79C8B`, sage `#9FC3AB`), and seal green `#1E4A3A`.
  Reference rules, muted copy and fine print were checked at WCAG 2.2 AA contrast.
- **Green belongs to the knob.** Seal green is used for the mark's knob, the hero and section
  italic turns, kickers, links and the final grounds; body text is ink.
- **Type.** Bodoni Moda (500 display, 400 italic), Manrope (400/600), IBM Plex Mono (400/500).
  Fonts were subset to Latin with `fontTools` and self-hosted. The kit's `fonts/` folder ships the
  roman Bodoni variable font only; the italic face was recovered from the WOFF2 embedded in the kit's
  `index.html` and is covered by the same SIL OFL licence.
- **Logo usage.** Header: app icon tile at 26–30 px. Hero: large signature from 900 px wide, medium
  below it. Lobby plate: small signature. Footer: signature on seal. Plate: primary seal-green app
  icon. Clear space and "one door per lockup" rules are kept. The wordmarks are inline SVGs whose ink
  and seal-knob fills follow the active theme; the app icon keeps its seal-green tile and paper mark
  so it stays legible on both grounds. No logo is outlined, shadowed or stretched.
- **What is drawn vs. captured.** The lobby plate (Fig. 01) and door plate (Fig. 02) are HTML/CSS
  illustrations built from the current app's palette and labels, not screenshots. The lobby's footer
  reads `NO ACCOUNTS · NO HISTORY · V1.0.0`, matching the shipped app's footer and the documented
  threat model (the relay sees addresses, sizes and timing, and prints one startup line). The illustration is labelled as a figure, not a screenshot.

## Downloads

`docs/downloads/` is where the page's v1.0.0 artifacts live:

| File | Size | Notes |
| --- | --- | --- |
| `hush-setup-x64.exe` | 6.8 MB | Most Windows PCs, 64-bit |
| `hush-setup-arm64.exe` | 6.4 MB | Windows on ARM |
| `hush-setup-x86.exe` | 6.5 MB | Older 32-bit Windows |
| `hush-1.0.0-macos-arm64.zip` | 7.1 MB | Apple Silicon Macs (M1 or later), macOS 14+; zipped `hush.app` bundle, drag to Applications |
| `hush-app.apk` | 36.3 MB | Android 7.0+, arm64-v8a and x86_64; 64-bit only |
| `hush-1.0.0-linux-x86_64.AppImage` | 9.1 MB | Linux x86_64 (Intel/AMD), ChromeOS |
| `hush-1.0.0-linux-aarch64.AppImage` | 8.7 MB | Linux ARM64 (Chromebooks, Pi 4/5) |
| `hush_1.0.0-1_amd64.deb` | 7.1 MB | Debian/Ubuntu/Fedora (installed) |

All links are relative, so the page and `downloads/` must be deployed together (or the hrefs updated).
`SHA256SUMS.txt` is recomputed from the files present and matches all eight artifacts: the three
Windows installers, the macOS app zip, the Android APK, the two AppImages and the amd64 `.deb`.
`scripts/build-macos-app.sh` also produces a drag-to-Applications `.dmg` and an installer
`.pkg` (and `SHA256SUMS-macos.txt`) under `dist/macos/`; those are attached to GitHub Releases.
When a Mac installer is copied into `downloads/`, add its row to the page and recompute
`SHA256SUMS.txt`. The `.rpm` and `.tar.gz`
builds live under `dist/linux/` and are not linked from the page. The release workflows attach every
artifact to a GitHub Release on a `v*` tag; no tag has been published yet, so the page does not link to
a Releases page. When a release is published, point the rows at the release assets and update this
README if needed.

The Downloads section labels these builds **beta**, links `SHA256SUMS.txt`, and tells testers to verify
the checksums before installing; it also warns that the Windows installers are unsigned (SmartScreen
may warn), that the Mac app is not notarized (macOS Gatekeeper may warn: Open Anyway in System
Settings, Privacy & Security), and that Android installs by sideloading. The root `.gitignore` still excludes other installer
types and the remaining `dist/` builds, but the seven published artifacts and `SHA256SUMS.txt` are
tracked in `docs/downloads/` so GitHub Pages serves them with the page. Recompute
`SHA256SUMS.txt` and update the download rows whenever artifacts change.

Expectations stated on the page: the downloads are beta v1.0.0 builds for testing and should be
verified against `SHA256SUMS.txt` before installing; Windows installers are unsigned and may trigger
SmartScreen; the Mac build is arm64 only, needs macOS 14 or later, is not notarized and may trigger
Gatekeeper; Android installs by sideloading; the relay sees addresses, traffic sizes and timing; the
local profile is readable by anyone with access to your files; the Android app has no relay setting.
These come from the v1.0.0 source and packaging, not device tests.

## Deploying

The folder is a complete static site. Upload `docs/` (including `downloads/`) to any static host,
or serve it from a subpath. Before sharing publicly:

1. Set absolute URLs for `og:image` and `twitter:image` (currently relative: `assets/og-image.png`),
   and add `og:url` / a canonical link once the final domain is known.
2. Keep `downloads/` alongside the page and serve the installers/APK with `Content-Disposition:
   attachment` if the host does not honour the `download` attribute.
3. If releases move to GitHub Releases or another host, update the download-row hrefs and the copy about
   hosting. Do not claim a release exists until assets are attached.
4. Re-run the checks below after any copy or layout change.

## Copy & claims

The page follows the **current v1.0.0 app** and the Edition VI brand voice, not the stale parts of the
root `README.md`:

- `New meeting`, `Or join with a code`, `Meeting code`, `Verify`, and auto-join at six characters.
- Verification shows numbers (two lines of four five-digit groups), not symbols.
- Lowercase `hush` in running text, including sentence starts, as in the brand book.
- No "No logs", "nothing stored", "anonymous", "untraceable", "open source", "free" or "call anyone,
  anywhere" claims. The local profile is disclosed, as are relay metadata: the relay sees addresses,
   packet sizes and timing, and relay datagrams can only be authenticated when the relay and
  clients share `HUSH_RELAY_KEY`. Self-hosting a relay is for personal use only;
  public/commercial/organisational hosting is not permitted by the licence, and the page does not invite it.
- The licence is described as personal-use, not open source; it is accepted on first launch. The full
  text is linked from the page; the repository's Personal-Use License still governs the software.

If copy changes, also update `<meta name="description">`, the OG/Twitter tags and `assets/og-image.png`.
The social card's source is not shipped; it was rendered at 1200 × 630 from the same fonts and logo.

## Checks run

- **Layout:** 1920, 1440, 1200, 1024, 900, 768, 719, 560, 390, 360 and 320 px in both themes — no
  horizontal overflow; nav stays centred, the theme toggle stays on the right edge, and only one hero
  logo is rendered. Screenshots reviewed at desktop, mobile 390 px and 320 px.
- **Motion:** all 26 reveal targets start hidden below the fold and reach `is-in` after scrolling;
  hero blocks use the initial rise; reduced motion shows everything immediately.
- **Theme:** light is the default even when the OS prefers dark. Clicking the toggle flips theme,
  `aria-label`, `aria-pressed` and `theme-color`; an explicit dark choice survives reload and clearing
  it returns to light.
- **Accessibility:** prior axe-core audit (WCAG 2.0/2.1/2.2 A/AA + best practice) reported zero
  violations at all widths; re-run it after future copy or layout edits. Keyboard tab order, visible
  focus rings on every ground, skip link, semantic landmarks/headings,
  contentinfo footer landmark, 40 px footer-link hit areas, decorative art hidden from the accessibility
  tree, alt text for the signature, reduced-motion path. Verification numbers and caveats use readable
  body sizes; mono is reserved for labels and data.
- **Behaviour:** no-JS (all content visible because JS adds the reveal classes), reduced motion,
  file:// preview, the hero Download button lands on `#download` at the 24 px scroll offset, the
  Downloads beta note and SHA-256 link render, all eight download links resolve to tracked artifacts
  matching `downloads/SHA256SUMS.txt` (a Mac user agent opens the macOS block and marks the arm64 row; iPhone/iPad are not offered it), internal anchors and external links (licence, relay guide in
  `DEPLOYMENT.md`, security policy).
- **Assets:** all local images and fonts load; fonts are small (about 85 KB total); no external requests.

## Credits

Brand identity and logo files: Ayasya Kumar Batta, hush Identity System Edition VI. Typefaces:
Bodoni Moda, Manrope and IBM Plex Mono under the SIL Open Font License 1.1 (licences beside the WOFF2
files). hush is personal-use software, not open source; see the repository's [LICENSE](../LICENSE).
