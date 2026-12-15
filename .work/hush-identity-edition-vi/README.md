# hush identity system, Edition VI: The Door

Open `index.html` for the book. Everything it describes is in this folder.

The mark is the lowercase h of the name with its counter shut by a fitted
door, from the first route, The unheard. The Edition V Seal is set into that
door as its knob. The signature is the drawn wordmark with its first h shut
and the same knob. The palette, the voice rules, the app colour fixes and the
meeting-code rules carry over from Edition V.

## Which file

| Need | File |
|---|---|
| The signature in a header, the lobby, the README | `assets/hush-logo/hush-signature.svg` (40 to 96 px tall), `-small` (22 to 40), `-large` (96 and up) |
| The name below 22 px or in running text | `assets/hush-logo/hush-wordmark-small.svg` |
| The mark, 96 px and up | `assets/hush-logo/hush-mark.svg` |
| The mark, 40 to 96 px | `assets/hush-logo/hush-mark-small.svg` |
| The mark at 32, 24, 16 px | `assets/hush-logo/hush-mark-32.svg`, `-24`, `-16` |
| Dark grounds | the `-reverse` files |
| Seal-green grounds | the `-on-seal` files |
| One-ink print | the `-mono` files |
| Inline SVG, forced colours | `hush-mark-currentcolor.svg`, `hush-signature-currentcolor.svg` |
| Square places | `assets/hush-logo/hush-lockup-stacked.svg` |
| Store listing, release page | `assets/hush-logo/hush-lockup-tagline.svg` |
| Relay operators | `assets/hush-logo/hush-relay.svg` and `platforms/relay/` |
| Windows icon and installer | `platforms/windows/` |
| Android launcher icon | `platforms/android/res/` |
| Favicon and web app icons | `platforms/web/` |
| The app lobby | `platforms/app/lobby-signature-*.svg` and `lobby-signature.slint` |
| App colour fixes | `platforms/app/theme-colours.slint` |

Fonts in `fonts/` are under the SIL Open Font License 1.1; the licence files
sit beside them. `CHANGES.md` lists what changed from Edition V and why.
`tools/` rebuilds every file.

## Contents (140 files)

### top level

- `CHANGES.md`
- `README.md`
- `index.html`

### assets/

- `assets/hush-logo/hush-app-icon-dark.svg`
- `assets/hush-logo/hush-app-icon.svg`
- `assets/hush-logo/hush-favicon.svg`
- `assets/hush-logo/hush-lockup-stacked-mono.svg`
- `assets/hush-logo/hush-lockup-stacked-reverse.svg`
- `assets/hush-logo/hush-lockup-stacked.svg`
- `assets/hush-logo/hush-lockup-tagline-reverse.svg`
- `assets/hush-logo/hush-lockup-tagline.svg`
- `assets/hush-logo/hush-mark-16.svg`
- `assets/hush-logo/hush-mark-24.svg`
- `assets/hush-logo/hush-mark-32.svg`
- `assets/hush-logo/hush-mark-currentcolor.svg`
- `assets/hush-logo/hush-mark-mono.svg`
- `assets/hush-logo/hush-mark-on-seal.svg`
- `assets/hush-logo/hush-mark-reverse.svg`
- `assets/hush-logo/hush-mark-small-mono.svg`
- `assets/hush-logo/hush-mark-small-reverse.svg`
- `assets/hush-logo/hush-mark-small.svg`
- `assets/hush-logo/hush-mark.svg`
- `assets/hush-logo/hush-relay-mark.svg`
- `assets/hush-logo/hush-relay-reverse.svg`
- `assets/hush-logo/hush-relay.svg`
- `assets/hush-logo/hush-signature-currentcolor.svg`
- `assets/hush-logo/hush-signature-large-reverse.svg`
- `assets/hush-logo/hush-signature-large.svg`
- `assets/hush-logo/hush-signature-mono.svg`
- `assets/hush-logo/hush-signature-on-seal.svg`
- `assets/hush-logo/hush-signature-reverse.svg`
- `assets/hush-logo/hush-signature-small-reverse.svg`
- `assets/hush-logo/hush-signature-small.svg`
- `assets/hush-logo/hush-signature.svg`
- `assets/hush-logo/hush-wordmark-mono.svg`
- `assets/hush-logo/hush-wordmark-reverse.svg`
- `assets/hush-logo/hush-wordmark-small-mono.svg`
- `assets/hush-logo/hush-wordmark-small-reverse.svg`
- `assets/hush-logo/hush-wordmark-small.svg`
- `assets/hush-logo/hush-wordmark.svg`
- `assets/hush-logo/png/hush-app-icon-1024.png`
- `assets/hush-logo/png/hush-app-icon-512.png`
- `assets/hush-logo/png/hush-app-icon-dark-1024.png`
- `assets/hush-logo/png/hush-app-icon-dark-512.png`
- `assets/hush-logo/png/hush-lockup-stacked-480.png`
- `assets/hush-logo/png/hush-lockup-stacked-960.png`
- `assets/hush-logo/png/hush-lockup-tagline-960.png`
- `assets/hush-logo/png/hush-mark-1024.png`
- `assets/hush-logo/png/hush-mark-256.png`
- `assets/hush-logo/png/hush-mark-512.png`
- `assets/hush-logo/png/hush-mark-reverse-1024.png`
- `assets/hush-logo/png/hush-mark-reverse-256.png`
- `assets/hush-logo/png/hush-mark-reverse-512.png`
- `assets/hush-logo/png/hush-signature-320.png`
- `assets/hush-logo/png/hush-signature-large-1280.png`
- `assets/hush-logo/png/hush-signature-large-640.png`
- `assets/hush-logo/png/hush-signature-large-reverse-1280.png`
- `assets/hush-logo/png/hush-signature-large-reverse-640.png`

### fonts/

- `fonts/BodoniModa[opsz,wght].ttf`
- `fonts/IBMPlexMono-Medium.ttf`
- `fonts/IBMPlexMono-Regular.ttf`
- `fonts/Manrope[wght].ttf`
- `fonts/OFL-bodonimoda.txt`
- `fonts/OFL-ibmplexmono.txt`
- `fonts/OFL-manrope.txt`

### platforms/

- `platforms/android/AndroidManifest-icon-snippet.xml`
- `platforms/android/adaptive-preview.png`
- `platforms/android/play-store-512.png`
- `platforms/android/res/drawable/ic_launcher_background.xml`
- `platforms/android/res/drawable/ic_launcher_foreground.xml`
- `platforms/android/res/drawable/ic_launcher_monochrome.xml`
- `platforms/android/res/mipmap-anydpi-v26/ic_launcher.xml`
- `platforms/android/res/mipmap-anydpi-v26/ic_launcher_round.xml`
- `platforms/android/res/mipmap-hdpi/ic_launcher.png`
- `platforms/android/res/mipmap-hdpi/ic_launcher_round.png`
- `platforms/android/res/mipmap-mdpi/ic_launcher.png`
- `platforms/android/res/mipmap-mdpi/ic_launcher_round.png`
- `platforms/android/res/mipmap-xhdpi/ic_launcher.png`
- `platforms/android/res/mipmap-xhdpi/ic_launcher_round.png`
- `platforms/android/res/mipmap-xxhdpi/ic_launcher.png`
- `platforms/android/res/mipmap-xxhdpi/ic_launcher_round.png`
- `platforms/android/res/mipmap-xxxhdpi/ic_launcher.png`
- `platforms/android/res/mipmap-xxxhdpi/ic_launcher_round.png`
- `platforms/app/lobby-signature-dark.svg`
- `platforms/app/lobby-signature-dark@1x.png`
- `platforms/app/lobby-signature-dark@2x.png`
- `platforms/app/lobby-signature-dark@3x.png`
- `platforms/app/lobby-signature-light.svg`
- `platforms/app/lobby-signature-light@1x.png`
- `platforms/app/lobby-signature-light@2x.png`
- `platforms/app/lobby-signature-light@3x.png`
- `platforms/app/lobby-signature.slint`
- `platforms/app/meeting-codes.md`
- `platforms/app/theme-colours.slint`
- `platforms/relay/hush-relay-badge-dark.png`
- `platforms/relay/hush-relay-badge-dark.svg`
- `platforms/relay/hush-relay-badge-light.png`
- `platforms/relay/hush-relay-badge-light.svg`
- `platforms/relay/relay-usage.md`
- `platforms/web/apple-touch-icon.png`
- `platforms/web/favicon-16.png`
- `platforms/web/favicon-32.png`
- `platforms/web/favicon.ico`
- `platforms/web/favicon.svg`
- `platforms/web/head-snippet.html`
- `platforms/web/icon-192.png`
- `platforms/web/icon-512.png`
- `platforms/web/icon-maskable-512.png`
- `platforms/web/site.webmanifest`
- `platforms/windows/hush-installer-icons.nsh`
- `platforms/windows/hush.ico`
- `platforms/windows/installer-header.bmp`
- `platforms/windows/installer-welcome.bmp`
- `platforms/windows/png/hush-128.png`
- `platforms/windows/png/hush-16.png`
- `platforms/windows/png/hush-20.png`
- `platforms/windows/png/hush-24.png`
- `platforms/windows/png/hush-256.png`
- `platforms/windows/png/hush-32.png`
- `platforms/windows/png/hush-40.png`
- `platforms/windows/png/hush-48.png`
- `platforms/windows/png/hush-64.png`

### proofs/

- `proofs/measure.json`
- `proofs/proof-any-ground.png`
- `proofs/proof-colour-vision.png`
- `proofs/proof-knob.png`
- `proofs/proof-small-sizes.png`

### tools/

- `tools/README.md`
- `tools/blend.py`
- `tools/book_body_vi.py`
- `tools/book_css.py`
- `tools/build_vi.py`
- `tools/colour.py`
- `tools/geom.py`
- `tools/hush.py`
- `tools/letters.py`
- `tools/make_book_vi.py`
- `tools/proofs_vi.py`
- `tools/sealmark.py`
- `tools/text.py`
