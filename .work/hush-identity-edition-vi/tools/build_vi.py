"""Build the hush identity, Edition VI: masters, platform files and exports.

The mark is the closed-door h of The unheard (hush.py, letters.py), with the
Edition V Seal (sealmark.py) set into its door as the knob (blend.py).

Run:  python3 tools/build_vi.py
Every file is generated from those rules; nothing is drawn by hand afterwards.
"""
from __future__ import annotations

import io
import json
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path

from PIL import Image

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import blend as BL  # noqa: E402
import hush as H  # noqa: E402
from blend import (BRASS, FOIL, INK, LEAF, MUTED, OBSIDIAN, PAPER, PLIGHT, RULE,  # noqa: E402,F401
                   SAGE, SEAL, VELLUM)
from geom import bbox, circle, diff, rrect, transform, union  # noqa: E402
from letters import Spec, stroke  # noqa: E402
from text import metrics, text_path  # noqa: E402

KIT = Path("/home/claude/blend/kit/hush-identity-edition-vi")
LOGO = KIT / "assets" / "hush-logo"
PLAT = KIT / "platforms"
TMP = Path("/home/claude/blend/work/tmp")
FONTS = Path("/home/claude/seal/fonts/dl")
PLEX_MED = str(FONTS / "IBMPlexMono-Medium.ttf")
NIGHT_MUTED = "#A79C8B"
G = H.G


# ---------------------------------------------------------------- helpers
def f(v, nd=3):
    s = f"{v:.{nd}f}".rstrip("0").rstrip(".")
    return "0" if s in ("-0", "") else s


def rnd(d: str, nd=2) -> str:
    return re.sub(r"-?\d+\.\d+", lambda m: f(float(m.group()), nd), d)


def write(path: Path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, bytes):
        path.write_bytes(data)
    else:
        path.write_text(data)
    return path


def rsvg(svg: str, out: Path, w: int, h: int | None = None) -> Path:
    out.parent.mkdir(parents=True, exist_ok=True)
    TMP.mkdir(parents=True, exist_ok=True)
    src = TMP / (out.stem + ".svg")
    src.write_text(svg)
    subprocess.run(["rsvg-convert", "-w", str(w)] + (["-h", str(h)] if h else []) + ["-o", str(out), str(src)], check=True)
    return out


def png_of(svg: str, out: Path, w: int, h: int | None = None) -> Image.Image:
    rsvg(svg, out, w, h)
    return Image.open(out).convert("RGBA")


def svg_file(layers, vb, title, desc, width=None, extra=""):
    """layers: [(fill, d)]. Paths of one fill are merged."""
    x, y, w, h = vb
    size = f' width="{f(width, 2)}" height="{f(width * h / w, 2)}"' if width else ""
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="{f(x)} {f(y)} {f(w)} {f(h)}"{size} role="img" aria-labelledby="t d">',
           f'<title id="t">{title}</title>', f'<desc id="d">{desc}</desc>']
    if extra:
        out.append(extra)
    by: dict[str, list[str]] = {}
    for fill, d in layers:
        if d:
            by.setdefault(fill, []).append(rnd(d))
    for fill, ds in by.items():
        out.append(f'<path fill="{fill}" d="{" ".join(ds)}"/>')
    out.append("</svg>")
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------- colourways
# roles: body (the letters and the door), seal (the knob's disc), text, rule
WAYS = {
    "": {"body": INK, "seal": SEAL, "text": INK, "rule": INK, "reverse": False,
         "note": "ink on paper, the knob in seal green"},
    "-reverse": {"body": PLIGHT, "seal": SAGE, "text": PLIGHT, "rule": PLIGHT, "reverse": True,
                 "note": "plight on obsidian, the knob in sage"},
    "-on-seal": {"body": PAPER, "seal": PAPER, "text": PAPER, "rule": PAPER, "reverse": True,
                 "note": "paper on seal green, the knob a paper Seal whose cut shows the green"},
    "-mono": {"body": "#000000", "seal": "#000000", "text": "#000000", "rule": "#000000", "reverse": False,
              "note": "one ink; every light area is a hole"},
    "-currentcolor": {"body": "currentColor", "seal": "currentColor", "text": "currentColor", "rule": "currentColor",
                      "reverse": False, "note": "one path in currentColor, for inline SVG and forced colours"},
}


def colour(parts, way):
    c = WAYS[way]
    return [(c[role], d) for role, d in parts]


# ---------------------------------------------------------------- the mark
def mark_parts(size="primary", reverse=False):
    """[(role, d)] on the 120 field. size primary: the knob is the Seal in its
    ring; small: the knob is its ring alone, a plain round hole."""
    frame, panel, seal, k = BL.mark_parts(reverse)
    parts = [("body", union(frame, panel))]
    if size == "primary":
        parts.append(("seal", seal))
    return parts


def mark_32k():
    """The 32 px cut of The unheard with a 2 px knob, 1 px from the latch side."""
    return diff(H.mark_32(), rrect(16, 22, 2, 2, 1))


PIXEL = {16: H.mark_16, 24: H.mark_24, 32: mark_32k}

# ---------------------------------------------------------------- the signature
TRACK = {"small": 0.10, "medium": 0.07, "large": 0.055}
SIG_KNOB = {"small": "hole", "medium": "seal", "large": "seal"}


def spec(size):
    return Spec(**{**H.WORD.__dict__, "tracking": TRACK[size]})


def signature_parts(size="medium", reverse=False):
    frame, panel, seal, box, k = BL.signature_parts(spec(size), reverse)
    parts = [("body", union(frame, panel))]
    if SIG_KNOB[size] == "seal":
        parts.append(("seal", seal))
    return parts, box


def wordmark_parts(size="medium"):
    frame, box = BL.wordmark_parts(spec(size))
    return [("body", frame)], box


def _place(parts, s=1.0, tx=0.0, ty=0.0):
    return [(r, transform(d, sx=s, sy=s, tx=tx, ty=ty)) for r, d in parts]


def stacked_parts(reverse=False):
    """The mark above the plain wordmark: one door per lockup."""
    wp, (_, _, ww, wh) = wordmark_parts("medium")
    M = 0.36 * ww
    s = M / 120.0
    gap = 0.55 * H.WORD.X
    out = _place(mark_parts("primary", reverse), s, (ww - M) / 2, 0) + _place(wp, 1, 0, M + gap)
    return out, (0, 0, ww, M + gap + wh)


def tagline_parts(reverse=False):
    sp, (_, _, sw, sh) = signature_parts("large", reverse)
    m = metrics(PLEX_MED)
    size = 0.22 * H.WORD.X / m["cap"]
    base = H.WORD.A + 0.45 * H.WORD.X + 0.22 * H.WORD.X
    d, tw = text_path(PLEX_MED, "ENCRYPTED PEER-TO-PEER CALLS", size, 0, base, tracking=0.16)
    W = max(sw, tw)
    out = _place(sp, 1, (W - sw) / 2, 0) + [("text", transform(d, tx=(W - tw) / 2))]
    return out, (0, 0, W, base + 2)


def slot_parts(reverse=False):
    """The relay mark: the mark held in a meeting-code slot (The unheard)."""
    Wsl = 176.0
    Hsl = round(Wsl * 1.18, 1)
    r = Wsl * 8 / 38
    line = 0.72 * G
    outer = rrect(0, 0, Wsl, Hsl, r)
    inner = rrect(line, line, Wsl - 2 * line, Hsl - 2 * line, r - line)
    mk = 0.56 * Wsl
    s = mk / 120.0
    parts = [("rule", diff(outer, inner))] + _place(mark_parts("primary", reverse), s, (Wsl - mk) / 2, (Hsl - mk) / 2)
    return parts, (0, 0, Wsl, Hsl)


def relay_parts(reverse=False):
    sparts, (_, _, sw, sh) = slot_parts(reverse)
    wp, (_, _, ww, wh) = wordmark_parts("medium")
    X, A = H.WORD.X, H.WORD.A
    target_h = 1.55 * X
    s = target_h / sh
    xc = A - X / 2
    slot = _place(sparts, s, 0, xc - target_h / 2)
    gap = 0.55 * X
    word = _place(wp, 1, sw * s + gap, 0)
    m = metrics(PLEX_MED)
    size = 0.78 * X / m["xh"]
    rx = sw * s + gap + ww + 0.42 * X
    d, tw = text_path(PLEX_MED, "relay", size, rx, A)
    top = min(0.0, xc - target_h / 2)
    out = slot + word + [("text", d)]
    out = [(r, transform(p, ty=-top)) for r, p in out]
    height = max(wh, xc + target_h / 2) - top
    return out, (0, 0, rx + tw, height)


# ---------------------------------------------------------------- icons
TILE_K = 8 / 38   # corner radius over side (The unheard)
MARK_IN_TILE = 0.625


def tile_parts(px, dark=False):
    """(tile, body, seal, field) for an app tile drawn for px."""
    if px in PIXEL or px <= 40:
        n = 16 if px <= 16 else 24 if px <= 24 else 32
        body, seal = PIXEL[n](), None
    else:
        n = px
        size = MARK_IN_TILE * px
        s = size / 120.0
        t = (px - size) / 2
        parts = mark_parts("small" if px < 128 else "primary", reverse=True)
        body = transform(parts[0][1], sx=s, sy=s, tx=t, ty=t)
        seal = transform(parts[1][1], sx=s, sy=s, tx=t, ty=t) if len(parts) > 1 else None
    tile = rrect(0, 0, n, n, 2.0 if n <= 16 else n * TILE_K)
    return tile, body, seal, n


def tile_svg(px, dark=False, shape="square"):
    tile, body, seal, n = tile_parts(px, dark)
    ground, ink, sealc = (OBSIDIAN, PLIGHT, SAGE) if dark else (SEAL, PAPER, PAPER)
    if shape == "full":
        tile = f"M0 0H{n}V{n}H0Z"
    elif shape == "circle":
        tile = circle(n / 2, n / 2, n / 2)
    out = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {n} {n}" width="{px}" height="{px}">'
           f'<path fill="{ground}" d="{rnd(tile)}"/><path fill="{ink}" d="{rnd(body)}"/>')
    if seal:
        out += f'<path fill="{sealc}" d="{rnd(seal)}"/>'
    return out + "</svg>"


def favicon_svg():
    """16 px tile; the tile is seal green on both light and dark tab strips."""
    tile, body, seal, n = tile_parts(16)
    return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="16" height="16" role="img" aria-label="hush">'
            f'<path fill="{SEAL}" d="{rnd(tile)}"/><path fill="{PAPER}" d="{rnd(body)}"/></svg>\n')


# ---------------------------------------------------------------- masters
def build_masters():
    if LOGO.exists():
        shutil.rmtree(LOGO)
    files = []

    def out(name, svg):
        write(LOGO / name, svg)
        files.append(name)

    mark_box = (0, 0, 120, 120)
    for way in ("", "-reverse", "-on-seal", "-mono", "-currentcolor"):
        W = WAYS[way]
        parts = mark_parts("primary", W["reverse"])
        out(f"hush-mark{way}.svg", svg_file(colour(parts, way), mark_box, "hush",
            f"The hush mark: the h of the name with its door shut, and the Seal for its knob; {W['note']}.", 120))
    for way in ("", "-reverse", "-mono"):
        W = WAYS[way]
        out(f"hush-mark-small{way}.svg", svg_file(colour(mark_parts("small", W["reverse"]), way), mark_box, "hush",
            f"The mark for 40 to 96 px: the knob drawn as its ring alone; {W['note']}.", 120))
    for n, fn in PIXEL.items():
        knob = "a 2-pixel knob" if n == 32 else "no knob"
        out(f"hush-mark-{n}.svg", svg_file([(INK, fn())], (0, 0, n, n), "hush",
            f"The mark drawn on the {n}-pixel grid, {knob}.", n))
    for size in ("small", "medium", "large"):
        ways = ("", "-reverse", "-on-seal", "-mono", "-currentcolor") if size == "medium" else ("", "-reverse")
        for way in ways:
            W = WAYS[way]
            parts, box = signature_parts(size, W["reverse"])
            name = "hush-signature" + ("" if size == "medium" else f"-{size}") + way
            knob = "the knob as a round hole" if SIG_KNOB[size] == "hole" else "the Seal for the knob"
            out(f"{name}.svg", svg_file(colour(parts, way), box, "hush",
                f"The signature, {size}: the drawn wordmark with its first h shut, {knob}; {W['note']}.",
                round(box[2] / 4, 1)))
    for size in ("medium", "small"):
        for way in ("", "-reverse", "-mono"):
            parts, box = wordmark_parts(size)
            name = "hush-wordmark" + ("" if size == "medium" else "-small") + way
            out(f"{name}.svg", svg_file(colour(parts, way), box, "hush",
                f"The plain wordmark, {size} tracking, for running text and sizes below 22 px; {WAYS[way]['note']}.",
                round(box[2] / 4, 1)))
    for way in ("", "-reverse", "-mono"):
        parts, box = stacked_parts(WAYS[way]["reverse"])
        out(f"hush-lockup-stacked{way}.svg", svg_file(colour(parts, way), box, "hush",
            f"The mark above the plain wordmark; {WAYS[way]['note']}.", round(box[2] / 4, 1)))
    for way in ("", "-reverse"):
        parts, box = tagline_parts(WAYS[way]["reverse"])
        out(f"hush-lockup-tagline{way}.svg", svg_file(colour(parts, way), box, "hush, encrypted peer-to-peer calls",
            f"The large signature above the line ENCRYPTED PEER-TO-PEER CALLS; {WAYS[way]['note']}.", round(box[2] / 4, 1)))
    for way in ("", "-reverse"):
        parts, box = relay_parts(WAYS[way]["reverse"])
        out(f"hush-relay{way}.svg", svg_file(colour(parts, way), box, "hush relay",
            f"The relay lockup: the mark in a meeting-code slot, the wordmark and the word relay; {WAYS[way]['note']}.",
            round(box[2] / 4, 1)))
    parts, box = slot_parts(False)
    out("hush-relay-mark.svg", svg_file(colour(parts, ""), box, "hush relay",
        "The relay mark: the hush mark held in a meeting-code slot.", 88))
    for name, dark in (("hush-app-icon.svg", False), ("hush-app-icon-dark.svg", True)):
        svg = tile_svg(1024, dark).replace("<svg ", '<svg role="img" aria-label="hush" ', 1)
        out(name, svg + "\n")
    out("hush-favicon.svg", favicon_svg())
    return files


def build_pngs():
    png = LOGO / "png"
    png.mkdir(parents=True, exist_ok=True)
    for name in ("hush-mark", "hush-mark-reverse"):
        svg = (LOGO / f"{name}.svg").read_text()
        for px in (256, 512, 1024):
            rsvg(svg, png / f"{name}-{px}.png", px, px)
    for name, widths in (("hush-signature-large", (640, 1280)), ("hush-signature-large-reverse", (640, 1280)),
                         ("hush-signature", (320,)), ("hush-lockup-stacked", (480, 960)), ("hush-lockup-tagline", (960,))):
        svg = (LOGO / f"{name}.svg").read_text()
        for w in widths:
            rsvg(svg, png / f"{name}-{w}.png", w)
    for name, dark in (("hush-app-icon", False), ("hush-app-icon-dark", True)):
        for px in (512, 1024):
            rsvg(tile_svg(px, dark), png / f"{name}-{px}.png", px, px)


# ---------------------------------------------------------------- platforms
def _dib_entry(img: Image.Image) -> bytes:
    w, h = img.size
    img = img.convert("RGBA")
    px = img.load()
    header = struct.pack("<IiiHHIIiiII", 40, w, h * 2, 1, 32, 0, 0, 0, 0, 0, 0)
    rows = []
    for y in range(h - 1, -1, -1):
        row = bytearray()
        for x in range(w):
            r, g, b, a = px[x, y]
            row += bytes((b, g, r, a))
        rows.append(bytes(row))
    mrb = ((w + 31) // 32) * 4
    mask = bytearray()
    for y in range(h - 1, -1, -1):
        bits = bytearray(mrb)
        for x in range(w):
            if px[x, y][3] == 0:
                bits[x // 8] |= 0x80 >> (x % 8)
        mask += bits
    return header + b"".join(rows) + bytes(mask)


def write_ico(path: Path, images: dict[int, Image.Image]):
    entries = []
    for size in sorted(images):
        img = images[size]
        if size >= 64:
            buf = io.BytesIO()
            img.save(buf, "PNG")
            entries.append((size, buf.getvalue()))
        else:
            entries.append((size, _dib_entry(img)))
    out = bytearray(struct.pack("<HHH", 0, 1, len(entries)))
    offset = 6 + 16 * len(entries)
    for size, data in entries:
        b = 0 if size >= 256 else size
        out += struct.pack("<BBBBHHII", b, b, 0, 0, 1, 32, len(data), offset)
        offset += len(data)
    for _, data in entries:
        out += data
    write(path, bytes(out))


NSIS = r"""; hush installer icon and bitmaps (Edition VI). Include near the top of
; installer/hush.nsi, before !include "MUI2.nsh" and before any MUI page macro:
;   !include "hush-installer-icons.nsh"
; Paths are relative to the .nsi file; copy platforms/windows/ to installer/assets/.

!define MUI_ICON "assets\hush.ico"
!define MUI_UNICON "assets\hush.ico"
!define MUI_HEADERIMAGE
!define MUI_HEADERIMAGE_BITMAP "assets\installer-header.bmp"
!define MUI_HEADERIMAGE_UNBITMAP "assets\installer-header.bmp"
!define MUI_WELCOMEFINISHPAGE_BITMAP "assets\installer-welcome.bmp"
!define MUI_UNWELCOMEFINISHPAGE_BITMAP "assets\installer-welcome.bmp"

; In the install section, ship the icon and point Windows at it:
;   File "assets\hush.ico"
;   WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayIcon" "$INSTDIR\hush.ico"
;   CreateShortCut "$SMPROGRAMS\${APP_NAME}\hush.lnk" "$INSTDIR\hush.exe" "" "$INSTDIR\hush.ico" 0
;   CreateShortCut "$DESKTOP\${APP_NAME}.lnk" "$INSTDIR\hush.exe" "" "$INSTDIR\hush.ico" 0
; In the uninstall section:
;   Delete "$INSTDIR\hush.ico"
;
; hush.exe itself shows a generic icon in Explorer and the taskbar until the
; build embeds hush.ico as its icon resource (a build-script step, for example
; with the winresource crate). After that, DisplayIcon may point at
; "$INSTDIR\hush.exe,0".
"""


def build_windows():
    win = PLAT / "windows"
    imgs = {px: png_of(tile_svg(px), TMP / f"ico-{px}.png", px, px) for px in (16, 20, 24, 32, 40, 48, 64, 128, 256)}
    write_ico(win / "hush.ico", imgs)
    (win / "png").mkdir(parents=True, exist_ok=True)
    for px, im in imgs.items():
        im.save(win / "png" / f"hush-{px}.png")
    # header 150 x 57: leaf ground, the small signature 24 px tall
    parts, box = signature_parts("small")
    s = 24 / box[3]
    lay = colour(_place(parts, s, 14, (57 - 24) / 2), "")
    hdr = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 150 57" width="150" height="57">'
           f'<rect width="150" height="57" fill="{LEAF}"/>' + "".join(f'<path fill="{c}" d="{rnd(d)}"/>' for c, d in lay) + "</svg>")
    rsvg(hdr, TMP / "hdr.png", 150, 57)
    Image.open(TMP / "hdr.png").convert("RGB").save(win / "installer-header.bmp")
    # welcome 164 x 314: seal-green ground, the paper mark with its paper Seal
    mk = 84
    lay = colour(_place(mark_parts("primary", True), mk / 120, (164 - mk) / 2, 96), "-on-seal")
    wel = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 164 314" width="164" height="314">'
           f'<rect width="164" height="314" fill="{SEAL}"/>' + "".join(f'<path fill="{c}" d="{rnd(d)}"/>' for c, d in lay) + "</svg>")
    rsvg(wel, TMP / "wel.png", 164, 314)
    Image.open(TMP / "wel.png").convert("RGB").save(win / "installer-welcome.bmp")
    write(win / "hush-installer-icons.nsh", NSIS)


MANIFEST = """<!-- android/app/src/main/AndroidManifest.xml: replace the application icon lines -->
<application
    android:icon="@mipmap/ic_launcher"
    android:roundIcon="@mipmap/ic_launcher_round"
    android:label="hush">
<!-- then delete res/drawable/ic_launcher.xml (the speech-bubble placeholder) -->
"""


def vector(body):
    return ('<?xml version="1.0" encoding="utf-8"?>\n'
            '<vector xmlns:android="http://schemas.android.com/apk/res/android"\n'
            '    android:width="108dp"\n    android:height="108dp"\n'
            '    android:viewportWidth="108"\n    android:viewportHeight="108">\n' + body + "</vector>\n")


def android_fg():
    """The paper mark and its paper Seal as one path in the 108 dp layer: the
    1024 tile maps to the 72 dp visible square."""
    parts = mark_parts("primary", True)
    size = MARK_IN_TILE * 72
    s = size / 120
    t = 18 + (72 - size) / 2
    return rnd(union(*[transform(d, sx=s, sy=s, tx=t, ty=t) for _, d in parts]), 3)


def build_android():
    res = PLAT / "android" / "res"
    fg = android_fg()
    write(res / "drawable" / "ic_launcher_background.xml",
          vector(f'    <path\n        android:fillColor="{SEAL}"\n        android:pathData="M0,0h108v108h-108z" />\n'))
    write(res / "drawable" / "ic_launcher_foreground.xml",
          vector(f'    <path\n        android:fillColor="{PAPER}"\n        android:pathData="{fg}" />\n'))
    write(res / "drawable" / "ic_launcher_monochrome.xml",
          vector(f'    <path\n        android:fillColor="#FFFFFFFF"\n        android:pathData="{fg}" />\n'))
    adaptive = ('<?xml version="1.0" encoding="utf-8"?>\n'
                '<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">\n'
                '    <background android:drawable="@drawable/ic_launcher_background" />\n'
                '    <foreground android:drawable="@drawable/ic_launcher_foreground" />\n'
                '    <monochrome android:drawable="@drawable/ic_launcher_monochrome" />\n'
                '</adaptive-icon>\n')
    write(res / "mipmap-anydpi-v26" / "ic_launcher.xml", adaptive)
    write(res / "mipmap-anydpi-v26" / "ic_launcher_round.xml", adaptive)
    for dens, px in (("mdpi", 48), ("hdpi", 72), ("xhdpi", 96), ("xxhdpi", 144), ("xxxhdpi", 192)):
        png_of(tile_svg(px), res / f"mipmap-{dens}" / "ic_launcher.png", px, px)
        png_of(tile_svg(px, shape="circle"), res / f"mipmap-{dens}" / "ic_launcher_round.png", px, px)
    png_of(tile_svg(512, shape="full"), PLAT / "android" / "play-store-512.png", 512, 512)
    write(PLAT / "android" / "AndroidManifest-icon-snippet.xml", MANIFEST)
    prev = [adaptive_preview(fg, sh) for sh in ("circle", "squircle", "rounded", "themed")]
    W = sum(p.width for p in prev) + 20 * (len(prev) + 1)
    sheet = Image.new("RGB", (W, 232), "#E9E6DF")
    x = 20
    for p in prev:
        sheet.paste(p, (x, 20), p)
        x += p.width + 20
    sheet.save(PLAT / "android" / "adaptive-preview.png")


def adaptive_preview(fg, shape):
    s = 192 / 72
    ground, ink = ("#D9E7DC", "#1B3A2E") if shape == "themed" else (SEAL, PAPER)
    clip = {"circle": '<circle cx="96" cy="96" r="96"/>',
            "squircle": '<path d="M96 0C172 0 192 20 192 96S172 192 96 192S0 172 0 96S20 0 96 0Z"/>',
            "rounded": '<rect width="192" height="192" rx="34"/>',
            "themed": '<circle cx="96" cy="96" r="96"/>'}[shape]
    svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 192 192" width="192" height="192">'
           f'<defs><clipPath id="m">{clip}</clipPath></defs><g clip-path="url(#m)">'
           f'<rect width="192" height="192" fill="{ground}"/>'
           f'<path fill="{ink}" d="{transform(fg, sx=s, sy=s, tx=-18 * s, ty=-18 * s)}"/></g></svg>')
    return png_of(svg, TMP / f"ad-{shape}.png", 192, 192)


HEAD = """<link rel="icon" href="/favicon.ico" sizes="48x48">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<link rel="manifest" href="/site.webmanifest">
<meta name="theme-color" content="#1E4A3A">
"""


def build_web():
    web = PLAT / "web"
    web.mkdir(parents=True, exist_ok=True)
    shutil.copy(LOGO / "hush-favicon.svg", web / "favicon.svg")
    icos = {px: png_of(tile_svg(px), TMP / f"fav-{px}.png", px, px) for px in (16, 32, 48)}
    write_ico(web / "favicon.ico", icos)
    icos[16].save(web / "favicon-16.png")
    icos[32].save(web / "favicon-32.png")
    png_of(tile_svg(180, shape="full"), web / "apple-touch-icon.png", 180, 180)
    png_of(tile_svg(192), web / "icon-192.png", 192, 192)
    png_of(tile_svg(512), web / "icon-512.png", 512, 512)
    png_of(tile_svg(512, shape="full"), web / "icon-maskable-512.png", 512, 512)
    manifest = {
        "name": "hush", "short_name": "hush", "description": "Private calls. Nothing kept.",
        "theme_color": SEAL, "background_color": PAPER, "display": "standalone",
        "icons": [
            {"src": "/favicon.svg", "type": "image/svg+xml", "sizes": "any"},
            {"src": "/icon-192.png", "type": "image/png", "sizes": "192x192"},
            {"src": "/icon-512.png", "type": "image/png", "sizes": "512x512"},
            {"src": "/icon-maskable-512.png", "type": "image/png", "sizes": "512x512", "purpose": "maskable"},
        ],
    }
    write(web / "site.webmanifest", json.dumps(manifest, indent=2) + "\n")
    write(web / "head-snippet.html", HEAD)


SLINT_LOBBY = """// crates/app-client/ui/app.slint, lobby header (about line 1017).
// Replace the letterspaced Text "h u s h" with the small signature.
// Copy platforms/app/lobby-signature-light.svg and -dark.svg next to app.slint.
// Check that your Slint version supports accessible-role: image on Image.
Image {
    source: Theme.dark ? @image-url("lobby-signature-dark.svg") : @image-url("lobby-signature-light.svg");
    height: 28px;                 // the 28 px line the old string used
    width: self.height * __W__ / __H__;
    accessible-role: image;
    accessible-label: "hush";
}
"""

THEME_PATCH = """// crates/app-client/ui/app.slint, global Theme: colour fixes (Edition V, kept in VI).
// Each value was measured on every surface it is drawn on (WCAG 2.2:
// 4.5:1 for text, 3:1 for borders and icons). Hue is unchanged.

    out property <color> text-muted: root.dark ? #928879 : #675E50;        // was #887E72 / #847A6C
    out property <color> speaking: root.dark ? #4ADE80 : #1F6B3F;          // light was #2E7D4F
    out property <color> danger: root.dark ? #C84C3B : #B23B2B;            // light was #C44B3A
    out property <color> danger-hover: root.dark ? #B33E2E : #96301F;      // light was #AC3D2D
    out property <color> danger-text: root.dark ? #E0705F : #B23B2B;       // new: error text only
    out property <color> muted-soft-fg: root.dark ? #F07C6E : #A93A2B;     // light was #B84233
    out property <color> tile-active-border: root.dark ? #4F9A68 : #4F8B62; // light was #5E9970

// Then, at the status line (about line 1177):
//     color: root.status-is-error ? Theme.danger-text : Theme.text-secondary;
//
// Unchanged on purpose: screen-audio #0284C7 is only drawn as a border, where
// 3:1 applies, and it measures 3.29:1 on the tile it frames. In the dark theme
// the end-call button keeps danger #C84C3B behind its light icon (3.93:1).
"""

CODE_NOTE = """# Meeting codes: how to set them

The code is six characters from a 78-character alphabet (core-crypto,
PIN_ALPHABET): A-Z without I and O, a-z without l and o, 2-9, and
! @ # $ % ^ & * ( ) - _ = + [ ] { } ? : ; /

- Case matters. Never change the case of a code for display: no
  text-transform, no small caps, no "uppercase for legibility".
- Set codes in the data face: IBM Plex Mono Medium in the brand, Consolas in
  the Windows app until Plex Mono is bundled. Both draw each glyph in this
  alphabet distinctly.
- Tracking 0.08 em. One cell per character in the entry field; never split
  the code with spaces or hyphens, because - and _ belong to the alphabet.
- Give the code an accessible label that says it is case-sensitive, and let
  screen readers spell it character by character.
- Example for layouts: Xk7#pQ  (any six from the alphabet).
"""


def build_app():
    app = PLAT / "app"
    parts, box = signature_parts("small")
    for theme, way in (("light", ""), ("dark", "-reverse")):
        p2, _ = signature_parts("small", WAYS[way]["reverse"])
        w28 = round(box[2] * 28 / box[3], 2)
        svg = svg_file(colour(p2, way), box, "hush", f"Lobby signature, small, {theme} theme.", w28)
        write(app / f"lobby-signature-{theme}.svg", svg)
        for k in (1, 2, 3):
            rsvg(svg, app / f"lobby-signature-{theme}@{k}x.png", round(w28 * k), 28 * k)
    write(app / "lobby-signature.slint", SLINT_LOBBY.replace("__W__", f(box[2], 1)).replace("__H__", f(box[3], 1)))
    write(app / "theme-colours.slint", THEME_PATCH)
    write(app / "meeting-codes.md", CODE_NOTE)


RELAY_NOTE = """# hush relay: marks for operators

Use these on a server's status page, in a README or on printed matter.

- hush-relay-badge-light.svg / -dark.svg: 480 x 144, text in outlines. Link it
  to the hush repository. Keep it at 100 per cent or larger; below 360 px wide
  the second line gets too small to read.
- The relay lockups (assets/hush-logo/hush-relay*.svg) set the mark in a
  meeting-code slot. The slot marks the relay; the bare mark belongs to the app.
- Say what the relay does in plain words: it passes sealed packets between
  people who cannot reach each other directly, and it holds no keys, so it
  cannot read them. Never call a relay private, secure or anonymous on its own.
"""


def build_relay():
    from fontTools.ttLib import TTFont
    from fontTools.varLib import instancer
    from text import text_path as tp

    rel = PLAT / "relay"
    mr = TMP / "manrope"
    mr.mkdir(parents=True, exist_ok=True)
    paths = {}
    for wght in (400, 600):
        p = mr / f"Manrope-{wght}.ttf"
        if not p.exists():
            instancer.instantiateVariableFont(TTFont(FONTS / "Manrope[wght].ttf"), {"wght": wght}).save(p)
        paths[wght] = str(p)
    for theme, way, ground, border, sub in (("light", "", LEAF, RULE, MUTED), ("dark", "-reverse", OBSIDIAN, "#2E2923", NIGHT_MUTED)):
        W, Hh = 480, 144
        sparts, (_, _, sw, sh) = slot_parts(WAYS[way]["reverse"])
        s = 100 / sh
        lay = colour(_place(sparts, s, 26, (Hh - sh * s) / 2), way)
        l1, a1 = tp(paths[600], "This server relays hush calls.", 19, 132, 66)
        l2, a2 = tp(paths[400], "It holds no keys, so it cannot read them.", 15, 132, 92)
        ink = WAYS[way]["body"]
        svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {Hh}" width="{W}" height="{Hh}" role="img" aria-labelledby="t">'
               f'<title id="t">This server relays hush calls. It holds no keys, so it cannot read them.</title>'
               f'<rect x="0.5" y="0.5" width="{W - 1}" height="{Hh - 1}" rx="12" fill="{ground}" stroke="{border}"/>'
               + "".join(f'<path fill="{c}" d="{rnd(d)}"/>' for c, d in lay)
               + f'<path fill="{ink}" d="{rnd(l1)}"/><path fill="{sub}" d="{rnd(l2)}"/></svg>\n')
        write(rel / f"hush-relay-badge-{theme}.svg", svg)
        rsvg(svg, rel / f"hush-relay-badge-{theme}.png", W * 2, Hh * 2)
        if max(a1, a2) + 132 > W - 20:
            print("WARNING badge text too wide", a1, a2)
    write(rel / "relay-usage.md", RELAY_NOTE)


def build_fonts():
    fd = KIT / "fonts"
    fd.mkdir(parents=True, exist_ok=True)
    for name in ("BodoniModa[opsz,wght].ttf", "Manrope[wght].ttf", "IBMPlexMono-Regular.ttf", "IBMPlexMono-Medium.ttf"):
        shutil.copy(FONTS / name, fd / name)
    for lic in ("bodonimoda", "manrope", "ibmplexmono"):
        shutil.copy(FONTS / f"OFL-{lic}.txt", fd / f"OFL-{lic}.txt")


def main():
    TMP.mkdir(parents=True, exist_ok=True)
    files = build_masters()
    build_pngs()
    if PLAT.exists():
        shutil.rmtree(PLAT)
    build_windows()
    build_android()
    build_web()
    build_app()
    build_relay()
    build_fonts()
    print(len(files), "masters")


if __name__ == "__main__":
    main()
