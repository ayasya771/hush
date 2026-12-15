"""Edition VI proofs: the knob at size, small sizes, any ground, colour vision, measurements."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw, ImageFilter, ImageFont

sys.path.insert(0, str(Path(__file__).resolve().parent))
import blend as BL  # noqa: E402
import build_vi as B  # noqa: E402
from colour import CVD, cr, delin, lin, simulate  # noqa: E402

KIT = B.KIT
OUT = KIT / "proofs"
TMP = B.TMP
FONT = "/home/claude/seal/fonts/dl/Manrope[wght].ttf"


def font(size, wght=500):
    f = ImageFont.truetype(FONT, size)
    try:
        f.set_variation_by_axes([wght])
    except Exception:
        pass
    return f


def svg_png(svg: str, w: int, h: int | None = None, name="p") -> Image.Image:
    p = TMP / f"{name}.svg"
    p.write_text(svg)
    o = TMP / f"{name}.png"
    subprocess.run(["rsvg-convert", "-w", str(w)] + (["-h", str(h)] if h else []) + [str(p), "-o", str(o)], check=True)
    return Image.open(o).convert("RGBA")


def label(d, xy, text, size=18, fill="#1A1713", wght=500):
    d.text(xy, text, fill=fill, font=font(size, wght))


def on(ground, im):
    bg = Image.new("RGBA", im.size, ground)
    bg.alpha_composite(im)
    return bg.convert("RGB")


# ---------------------------------------------------------------- the knob at size
def proof_knob():
    mark = (B.LOGO / "hush-mark.svg").read_text()
    small = (B.LOGO / "hush-mark-small.svg").read_text()
    sizes = [(48, small, "48 px · small drawing", "the knob is its hole"),
             (96, mark, "96 px · primary", "a green dot in a ring"),
             (192, mark, "192 px", "the disc reads as the Seal"),
             (320, mark, "320 px", "the door in the voice shows")]
    W, H = 1060, 560
    sheet = Image.new("RGB", (W, H), "#FAF8F3")
    d = ImageDraw.Draw(sheet)
    label(d, (20, 16), "The knob at real size. Below 96 px it is a plain hole; from 96 px the Seal is drawn in it.", 17)
    x, base = 20, 470
    for px, svg, t1, t2 in sizes:
        im = svg_png(svg, px, px, f"kn{px}")
        sheet.paste(on("#F4F0E7", im), (x, base - px))
        label(d, (x, base + 14), t1, 14, "#1A1713", 600)
        label(d, (x, base + 36), t2, 14, "#675E50")
        x += max(px, 150) + 26
    R = 860
    big = svg_png(mark, R, R, "knbig")
    cx, cy, rk = BL.mark_parts()[3]
    s = R / 120
    c = 112
    crop = on("#F4F0E7", big).crop((int(cx * s - c / 2), int(cy * s - c / 2), int(cx * s + c / 2), int(cy * s + c / 2)))
    cx0 = W - c - 20
    sheet.paste(crop, (cx0, base - c))
    d.rectangle((cx0 - 1, base - c - 1, cx0 + c, base), outline="#D8D0BF")
    label(d, (cx0 - 26, base + 14), f"{R} px, knob only", 14, "#1A1713", 600)
    label(d, (cx0 - 26, base + 36), f"disc {2 * rk * s:.0f} px across", 14, "#675E50")
    sheet.save(OUT / "proof-knob.png")


# ---------------------------------------------------------------- small sizes
def proof_small():
    rows = [("App tile, seal green", lambda px: svg_png(B.tile_svg(px), px, px, f"t{px}")),
            ("App tile, obsidian", lambda px: svg_png(B.tile_svg(px, True), px, px, f"td{px}")),
            ("Tab icon", lambda px: svg_png(B.favicon_svg().replace('width="16" height="16"', f'width="{px}" height="{px}"'), px, px, f"f{px}"))]
    sizes = (16, 24, 32, 48)
    Z = 3
    colw = [2 * (px * Z + 10) + 30 for px in sizes]
    W = 200 + sum(colw)
    rowh = 48 * Z + 48 + 30
    H = 70 + len(rows) * rowh
    sheet = Image.new("RGB", (W, H), "#FAF8F3")
    d = ImageDraw.Draw(sheet)
    label(d, (20, 16), "Real size under each icon; above it, three times enlarged. Light and dark taskbar.", 17)
    y = 70
    for name, make in rows:
        label(d, (20, y + 20), name, 16, wght=600)
        x = 200
        for px, cw in zip(sizes, colw):
            if y == 70:
                label(d, (x, y - 22), f"{px} px", 14, "#675E50", 600)
            im = make(px)
            for j, g in enumerate(("#F3F3F3", "#202020")):
                bx = x + j * (px * Z + 10)
                big = on(g, im).resize((px * Z, px * Z), Image.NEAREST)
                sheet.paste(big, (bx, y))
                strip = Image.new("RGB", (px + 8, px + 8), g)
                strip.paste(on(g, im), (4, 4))
                sheet.paste(strip, (bx, y + px * Z + 8))
            x += cw
        y += rowh
    sheet.save(OUT / "proof-small-sizes.png")


# ---------------------------------------------------------------- any ground
def texture(w, h, seed=3):
    rng = np.random.default_rng(seed)
    base = rng.normal(0, 1, (h // 8 + 2, w // 8 + 2))
    img = Image.fromarray(np.uint8(np.clip(128 + 40 * base, 0, 255))).resize((w, h), Image.BICUBIC)
    img = img.filter(ImageFilter.GaussianBlur(6))
    a = np.asarray(img, float) / 255
    c1, c2 = np.array([0.42, 0.47, 0.50]), np.array([0.78, 0.74, 0.66])
    return Image.fromarray(np.uint8((c1 + (c2 - c1) * a[..., None]) * 255))


def proof_any_ground():
    grounds = [("White paper", "#FFFFFF", "hush-mark.svg"), ("Kraft board", "#C9B28C", "hush-mark.svg"),
               ("Photograph", None, "hush-mark.svg"), ("Seal-green board", "#1E4A3A", "hush-mark-on-seal.svg")]
    S = 200
    W = 20 + len(grounds) * (S + 22) + 10
    H = 84 + S + 30
    sheet = Image.new("RGB", (W, H), "#FAF8F3")
    d = ImageDraw.Draw(sheet)
    label(d, (20, 16), "The ring around the knob and the cut in the Seal are holes: each shows the ground it sits on.", 17)
    x = 20
    for i, (gname, g, f) in enumerate(grounds):
        bg = texture(S, S) if g is None else Image.new("RGB", (S, S), g)
        im = svg_png((B.LOGO / f).read_text().replace('width="120" height="120"', ''), int(S * 0.8), int(S * 0.8), f"ag{i}")
        b = bg.convert("RGBA")
        b.alpha_composite(im, (int(S * 0.1), int(S * 0.1)))
        sheet.paste(b.convert("RGB"), (x, 84))
        label(d, (x, 60), gname, 15, "#675E50")
        x += S + 22
    sheet.save(OUT / "proof-any-ground.png")


# ---------------------------------------------------------------- colour vision
def cvd_image(img: Image.Image, kind: str) -> Image.Image:
    a = np.asarray(img.convert("RGB"), float) / 255
    s = np.einsum("ij,hwj->hwi", CVD[kind], lin(a))
    return Image.fromarray(np.uint8(np.clip(delin(np.clip(s, 0, 1)), 0, 1) * 255))


def proof_cvd():
    lock = svg_png((B.LOGO / "hush-signature-large.svg").read_text(), 400, None, "cvd-l")
    rev = svg_png((B.LOGO / "hush-signature-large-reverse.svg").read_text(), 400, None, "cvd-r")
    tile = svg_png(B.tile_svg(112), 112, 112, "cvd-t")
    PW, PH = 460, 300
    p = Image.new("RGBA", (PW, PH), "#F4F0E7")
    p.alpha_composite(lock, (20, 24))
    dark = Image.new("RGBA", (PW, 150), "#161411")
    dark.alpha_composite(rev, (20, 24))
    p.paste(dark, (0, 150))
    panel = p.convert("RGB")
    kinds = [("Typical vision", None), ("Protanopia", "protan"), ("Deuteranopia", "deutan"), ("Tritanopia", "tritan")]
    W = 20 + 2 * (PW + 40)
    H = 60 + 2 * (PH + 120)
    sheet = Image.new("RGB", (W, H), "#FAF8F3")
    d = ImageDraw.Draw(sheet)
    label(d, (20, 16), "Machado, Oliveira and Fernandes (2009), full severity. Ratios measured on the simulated colours.", 16)

    def c(a, b, k):
        return cr(a, b) if k is None else cr(simulate(a, k), simulate(b, k))

    for i, (name, k) in enumerate(kinds):
        x = 20 + (i % 2) * (PW + 40)
        y = 56 + (i // 2) * (PH + 120)
        sheet.paste(panel if k is None else cvd_image(panel, k), (x, y))
        label(d, (x, y + PH + 12), name, 17, wght=600)
        label(d, (x, y + PH + 40), f"Knob, seal on paper {c(BL.SEAL, BL.PAPER, k):.2f} : 1   ·   ink on paper {c(BL.INK, BL.PAPER, k):.2f} : 1", 15, "#4A443B")
        label(d, (x, y + PH + 64), f"Knob, sage on obsidian {c(BL.SAGE, BL.OBSIDIAN, k):.2f} : 1   ·   paper on seal {c(BL.PAPER, BL.SEAL, k):.2f} : 1", 15, "#4A443B")
    sheet.save(OUT / "proof-colour-vision.png")


# ---------------------------------------------------------------- measurements
def measurements():
    P = BL
    pairs = {
        "ink on paper": (P.INK, P.PAPER), "ink on leaf": (P.INK, P.LEAF), "ink on vellum": (P.INK, P.VELLUM),
        "ink on white": (P.INK, "#FFFFFF"), "plight on obsidian": (P.PLIGHT, P.OBSIDIAN),
        "seal knob on paper ring": (P.SEAL, P.PAPER), "seal knob on white ring": (P.SEAL, "#FFFFFF"),
        "sage knob on obsidian ring": (P.SAGE, P.OBSIDIAN), "paper on seal tile": (P.PAPER, P.SEAL),
        "plight on obsidian tile": (P.PLIGHT, P.OBSIDIAN), "paper ring on ink door": (P.PAPER, P.INK),
        "obsidian ring on plight door": (P.OBSIDIAN, P.PLIGHT), "seal tile on dark taskbar #202020": (P.SEAL, "#202020"),
        "paper on dark taskbar #202020": (P.PAPER, "#202020"), "seal tile on light taskbar #F3F3F3": (P.SEAL, "#F3F3F3"),
        "muted on paper": (P.MUTED, P.PAPER), "night muted on obsidian": ("#A79C8B", P.OBSIDIAN),
    }
    contrast = {k: round(cr(a, b), 2) for k, (a, b) in pairs.items()}
    mk = BL.mark_parts()[3]
    sk = BL.signature_parts(B.spec("large"))[4]
    geo = {
        "mark_field": 120, "unit_g": BL.G, "panel_mark": [45, 62.79, 30, 57.21],
        "knob_mark_centre": [round(mk[0], 2), round(mk[1], 2)], "knob_mark_radius": round(mk[2], 3),
        "knob_mark_hole_radius": round(mk[2] * (1 + BL.KNOB_RING), 3),
        "knob_signature_centre": [round(sk[0], 2), round(sk[1], 2)], "knob_signature_radius": round(sk[2], 3),
        "rule": {"radius": "0.175 x panel width", "ring": "radius / 3", "x": "1/3 panel width in from the latch edge",
                 "y": "0.437 x panel height above the threshold"},
        "seal_inside": "Edition V door_mark: disc r 60 on a 160 field, stroke 6.4 (6.8 on light discs)",
    }
    data = {"contrast": contrast, "geometry": geo}
    (OUT / "measure.json").write_text(json.dumps(data, indent=2) + "\n")
    return data


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    TMP.mkdir(parents=True, exist_ok=True)
    proof_knob()
    proof_small()
    proof_any_ground()
    proof_cvd()
    m = measurements()
    print(json.dumps(m["contrast"], indent=0)[:600])


if __name__ == "__main__":
    main()
