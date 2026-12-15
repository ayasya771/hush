"""The Seal, Edition V: geometry.

Field 160 x 160, disc r 60 at (80, 80). The voice is one skeleton line with
its nodes on the crests (horizontal handles), stroked with a round pen, joined
to two ball terminals, and subtracted from the disc. Everything returns SVG
path data; booleans and stroking come from skia-pathops via picosvg.
"""
from __future__ import annotations

import sys
from pathlib import Path

from picosvg import svg_pathops as so
from picosvg.svg_types import SVGPath

sys.path.insert(0, str(Path(__file__).parent))
from geom import circle, diff, inter, transform, union  # noqa: E402


def f(v: float) -> str:
    s = f"{v:.3f}".rstrip("0").rstrip(".")
    return "0" if s in ("-0", "") else s


def wave(x0, x1, base, crests, k=1 / 3):
    """Skeleton: (x0, base) -> each (x, h) crest -> (x1, base).

    h is height above the base line (positive = up). Every node carries a
    horizontal tangent, so every crest is an extremum and sits exactly at its
    stated height. k is the handle length as a share of each run.
    """
    pts = [(x0, base)] + [(x, base - h) for x, h in crests] + [(x1, base)]
    d = f"M{f(pts[0][0])} {f(pts[0][1])}"
    for (ax, ay), (bx, by) in zip(pts, pts[1:]):
        run = bx - ax
        d += f"C{f(ax + k * run)} {f(ay)} {f(bx - k * run)} {f(by)} {f(bx)} {f(by)}"
    return d


def outline(d: str, w: float, cap="round", join="round") -> str:
    seq = SVGPath(d=d).as_cmd_seq()
    out = list(so.stroke(seq, cap, join, w, 4.0, 0.01))
    return SVGPath.from_commands(out).d


def dilate(d: str, r: float) -> str:
    return union(d, outline(d, 2 * r))


def erode(d: str, r: float) -> str:
    return diff(d, outline(d, 2 * r))


def close_(d: str, r: float) -> str:
    """Morphological closing: rounds every concave corner to radius r."""
    if r <= 0:
        return d
    return erode(dilate(d, r), r)


# --- the primary drawing -------------------------------------------------
BASE = 80.0
CX = 80.0
R = 60.0
CRESTS = [(53.0, 9.6), (66.5, -14.4), (80.0, 21.6), (93.5, -14.4), (107.0, 9.6)]
X0, X1 = 39.5, 120.5
STROKE = 6.4
DOT_R = 4.8
DOT_X = 46.1  # dot centres at CX -/+ DOT_X
FILLET = 1.6


def voice(stroke=STROKE, dot_r=DOT_R, dot_x=DOT_X, fillet=FILLET, crests=CRESTS,
          x0=X0, x1=X1, base=BASE, cx=CX, k=1 / 3):
    line = outline(wave(x0, x1, base, crests, k), stroke)
    cut = union(line, circle(cx - dot_x, base, dot_r), circle(cx + dot_x, base, dot_r))
    if fillet <= 0:
        return cut
    # Round only the two places where the line meets a dot. Closing the whole
    # cut would also fill the inside of every crest and thicken the line there.
    zr = dot_r + stroke / 2 + 2 * fillet
    zone = union(circle(cx - dot_x + dot_r, base, zr), circle(cx + dot_x - dot_r, base, zr))
    return union(cut, inter(close_(cut, fillet), zone))


def seal(**kw):
    """The disc with the voice removed: one compound path, a true hole."""
    disc = circle(kw.pop("cx", CX), kw.get("base", BASE), kw.pop("r", R))
    return diff(disc, voice(**kw))


if __name__ == "__main__":
    print(len(seal()))


# --- the masters ---------------------------------------------------------
# A light cut on a dark disc looks heavier than a dark cut on a light disc
# (irradiation). The primary and one-ink cuts keep the Edition IV weight; the
# reverse cut and every light-disc icon get 6 per cent more.
REVERSE = dict(stroke=6.8, dot_r=5.0, fillet=1.7)
PRINT_SMALL = dict(stroke=7.6, dot_r=5.4, fillet=1.9)


def mark(kind="primary"):
    kw = {"primary": {}, "mono": {}, "reverse": REVERSE, "print-small": PRINT_SMALL}[kind]
    return seal(**kw)


SMALL = dict(stroke=1.8, dot_r=1.35, dot_x=6.9, fillet=0.45,
             crests=[(9.2, -1.8), (12.0, 3.06), (14.8, -1.8)],
             x0=6.4, x1=17.6, base=12.0, cx=12.0)
SMALL_REVERSE = dict(SMALL, stroke=1.9, dot_r=1.42, fillet=0.48)


def small_voice(reverse=False):
    return voice(**(SMALL_REVERSE if reverse else SMALL))


def mark_small(reverse=False):
    """24-unit field, disc r 9: the three-peak drawing for 20 to 32 px."""
    return diff(circle(12, 12, 9), small_voice(reverse))


# --- pixel-fitted drawings (full-bleed discs for tabs and tiles) ----------
def three(field, w, h, t, dr, dx, spacing, lead, fil=0.3, c=None):
    c = field / 2 if c is None else c
    crests = [(c - spacing, -t), (c, h), (c + spacing, -t)]
    return voice(stroke=w, dot_r=dr, dot_x=dx, fillet=fil, crests=crests,
                 x0=c - spacing - lead, x1=c + spacing + lead, base=c, cx=c)


def five(r, w, dr, fil=0.4, c=None):
    """The primary rhythm fitted to a disc of radius r centred at c."""
    s = r / 60.0
    c = r if c is None else c
    crests = [(c + (x - 80) * s, hh * s) for x, hh in CRESTS]
    return voice(stroke=w, dot_r=dr, dot_x=46.1 * s, fillet=fil, crests=crests,
                 x0=c + (X0 - 80) * s, x1=c + (X1 - 80) * s, base=c, cx=c)


def tab16():
    """16 px: three peaks, 2 px line, crest and trough edges on pixel lines."""
    return three(16, 2.0, 4.0, 3.0, 1.55, 6.0, 2.9, 2.0, 0.35)


def tab32():
    """32 px: the five-peak rhythm with a 2 px line."""
    return five(16, 2.0, 1.6)


# =====================================================================
# Edition V: the door in the voice
# =====================================================================
# The Seal's line keeps its dots, its outer crests (9.6) and its rhythm; the
# highest crest becomes a closed door. The troughs turn up into straight jambs
# through a quarter-round foot, the head is the superellipse shoulder of the
# closed-door h (handle 0.62), and the door leaf is the disc itself.
KQ = 0.5523  # quarter circle handle
DOOR = dict(b=92.0, crest=9.6, depth=12.0, xc=52.0, xt=64.5, xl=70.5, top=50.0, kap=0.62,
            x0=39.5, cx=80.0)
DOT_X = 46.1


def door_skeleton(b, crest, depth, xc, xt, xl, top, kap, x0, cx=80.0, outer=True, k=1 / 3):
    """dot, outer crest, trough, round foot, jamb, head, jamb, foot, trough, crest, dot.
    outer=False runs from each dot straight down into the trough."""
    xr, xt2, xc2, x1 = 2 * cx - xl, 2 * cx - xt, 2 * cx - xc, 2 * cx - x0
    cr, tr, R = b - crest, b + depth, xl - xt
    r = (xr - xl) / 2
    ys = top + r
    p = f"M{f(x0)} {f(b)} "
    a = xc if outer else xt
    if outer:
        p += f"C{f(x0 + (xc - x0) * k)} {f(b)} {f(xc - (xc - x0) * k)} {f(cr)} {f(xc)} {f(cr)} "
        y_a = cr
    else:
        y_a = b
    p += f"C{f(a + (xt - a) * k)} {f(y_a)} {f(xt - (xt - a) * k)} {f(tr)} {f(xt)} {f(tr)} " if outer else \
        f"C{f(x0 + (xt - x0) * k)} {f(b)} {f(xt - (xt - x0) * k)} {f(tr)} {f(xt)} {f(tr)} "
    if R > 0:
        p += f"C{f(xt + KQ * R)} {f(tr)} {f(xl)} {f(tr - R + KQ * R)} {f(xl)} {f(tr - R)} "
    p += (f"L{f(xl)} {f(ys)} C{f(xl)} {f(ys - kap * r)} {f(cx - kap * r)} {f(top)} {f(cx)} {f(top)} "
          f"C{f(cx + kap * r)} {f(top)} {f(xr)} {f(ys - kap * r)} {f(xr)} {f(ys)} L{f(xr)} {f(tr - R)} ")
    if R > 0:
        p += f"C{f(xr)} {f(tr - R + KQ * R)} {f(xt2 - KQ * R)} {f(tr)} {f(xt2)} {f(tr)} "
    if outer:
        p += f"C{f(xt2 + (xc2 - xt2) * k)} {f(tr)} {f(xc2 - (xc2 - xt2) * k)} {f(cr)} {f(xc2)} {f(cr)} "
        p += f"C{f(xc2 + (x1 - xc2) * k)} {f(cr)} {f(x1 - (x1 - xc2) * k)} {f(b)} {f(x1)} {f(b)}"
    else:
        p += f"C{f(xt2 + (x1 - xt2) * k)} {f(tr)} {f(x1 - (x1 - xt2) * k)} {f(b)} {f(x1)} {f(b)}"
    return p


def door_cut(stroke=6.4, dot_r=4.8, dot_x=DOT_X, fillet=1.6, outer=True, **geo):
    g = dict(DOOR)
    g.update(geo)
    cx, b = g["cx"], g["b"]
    cut = union(outline(door_skeleton(outer=outer, **g), stroke),
                circle(cx - dot_x, b, dot_r), circle(cx + dot_x, b, dot_r))
    if fillet > 0:
        zr = dot_r + stroke / 2 + 2 * fillet
        zone = union(circle(cx - dot_x + dot_r, b, zr), circle(cx + dot_x - dot_r, b, zr))
        cut = union(cut, inter(close_(cut, fillet), zone))
    return cut


def scaled(geo: dict, s: float, c_new: float):
    """Scale a 160-field door geometry about (80, 80) to a disc centred at c_new."""
    out = {}
    for k_, v in geo.items():
        if k_ == "kap":
            out[k_] = v
        elif k_ in ("crest", "depth"):
            out[k_] = v * s
        else:
            out[k_] = c_new + (v - 80) * s
    return out


DOOR_REVERSE = dict(stroke=6.8, dot_r=5.0, fillet=1.7)
DOOR_PRINT_SMALL = dict(stroke=7.6, dot_r=5.4, fillet=1.9)


def door_mark(kind="primary"):
    kw = {"primary": {}, "mono": {}, "reverse": DOOR_REVERSE, "print-small": DOOR_PRINT_SMALL}[kind]
    return diff(circle(80, 80, 60), door_cut(**kw))


# small master: 24 field, disc r 9; the door, its feet and the two dots
DOOR_SMALL = dict(b=13.6, crest=0, depth=1.3, xc=0, xt=8.5, xl=9.9, top=6.8, kap=0.62, x0=6.4, cx=12.0)


def door_small_cut(reverse=False):
    sw, dr = (1.9, 1.42) if reverse else (1.8, 1.35)
    return door_cut(stroke=sw, dot_r=dr, dot_x=6.4, fillet=0.45, outer=False, **DOOR_SMALL)


def door_mark_small(reverse=False):
    return diff(circle(12, 12, 9), door_small_cut(reverse))


# pixel drawings for full-bleed discs (tab icons, favicons)
def door_tab16():
    g = dict(b=11.0, crest=0, depth=0.0, xc=0, xt=5.0, xl=6.0, top=4.0, kap=0.62, x0=3.7, cx=8.0)
    return door_cut(stroke=2.0, dot_r=1.4, dot_x=4.9, fillet=0.3, outer=False, **g)


def door_tab32():
    g = dict(b=19.0, crest=0, depth=2.0, xc=0, xt=11.2, xl=13.0, top=7.5, kap=0.62, x0=6.4, cx=16.0)
    return door_cut(stroke=2.0, dot_r=1.6, dot_x=11.0, fillet=0.4, outer=False, **g)
