"""Construction of the hush letterforms and the shut-counter mark.

Every letter is drawn by one pen along a skeleton of straight lines and
superelliptic quarter-arcs. The pen is oval (1 : 0.89) so horizontals come out
about 11 per cent lighter than verticals, the standard optical correction for
a monolinear letter. Terminals are cut flat. Units: x-height X = 100, y points
down, baseline at y = 0.
"""
from __future__ import annotations

import sys
from dataclasses import dataclass, field
from pathlib import Path

from picosvg import svg_pathops as so
from picosvg.svg_types import SVGPath

sys.path.insert(0, str(Path(__file__).parent))
from geom import diff, inter, poly, transform, union  # noqa: E402


def stroke(d: str, w: float, k: float = 1.0, cap: str = "butt", join: str = "round") -> str:
    """Outline a skeleton with an oval pen: w wide, w/k tall."""
    stretched = SVGPath(d=transform(d, sy=k)).as_cmd_seq()
    out = list(so.stroke(stretched, cap, join, w, 4.0, 0.02))
    d2 = SVGPath.from_commands(out).d
    return transform(d2, sy=1.0 / k)


def f(v):
    s = f"{v:.3f}".rstrip("0").rstrip(".")
    return "0" if s in ("-0", "") else s


@dataclass
class Spec:
    X: float = 100.0  # x-height
    A: float = 136.0  # ascender height above baseline
    S: float = 21.0  # vertical stem width
    k: float = 1.12  # pen ratio: horizontal stroke = S / k
    o: float = 2.0  # overshoot of round parts
    c: float = 60.0  # counter width of h, n, u
    kappa: float = 0.64  # handle ratio: 0.552 is a circle, larger is squarer
    shoulder: float = 0.98  # arch height as a share of half the arch width
    # s
    s_w: float = 86.0  # outer width of s
    s_kappa: float = 0.6
    s_top_shrink: float = 3.0  # top bowl narrower by this much on the right
    s_mid: float = 0.515  # spine centre as share of x-height from the top
    s_cut_top: float = 0.30  # top terminal cut height, share of X from top
    s_cut_bot: float = 0.30  # bottom terminal cut height, share of X from base
    s_spine_h: float = 0.36  # spine handle length as share of X
    # spacing (sidebearings, as share of X)
    sb_stem: float = 0.20
    sb_round: float = 0.15
    tracking: float = 0.0
    extra: dict = field(default_factory=dict)

    @property
    def H(self):  # horizontal stroke thickness
        return self.S / self.k


def arch_path(sp: Spec, xL: float, xR: float, to_base: bool = True, left_down: bool = False) -> str:
    """Skeleton of an n-arch from the stem centre (xL) to the leg centre (xR)."""
    X, o, H = sp.X, sp.o, sp.H
    xc = (xL + xR) / 2
    a = (xR - xL) / 2
    yA = -X - o + H / 2  # skeleton apex, outer edge overshoots x-height by o
    b = a * sp.shoulder
    yS = yA + b
    kp = sp.kappa
    d = f"M{f(xL)},{f(yS)} "
    d += f"C{f(xL)},{f(yS - kp * b)} {f(xc - kp * a)},{f(yA)} {f(xc)},{f(yA)} "
    d += f"C{f(xc + kp * a)},{f(yA)} {f(xR)},{f(yS - kp * b)} {f(xR)},{f(yS)} "
    d += f"L{f(xR)},0"
    return d


def letter_h(sp: Spec, x0: float = 0.0, ascender: bool = True):
    S = sp.S
    xL = x0 + S / 2
    xR = xL + S + sp.c
    top = -sp.A if ascender else -sp.X
    stem = stroke(f"M{f(xL)},{f(top)} L{f(xL)},0", S, sp.k)
    arch = stroke(arch_path(sp, xL, xR), S, sp.k)
    glyph = union(stem, arch)
    width = S + sp.c + S
    return glyph, width


def letter_n(sp: Spec, x0: float = 0.0):
    return letter_h(sp, x0, ascender=False)


def letter_u(sp: Spec, x0: float = 0.0):
    n, w = letter_n(sp, 0.0)
    # rotate 180 degrees about the centre of the n box
    cx, cy = w / 2, -sp.X / 2
    rot = transform(n, sx=-1, sy=-1, tx=2 * cx, ty=2 * cy)
    return transform(rot, tx=x0), w


def _split(p0, c1, c2, p1, t):
    """de Casteljau split of a cubic; returns (left, right) control tuples."""
    def lerp(a, b, t):
        return (a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t)
    a = lerp(p0, c1, t); b = lerp(c1, c2, t); c = lerp(c2, p1, t)
    d = lerp(a, b, t); e = lerp(b, c, t); m = lerp(d, e, t)
    return (p0, a, d, m), (m, e, c, p1)


def _c(seg):
    (_, c1, c2, p1) = seg
    return f"C{f(c1[0])},{f(c1[1])} {f(c2[0])},{f(c2[1])} {f(p1[0])},{f(p1[1])} "


def s_skeleton(sp: Spec, x0: float = 0.0):
    X, o, S, H = sp.X, sp.o, sp.S, sp.H
    W = sp.s_w
    e = sp.extra
    d_top = e.get("s_top_narrow", 3.5)
    ayt = e.get("s_ayt", 25.0)
    ayb = e.get("s_ayb", 27.0)
    kt = e.get("s_kappa_t", sp.s_kappa)
    kb = e.get("s_kappa_b", sp.s_kappa)
    t1 = e.get("s_t1", 0.42)
    t2 = e.get("s_t2", 0.62)
    hs = e.get("s_spine", 0.55)
    axb = (W - S) / 2
    cxb = x0 + W - S / 2 - axb
    axt = axb - d_top
    cxt = x0 + S / 2 + axt
    cyt = -X - o + H / 2 + ayt
    cyb = o - H / 2 - ayb
    Rt = (cxt + axt, cyt); Tt = (cxt, cyt - ayt); Lt = (cxt - axt, cyt)
    Rb = (cxb + axb, cyb); Bb = (cxb, cyb + ayb); Lb = (cxb - axb, cyb)
    q1 = (Rt, (Rt[0], Rt[1] - kt * ayt), (Tt[0] + kt * axt, Tt[1]), Tt)
    q2 = (Tt, (Tt[0] - kt * axt, Tt[1]), (Lt[0], Lt[1] - kt * ayt), Lt)
    h = hs * (cyb - cyt)
    sp_ = (Lt, (Lt[0], Lt[1] + h), (Rb[0], Rb[1] - h), Rb)
    q3 = (Rb, (Rb[0], Rb[1] + kb * ayb), (Bb[0] + kb * axb, Bb[1]), Bb)
    q4 = (Bb, (Bb[0] - kb * axb, Bb[1]), (Lb[0], Lb[1] + kb * ayb), Lb)
    _, q1r = _split(*q1, t1)
    q4l, _ = _split(*q4, t2)
    d = f"M{f(q1r[0][0])},{f(q1r[0][1])} " + _c(q1r) + _c(q2) + _c(sp_) + _c(q3) + _c(q4l)
    return d, W


def letter_s(sp: Spec, x0: float = 0.0):
    """s whose skeleton starts and ends on the bowl extremes, so the pen's flat
    end cuts both terminals level, like every other cut in the word."""
    e = sp.extra
    t1 = e.get("s_t1x", 0.0)
    t2 = e.get("s_t2x", 1.0)
    sp2 = Spec(**{**sp.__dict__, "extra": {**e, "s_t1": t1, "s_t2": t2}})
    d, W = s_skeleton(sp2, x0)
    return stroke(d, sp.S, sp.k), W


def word(sp: Spec, letters="hush", closed_first=False, gap=None, parts=False):
    """Set the word with stem/round sidebearings. Returns (path, width), or
    (frame, panel, width) when parts is true (panel is None unless the first
    h is shut)."""
    X = sp.X
    glyphs = []
    panel = None
    x = 0.0
    side = {"h": (sp.sb_stem, sp.sb_stem), "u": (sp.sb_stem, sp.sb_stem), "s": (sp.sb_round, sp.sb_round), "n": (sp.sb_stem, sp.sb_stem)}
    for i, ch in enumerate(letters):
        lsb, rsb = side[ch]
        if i > 0:
            x += lsb * X + sp.tracking * X
        if ch == "h":
            if closed_first and i == 0:
                g, panel, w = shut_parts(sp, x)
            else:
                g, w = letter_h(sp, x)
        elif ch == "u":
            g, w = letter_u(sp, x)
        elif ch == "s":
            g, w = letter_s(sp, x)
        else:
            g, w = letter_n(sp, x)
        glyphs.append(g)
        x += w + rsb * X
    total = x - side[letters[-1]][1] * X
    frame = union(*glyphs)
    if parts:
        return frame, panel, total
    if panel is not None:
        return union(frame, panel), total
    return frame, total


def counter_region(sp: Spec, x0: float = 0.0):
    """The space under the h's arch, between stem and leg, above the baseline:
    the area enclosed by the skeleton, less the pen's own track."""
    S = sp.S
    xL = x0 + S / 2
    xR = xL + S + sp.c
    arch = arch_path(sp, xL, xR)
    closed = f"M{f(xL)},0 L" + arch[1:] + f" L{f(xL)},0 Z"
    h, w = letter_h(sp, x0)
    return diff(closed, h)


def shut_parts(sp: Spec, x0: float = 0.0, seam: float | None = None):
    """The mark in two parts: the open h (frame) and the fitted panel."""
    g = sp.S * 0.5 if seam is None else seam
    h, w = letter_h(sp, x0)
    cr = counter_region(sp, x0)
    # erode the counter by g on its sides and top: extend below the baseline,
    # stroke its outline, subtract, then trim back to the baseline
    ext = union(cr, poly([(x0 + sp.S, -1), (x0 + sp.S + sp.c, -1), (x0 + sp.S + sp.c, 40), (x0 + sp.S, 40)]))
    band = stroke(ext, 2 * g, 1.0, cap="butt", join="round")
    panel = diff(ext, band)
    panel = inter(panel, poly([(x0 - 10, -sp.A - 10), (x0 + w + 10, -sp.A - 10), (x0 + w + 10, 0), (x0 - 10, 0)]))
    return h, panel, w


def shut_h(sp: Spec, x0: float = 0.0, seam: float | None = None):
    """The mark: an h whose counter is closed by a fitted panel."""
    h, panel, w = shut_parts(sp, x0, seam)
    return union(h, panel), w
