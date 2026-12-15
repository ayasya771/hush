"""Final construction of the hush identity.

The mark is the lowercase h of the name with its counter shut by a fitted
panel: a closed door. It is drawn on a square of eight units (g):

    stem 2g | seam 1g | panel 2g | seam 1g | leg 2g          = 8g wide
    ascender 8g, shoulder (x-height) 6.5g                     = 8g tall

Horizontals are drawn with an oval pen 1 : 0.89, the shoulder is a
superellipse quarter (handle ratio 0.70), and the panel stands on the
baseline with its top at a constant 1g from the shoulder.

The wordmark is drawn with the same pen and the same shoulder, lighter
(stem = 0.2 x-height), with short ascenders (1.26 x-height) and every
terminal cut level.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from geom import bbox, diff, poly, rrect, transform, union  # noqa: E402
from letters import Spec, letter_h, shut_h, word  # noqa: E402

# ---- colour tokens ---------------------------------------------------------
INK = "#231E17"
PARCHMENT = "#F4F0E7"
PORCELAIN = "#FAF8F3"
HAIRLINE = "#DFD9CC"
NIGHT = "#161411"
NIGHT_SURFACE = "#1F1C18"
NIGHT_INK = "#F2ECE2"
SAGE = "#24683E"
SAGE_NIGHT = "#6AD08A"

# ---- specs -----------------------------------------------------------------
G = 15.0  # master grid unit for the mark

MARK = Spec(S=2 * G, c=4 * G, X=6.5 * G, A=8 * G, k=1.12, o=1.5, kappa=0.62, shoulder=0.98)
WORD = Spec(
    S=20.0,
    A=126.0,
    X=100.0,
    k=1.12,
    o=2.0,
    c=60.0,
    kappa=0.62,
    shoulder=0.98,
    s_w=86.0,
    sb_stem=0.20,
    sb_round=0.13,
    tracking=0.07,
)


def _norm(d, x_shift=0.0, y_shift=0.0):
    return transform(d, tx=x_shift, ty=y_shift)


# ---- mark ------------------------------------------------------------------
def mark_master():
    """Mark in a 120 x 120 box, origin top-left, y down."""
    d, w = shut_h(MARK, 0.0, seam=G)
    return _norm(d, 0.0, MARK.A), 8 * G, 8 * G


def mark_open():
    """The h of the mark with the counter left open (for construction views)."""
    d, w = letter_h(MARK, 0.0)
    return _norm(d, 0.0, MARK.A)


def mark_silhouette():
    """Outer silhouette of the mark (counter filled): used for the relay mark."""
    d, _, _ = mark_master()
    l, t, w, h = bbox(d)
    fill = poly([(2 * G, 3 * G), (6 * G, 3 * G), (6 * G, 8 * G), (2 * G, 8 * G)])
    return union(d, fill)


def relay_mark(line=None):
    """The relay sees the outline of a call and nothing inside it: the mark's
    silhouette drawn as a single line of seam width, with nothing within."""
    line = G if line is None else line
    sil = mark_silhouette()
    from letters import stroke

    band = stroke(sil, 2 * line, 1.0, cap="butt", join="miter")
    inner = diff(sil, band)
    return diff(sil, inner)


# ---- hinted cuts (pixel grid) ------------------------------------------------
def mark_16():
    """16 px cut on a 16 x 16 grid, mark 14 x 14 at (1, 1). Stem 3, seam 2,
    panel 4, leg 3; shoulder top at y 4, arch 3 px thick, panel top at y 9."""
    stem = rrect(1, 1, 3, 14, 0)
    body = rrect(1, 4, 14, 11, (0, 5.5, 0, 0))
    sil = union(stem, body)
    counter = rrect(4, 7, 8, 8, (2.5, 3.0, 0, 0))
    panel = rrect(6, 9, 4, 6, (1.4, 1.6, 0, 0))
    return diff(sil, diff(counter, panel))


def mark_24():
    """24 px cut: the master at g = 2 px, mark 16 x 16 at (4, 4)."""
    stem = rrect(4, 4, 4, 16, 0)
    body = rrect(4, 7, 16, 13, (0, 7.0, 0, 0))
    sil = union(stem, body)
    counter = rrect(8, 11, 8, 9, (3.0, 3.4, 0, 0))
    panel = rrect(10, 13, 4, 7, (1.6, 1.8, 0, 0))
    return diff(sil, diff(counter, panel))


def mark_32():
    """32 px cut: g = 3 px, mark 24 x 24 at (4, 4)."""
    stem = rrect(4, 4, 6, 24, 0)
    body = rrect(4, 8.5, 24, 19.5, (0, 10.5, 0, 0))
    sil = union(stem, body)
    counter = rrect(10, 14, 12, 14, (4.6, 5.0, 0, 0))
    panel = rrect(13, 17, 6, 11, (2.4, 2.6, 0, 0))
    return diff(sil, diff(counter, panel))


def mark_16_simplified():
    """Below 16 px the panel is dropped and the open h is shown alone."""
    stem = rrect(1, 1, 3, 14, 0)
    body = rrect(1, 4, 14, 11, (0, 5.5, 0, 0))
    sil = union(stem, body)
    counter = rrect(4, 7, 8, 8, (2.5, 3.0, 0, 0))
    return diff(sil, counter)


# ---- wordmark ----------------------------------------------------------------
def wordmark(closed_first=False, spec=WORD):
    d, w = word(spec, "hush", closed_first=closed_first)
    # baseline at y = spec.A so the ascender top sits on y = 0
    d = _norm(d, 0.0, spec.A)
    l, t, bw, bh = bbox(d)
    return d, {
        "width": w,
        "left": l,
        "ascender_top": 0.0,
        "xheight_y": spec.A - spec.X,
        "baseline_y": spec.A,
        "bottom": t + bh,
        "X": spec.X,
        "A": spec.A,
    }
