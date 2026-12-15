"""The hush mark, Edition VI: the closed door of The unheard, with the Seal for its knob.

The h, its fitted panel and the seam come from The unheard (hush.py, letters.py)
unchanged. The knob is the Edition V Seal (sealmark.py), set into the panel with
its own clear space as a ring:

    knob radius   rk = 0.175 x panel width          (5.25 on the 120 mark)
    ring          rk / 3, so the hole is 4/3 rk     (the Seal's own margin)
    centre        one third of the panel width in from the latch (right) edge,
                  0.437 of the panel height above the threshold (the baseline)
"""
from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import hush as H  # noqa: E402
from geom import bbox, circle, diff, transform, union  # noqa: E402
from letters import shut_parts, word  # noqa: E402
from sealmark import door_mark  # noqa: E402

# ---- palette: Edition IV / V tokens --------------------------------------------
PAPER, LEAF, VELLUM, RULE = "#F4F0E7", "#FAF8F3", "#EFEADF", "#D8D0BF"
INK, INK2, MUTED = "#1A1713", "#4A443B", "#675E50"
SEAL, SAGE, BRASS, FOIL = "#1E4A3A", "#9FC3AB", "#7A5E33", "#C4A776"
OBSIDIAN, NIGHT2, NIGHT3, PLIGHT = "#161411", "#1F1C18", "#1B1814", "#F2EDE2"

KNOB_R = 0.175     # of the panel width
KNOB_RING = 1 / 3  # of the knob radius
KNOB_X = 1 / 3     # of the panel width, in from the latch edge
KNOB_Y = 0.437     # of the panel height, above the threshold
G = H.G


def knob(panel, reverse=False):
    """(hole, seal) for a panel path: the hole to take out of the panel and the
    Seal drawn in it. reverse picks the Seal's reverse master (6.8 cut)."""
    x, y, w, h = bbox(panel)
    rk = KNOB_R * w
    cx = x + w - KNOB_X * w
    cy = y + h - KNOB_Y * h
    hole = circle(cx, cy, rk * (1 + KNOB_RING))
    s = rk / 60.0
    seal = transform(door_mark("reverse" if reverse else "primary"), sx=s, sy=s, tx=cx - 80 * s, ty=cy - 80 * s)
    return hole, seal, (cx, cy, rk)


def mark_parts(reverse=False):
    """frame, panel (with the knob's hole), seal; 120 x 120, baseline y = 120."""
    h, panel, _ = shut_parts(H.MARK, 0.0, seam=G)
    h = transform(h, ty=H.MARK.A)
    panel = transform(panel, ty=H.MARK.A)
    hole, seal, k = knob(panel, reverse)
    return h, diff(panel, hole), seal, k


def signature_parts(spec=H.WORD, reverse=False):
    """The drawn wordmark with its first h shut and the knob set in the panel."""
    frame, panel, w = word(spec, "hush", closed_first=True, parts=True)
    frame = transform(frame, ty=spec.A)
    panel = transform(panel, ty=spec.A)
    hole, seal, k = knob(panel, reverse)
    x, y, bw, bh = bbox(frame)
    return frame, diff(panel, hole), seal, (0, 0, w, y + bh), k


def wordmark_parts(spec=H.WORD):
    frame, _, w = word(spec, "hush", parts=True)
    frame = transform(frame, ty=spec.A)
    x, y, bw, bh = bbox(frame)
    return frame, (0, 0, w, y + bh)


if __name__ == "__main__":
    f, p, s, k = mark_parts()
    print("mark knob", [round(v, 3) for v in k], "panel", [round(v, 2) for v in bbox(p)])
    f, p, s, box, k = signature_parts()
    print("signature knob", [round(v, 3) for v in k], "box", [round(v, 1) for v in box])
