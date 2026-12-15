"""Small geometry helpers for constructing the hush marks as clean SVG paths.

All shapes are built from exact primitives (rounded rectangles, circles,
straight segments) and combined with skia path booleans via picosvg, so every
final asset is a closed outline with no strokes, filters or live text.
"""
from __future__ import annotations

import math
import subprocess
from pathlib import Path

from picosvg import svg_pathops as so
from picosvg.svg_types import SVGPath

K = 0.5522847498307936  # cubic approximation constant for a quarter circle


def _fmt(v: float) -> str:
    s = f"{v:.3f}".rstrip("0").rstrip(".")
    return "0" if s in ("-0", "") else s


def rrect(x, y, w, h, r=0.0, ccw=False):
    """Rounded rectangle with per-corner radii (tl, tr, br, bl), as cubic path."""
    if isinstance(r, (int, float)):
        r = (r, r, r, r)
    tl, tr, br, bl = r
    k = K
    pts = []
    pts.append(f"M{_fmt(x + tl)},{_fmt(y)}")
    pts.append(f"L{_fmt(x + w - tr)},{_fmt(y)}")
    if tr:
        pts.append(
            f"C{_fmt(x + w - tr + tr * k)},{_fmt(y)} {_fmt(x + w)},{_fmt(y + tr - tr * k)} {_fmt(x + w)},{_fmt(y + tr)}"
        )
    pts.append(f"L{_fmt(x + w)},{_fmt(y + h - br)}")
    if br:
        pts.append(
            f"C{_fmt(x + w)},{_fmt(y + h - br + br * k)} {_fmt(x + w - br + br * k)},{_fmt(y + h)} {_fmt(x + w - br)},{_fmt(y + h)}"
        )
    pts.append(f"L{_fmt(x + bl)},{_fmt(y + h)}")
    if bl:
        pts.append(
            f"C{_fmt(x + bl - bl * k)},{_fmt(y + h)} {_fmt(x)},{_fmt(y + h - bl + bl * k)} {_fmt(x)},{_fmt(y + h - bl)}"
        )
    pts.append(f"L{_fmt(x)},{_fmt(y + tl)}")
    if tl:
        pts.append(
            f"C{_fmt(x)},{_fmt(y + tl - tl * k)} {_fmt(x + tl - tl * k)},{_fmt(y)} {_fmt(x + tl)},{_fmt(y)}"
        )
    pts.append("Z")
    d = " ".join(pts)
    return reverse(d) if ccw else d


def circle(cx, cy, r):
    k = K * r
    return (
        f"M{_fmt(cx)},{_fmt(cy - r)} "
        f"C{_fmt(cx + k)},{_fmt(cy - r)} {_fmt(cx + r)},{_fmt(cy - k)} {_fmt(cx + r)},{_fmt(cy)} "
        f"C{_fmt(cx + r)},{_fmt(cy + k)} {_fmt(cx + k)},{_fmt(cy + r)} {_fmt(cx)},{_fmt(cy + r)} "
        f"C{_fmt(cx - k)},{_fmt(cy + r)} {_fmt(cx - r)},{_fmt(cy + k)} {_fmt(cx - r)},{_fmt(cy)} "
        f"C{_fmt(cx - r)},{_fmt(cy - k)} {_fmt(cx - k)},{_fmt(cy - r)} {_fmt(cx)},{_fmt(cy - r)} Z"
    )


def poly(points):
    p = [f"M{_fmt(points[0][0])},{_fmt(points[0][1])}"]
    p += [f"L{_fmt(x)},{_fmt(y)}" for x, y in points[1:]]
    p.append("Z")
    return " ".join(p)


def _seq(d):
    return SVGPath(d=d).arcs_to_cubics().as_cmd_seq()


def union(*ds):
    out = so.union([_seq(d) for d in ds], ["nonzero"] * len(ds))
    return SVGPath.from_commands(out).round_floats(3).d


def diff(a, *bs):
    out = so.difference([_seq(a)] + [_seq(b) for b in bs], ["nonzero"] * (1 + len(bs)))
    return SVGPath.from_commands(out).round_floats(3).d


def inter(a, b):
    out = so.intersection([_seq(a), _seq(b)], ["nonzero", "nonzero"])
    return SVGPath.from_commands(out).round_floats(3).d


def clean(d):
    out = so.remove_overlaps([_seq(d)], "nonzero")
    return SVGPath.from_commands(out).round_floats(3).d


def area(d):
    return abs(so.path_area(_seq(d), "nonzero"))


def bbox(d):
    l, t, r, b = so.bounding_box(_seq(d))
    return (l, t, r - l, b - t)


def reverse(d):
    """Reverse winding by mirroring through pathops on a reversed contour set."""
    import pathops

    sk = so.skia_path(_seq(d), "nonzero")
    rev = pathops.Path()
    # Rebuild each contour reversed
    for contour in sk.contours:
        contour.reverse()
        rev.addPath(contour)
    cmds = list(so.svg_commands(rev))
    return SVGPath.from_commands(cmds).round_floats(3).d


def transform(d, sx=1, sy=1, tx=0, ty=0):
    p = SVGPath(d=d).arcs_to_cubics().absolute()
    from picosvg.svg_transform import Affine2D

    return p.apply_transform(Affine2D(sx, 0, 0, sy, tx, ty)).round_floats(3).d


def svg_doc(body: str, w: float, h: float, vb=None, bg=None) -> str:
    vb = vb or f"0 0 {_fmt(w)} {_fmt(h)}"
    vx, vy, vw, vh = (float(v) for v in vb.split())
    bgr = f'<rect x="{_fmt(vx)}" y="{_fmt(vy)}" width="{_fmt(vw)}" height="{_fmt(vh)}" fill="{bg}"/>' if bg else ""
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{_fmt(w)}" height="{_fmt(h)}" viewBox="{vb}">'
        f"{bgr}{body}</svg>"
    )


def render(svg_text: str, out_png: str | Path, width: int, height: int | None = None):
    out_png = Path(out_png)
    out_png.parent.mkdir(parents=True, exist_ok=True)
    tmp = out_png.with_suffix(".tmp.svg")
    tmp.write_text(svg_text)
    args = ["rsvg-convert", "-w", str(width)]
    if height:
        args += ["-h", str(height)]
    args += ["-o", str(out_png), str(tmp)]
    subprocess.run(args, check=True)
    tmp.unlink()
    return out_png
