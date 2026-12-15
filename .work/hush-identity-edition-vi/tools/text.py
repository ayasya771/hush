"""Shape text with HarfBuzz and convert it to outline paths with fontTools,
so lockups ship as pure vector geometry with no live text."""
from __future__ import annotations

from functools import lru_cache

import uharfbuzz as hb
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.ttLib import TTFont

FONTS = "/home/claude/hushkit/fonts/ttf"
TEXT = f"{FONTS}/AtkinsonHyperlegibleNext-400.ttf"
TEXT_MED = f"{FONTS}/AtkinsonHyperlegibleNext-500.ttf"
TEXT_SEMI = f"{FONTS}/AtkinsonHyperlegibleNext-600.ttf"
DATA = f"{FONTS}/InconsolataHush-600.ttf"
DATA_MED = f"{FONTS}/InconsolataHush-500.ttf"
DATA_BOLD = f"{FONTS}/InconsolataHush-700.ttf"


@lru_cache(maxsize=None)
def _load(path):
    tt = TTFont(path)
    blob = hb.Blob.from_file_path(path)
    face = hb.Face(blob)
    font = hb.Font(face)
    upm = tt["head"].unitsPerEm
    font.scale = (upm, upm)
    return tt, font, upm


def metrics(path):
    tt, _, upm = _load(path)
    os2 = tt["OS/2"]
    return {"upm": upm, "xh": os2.sxHeight / upm, "cap": os2.sCapHeight / upm, "asc": tt["hhea"].ascent / upm, "desc": tt["hhea"].descent / upm}


def text_path(path, text, size, x=0.0, y=0.0, tracking=0.0):
    """Outline `text` at font size `size` with its baseline at y. tracking is
    extra space after each glyph, in em. Returns (svg path d, advance width)."""
    tt, font, upm = _load(path)
    buf = hb.Buffer()
    buf.add_str(text)
    buf.guess_segment_properties()
    hb.shape(font, buf, {"kern": True, "liga": False})
    gs = tt.getGlyphSet()
    order = tt.getGlyphOrder()
    pen = SVGPathPen(gs)
    s = size / upm
    cx = 0.0
    n = len(buf.glyph_infos)
    for i, (info, pos) in enumerate(zip(buf.glyph_infos, buf.glyph_positions)):
        name = order[info.codepoint]
        gx = x + (cx + pos.x_offset) * s
        gy = y - pos.y_offset * s
        tp = TransformPen(pen, (s, 0, 0, -s, gx, gy))
        gs[name].draw(tp)
        cx += pos.x_advance
        if i < n - 1:
            cx += tracking * upm
    return pen.getCommands(), cx * s
