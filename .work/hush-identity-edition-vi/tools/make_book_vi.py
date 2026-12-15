"""Write the Edition VI book: kit/index.html (self-contained, links only its own files)."""
from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(1, "/home/claude/seal/tools")

import blend as BL  # noqa: E402
import build_vi as B  # noqa: E402
import hush as H  # noqa: E402
from book_css import V_CSS, edition_iv_css, fonts_css  # noqa: E402
from geom import bbox, circle, diff, transform, union  # noqa: E402
from letters import shut_parts  # noqa: E402

KIT = B.KIT
WF = Path("/home/claude/seal/work/webfonts")
M = json.loads((KIT / "proofs" / "measure.json").read_text())
C = M["contrast"]


def r(d, nd=2):
    return B.rnd(d, nd)


def vb_s(vb):
    return " ".join(B.f(v, 1) for v in vb)


# ---------------------------------------------------------------- geometry
frame, panel_h, seal_p, KNOB = BL.mark_parts(False)
_, _, seal_r, _ = BL.mark_parts(True)
_h, panel_full, _w = shut_parts(H.MARK, 0.0, seam=H.G)
panel_full = transform(panel_full, ty=H.MARK.A)
BODY = union(frame, panel_h)


def themed(body, sp=None, sr=None, nd=2):
    out = f'<path class="bd" d="{r(body, nd)}"/>'
    if sp:
        out += f'<path class="sk kd" d="{r(sp, nd)}"/><path class="sk kn" d="{r(sr, nd)}"/>'
    return out


def sig_symbol(size):
    parts, box = B.signature_parts(size, False)
    parts_r, _ = B.signature_parts(size, True)
    body = parts[0][1]
    sp = parts[1][1] if len(parts) > 1 else None
    sr = parts_r[1][1] if len(parts_r) > 1 else None
    return f'<symbol id="sg-{size}" viewBox="{vb_s(box)}">{themed(body, sp, sr, 1)}</symbol>', box


def lockup_symbol(sid, fn):
    parts, box = fn(False)
    parts_r, _ = fn(True)
    out = ""
    for (role, d), (_, dr) in zip(parts, parts_r):
        if role == "seal":
            out += f'<path class="sk kd" d="{r(d, 1)}"/><path class="sk kn" d="{r(dr, 1)}"/>'
        else:
            out += f'<path class="bd" d="{r(d, 1)}"/>'
    return f'<symbol id="{sid}" viewBox="{vb_s(box)}">{out}</symbol>', box


SG, SG_BOX = {}, {}
for size in ("small", "medium", "large"):
    SG[size], SG_BOX[size] = sig_symbol(size)
WMP, WM_BOX = B.wordmark_parts("medium")
WMS, WMS_BOX = B.wordmark_parts("small")
ST, ST_BOX = lockup_symbol("st", B.stacked_parts)
TG, TG_BOX = lockup_symbol("tg", B.tagline_parts)
RL, RL_BOX = lockup_symbol("rl", B.relay_parts)


def tile_symbol(sid, px, dark=False):
    svg = B.tile_svg(px, dark)
    inner = svg[svg.index(">") + 1:svg.rindex("</svg>")]
    n = 16 if px <= 16 else 24 if px <= 24 else 32 if px <= 40 else px
    return f'<symbol id="{sid}" viewBox="0 0 {n} {n}">{inner}</symbol>'


SMALL = B.mark_parts("small")[0][1]
DEFS = f"""<svg width="0" height="0" style="position:absolute" aria-hidden="true" focusable="false">
  <defs>
    <symbol id="mk" viewBox="0 0 120 120">{themed(BODY, seal_p, seal_r)}</symbol>
    <symbol id="mk-sm" viewBox="0 0 120 120">{themed(SMALL)}</symbol>
    <symbol id="mk-f" viewBox="0 0 120 120"><path d="{r(frame)}"/></symbol>
    <symbol id="mk-p" viewBox="0 0 120 120"><path d="{r(panel_h)}"/></symbol>
    <symbol id="mk-pn" viewBox="0 0 120 120"><path d="{r(panel_full)}"/></symbol>
    <symbol id="mk-s" viewBox="0 0 120 120"><path d="{r(seal_p)}"/></symbol>
    <symbol id="p16" viewBox="0 0 16 16"><path class="bd" d="{r(H.mark_16(), 3)}"/></symbol>
    <symbol id="p24" viewBox="0 0 24 24"><path class="bd" d="{r(H.mark_24(), 3)}"/></symbol>
    <symbol id="p32" viewBox="0 0 32 32"><path class="bd" d="{r(B.mark_32k(), 3)}"/></symbol>
    {SG['small']}{SG['medium']}{SG['large']}
    <symbol id="wm" viewBox="{vb_s(WM_BOX)}"><path class="bd" d="{r(WMP[0][1], 1)}"/></symbol>
    <symbol id="wm-small" viewBox="{vb_s(WMS_BOX)}"><path class="bd" d="{r(WMS[0][1], 1)}"/></symbol>
    {ST}{TG}{RL}
    {tile_symbol('ticon', 1024)}{tile_symbol('ticon-d', 1024, True)}
    {tile_symbol('t16', 16)}{tile_symbol('t24', 24)}{tile_symbol('t32', 32)}{tile_symbol('t48', 48)}{tile_symbol('t64', 64)}
    {tile_symbol('t16d', 16, True)}{tile_symbol('t32d', 32, True)}{tile_symbol('t48d', 48, True)}
  </defs>
</svg>"""


def b64(name):
    return base64.b64encode((WF / name).read_bytes()).decode()


FONTS = fonts_css({"bodoni": b64("bodoni-500.woff2"), "bodoni-i": b64("bodoni-italic-400.woff2"),
                   "manrope": b64("manrope.woff2"), "plex4": b64("plexmono-400.woff2"), "plex5": b64("plexmono-500.woff2")})

VI_CSS = r"""
/* ---------- Edition VI ---------- */
.bd{fill:var(--bd,var(--ink))}
.sk{fill:var(--sk,var(--seal))}
.cover-sig{width:min(760px,84vw);height:auto;color:var(--ink)}
.cover-main{gap:clamp(18px,3vh,30px)}
.sig-hero{width:100%;max-width:860px;height:auto}
.grid4 .state{min-height:210px}
.knobfig{width:100%;max-width:420px;height:auto;margin:0 auto;display:block}
.mis-f svg{height:84px;width:auto;overflow:visible}
.mis-f svg.wide{height:60px}
.lk-row{display:flex;flex-wrap:wrap;gap:clamp(24px,4vw,56px);align-items:flex-end;justify-content:center;width:100%}
.lk-row figure{margin:0;text-align:center}
.matrix td{font-size:13px}
.matrix td a{margin-right:4px}
.lk-row figcaption{font-family:var(--mono);font-size:9.5px;letter-spacing:.08em;text-transform:uppercase;color:var(--muted);margin-top:10px}
"""

DL = "assets/hush-logo/"


def a(name):
    return f'<a href="{DL}{name}" data-dl="{name}" target="_blank" rel="noopener">{name}</a>'


# ---------------------------------------------------------------- numbers for the text
KX, KY, KR = KNOB
SIG_K = BL.signature_parts(B.spec("large"))[4]


def h_range(lo, hi, box, unit="px"):
    """width range of a lockup for a given height range."""
    k = box[2] / box[3]
    if hi is None:
        return f"{round(lo * k)} {unit} wide and up"
    return f"{round(lo * k)} to {round(hi * k)} {unit} wide"


from book_body_vi import body  # noqa: E402

html = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<link rel="icon" type="image/svg+xml" href="assets/hush-logo/hush-favicon.svg">
<script>try{{var t=localStorage.getItem("hush-identity:theme");if(!t&&window.matchMedia&&matchMedia("(prefers-color-scheme: dark)").matches)t="dark";if(t==="dark"){{document.documentElement.setAttribute("data-theme","dark");document.documentElement.style.colorScheme="dark";}}}}catch(e){{}}</script>
<title>hush: Identity System, Edition VI, The Door</title>
<meta name="claude:search" content="A brand identity book for hush, an encrypted calling app. The mark is a lowercase h whose counter is shut by a door, with a small green seal set into the door as its knob; the signature is the drawn wordmark with that door in its first letter. Brand guidelines on cream paper with a day and night theme: construction, signature, colour, lockups, app and tab icons, voice, proofs and the list of master files.">
<meta name="description" content="The hush identity system, Edition VI: the closed door of the h, with the Seal for its knob. Construction, signature, colour, lockups, icons, proofs and every master file.">
<style>
{FONTS}
{edition_iv_css()}
{V_CSS}
{VI_CSS}
</style>
</head>
<body>
<a class="skip" href="#idea">Skip to the book</a>
{DEFS}
{body(globals())}
</body>
</html>
"""

(KIT / "index.html").write_text(html)
print("index.html", len(html) // 1024, "KB")
