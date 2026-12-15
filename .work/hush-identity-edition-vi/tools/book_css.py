"""CSS for the Edition V book: Edition IV's stylesheet, kept, plus what V adds."""
import re
from pathlib import Path

SRC = Path("/home/claude/seal/src/edition-iv.html")


def edition_iv_css() -> str:
    s = SRC.read_text()
    start = s.index(":root{")
    end = s.index("</style>")
    css = s[start:end]
    # V draws the cut as a hole, so the paint-the-cut helpers go
    for rule in (".mks{fill:none;stroke:var(--cut,var(--paper))}\n", ".mkf{fill:var(--cut,var(--paper))}\n",
                 ".on-leaf{--cut:var(--leaf)}\n", ".on-vellum{--cut:var(--vellum)}\n", ".on-paper{--cut:var(--paper)}\n",
                 ".mkr{fill:none;stroke:var(--brass)}\n"):
        css = css.replace(rule, "")
    css = css.replace("  --cut:#F4F0E7;\n", "")
    css = css.replace("  --seal:#9FC3AB; --brass:#C4A776; --cut:#161411;\n", "  --seal:#9FC3AB; --brass:#C4A776;\n  --kd:none; --kn:inline; --fvcut:#161411;\n")
    css = css.replace(";--seal:#9FC3AB;--brass:#C4A776;--cut:#161411;background:#161411;color:#F2EDE2}",
                      ";--seal:#9FC3AB;--brass:#C4A776;--kd:none;--kn:inline;--fvcut:#161411;background:#161411;color:#F2EDE2}")
    css = css.replace(".state{--cut:var(--ground);background:var(--ground);", ".state{background:var(--ground);")
    css = css.replace(".tc{font-family:var(--mono);font-size:5.6px;fill:var(--cut);letter-spacing:.02em}",
                      ".tc{font-family:var(--mono);font-size:5.6px;fill:var(--leaf);letter-spacing:.02em}")
    return css


V_CSS = r"""
/* ---------- Edition V ---------- */
.kd{display:var(--kd,inline)}
.kn{display:var(--kn,none)}
.fd{fill:var(--seal)}
.fv{fill:var(--fvcut,#F4F0E7)}
.dark-ground{--seal:#9FC3AB;--brass:#C4A776;--kd:none;--kn:inline;--fvcut:#161411}
/* Bodoni Moda by optical size: the book sets itself by the wordmark's rule */
.sec-title,.face-bod .face-big>span,.face-bod .face-big>em{font-variation-settings:"opsz" 24}
.cover h1,.h3,.truth blockquote{font-variation-settings:"opsz" 11}
.toc .t,.part h4,.face h4,.lnote b,.vrule b,.panel h4,.bar-brand,.colophon .note,.sizes-t b{font-variation-settings:"opsz" 6}
.proof{margin:0}
.proof img{display:block;width:auto;max-width:100%;height:auto;border:1px solid var(--rule);border-radius:var(--r);background:#FAF8F3}
.tabx .tt{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0}
.tabx{max-width:230px}
.proof .cap{margin-top:10px}
.sizes{border-top:1px solid var(--ink)}
.sizes-r{display:grid;grid-template-columns:minmax(130px,.5fr) minmax(0,1.5fr);gap:clamp(14px,3vw,36px);align-items:center;padding:16px 0 15px;border-bottom:1px solid var(--rule)}
.sizes-t b{display:block;font-family:var(--display);font-size:21px;font-weight:500;line-height:1.15}
.sizes-t span{display:block;font-family:var(--mono);font-size:10.5px;letter-spacing:.08em;text-transform:uppercase;color:var(--muted);margin-top:5px;line-height:1.5}
.sizes-v{display:flex;align-items:flex-end;gap:22px;flex-wrap:wrap}
.sizes-v figure{margin:0}
.sizes-v figcaption{font-family:var(--mono);font-size:9.5px;letter-spacing:.08em;text-transform:uppercase;color:var(--muted);margin-top:7px}
@media(max-width:700px){.sizes-r{grid-template-columns:1fr}}
.tbl td.mn a,.files a{color:inherit}
.matrix td{white-space:nowrap}
.matrix td.mn{font-size:11.5px}
.matrix td a{display:inline-block;margin-right:12px}
.chg td{vertical-align:top}
.chg td:first-child{white-space:normal;min-width:120px}
.chg td.was{color:var(--muted)}
.chg td.now{color:var(--ink)}
.chg td.mn{white-space:normal}
.badge{width:100%;max-width:480px;height:auto;display:block}
.pixel{image-rendering:pixelated}
.pill[aria-pressed="true"]{border-color:var(--ink)}
.skip{position:absolute;left:-9999px;top:0}
.skip:focus{left:12px;top:12px;z-index:40;background:var(--paper);padding:8px 12px;border:1px solid var(--ink)}
.toc ol{grid-template-columns:repeat(5,minmax(0,1fr))}
@media(max-width:1000px){.toc ol{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media print{
  .cover{min-height:auto;page-break-after:always}
  .sec{page-break-before:always;padding:40px 0}
  .plate,.panel,.proof,figure{break-inside:avoid}
  .pill,.skip{display:none!important}
}
"""


def fonts_css(b64: dict) -> str:
    return (
        "@font-face{font-family:'Bodoni Moda';font-style:normal;font-weight:500;font-display:swap;"
        f"src:url(data:font/woff2;base64,{b64['bodoni']}) format('woff2')}}\n"
        "@font-face{font-family:'Bodoni Moda';font-style:italic;font-weight:400;font-display:swap;"
        f"src:url(data:font/woff2;base64,{b64['bodoni-i']}) format('woff2')}}\n"
        "@font-face{font-family:'Manrope';font-style:normal;font-weight:400 700;font-display:swap;"
        f"src:url(data:font/woff2;base64,{b64['manrope']}) format('woff2')}}\n"
        "@font-face{font-family:'IBM Plex Mono';font-style:normal;font-weight:400;font-display:swap;"
        f"src:url(data:font/woff2;base64,{b64['plex4']}) format('woff2')}}\n"
        "@font-face{font-family:'IBM Plex Mono';font-style:normal;font-weight:500;font-display:swap;"
        f"src:url(data:font/woff2;base64,{b64['plex5']}) format('woff2')}}\n"
    )
