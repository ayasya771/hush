"""The text and figures of Edition VI. body(g) receives make_book_vi's globals."""
from colour import cr

SCRIPT = r"""
<script>
(function(){
  var KEY="hush-identity:theme";
  var root=document.documentElement;
  function apply(t){
    root.setAttribute("data-theme",t);
    root.style.colorScheme=t;
    document.querySelectorAll("[data-tt]").forEach(function(el){ el.textContent = t==="dark" ? "Day" : "Night"; });
    document.querySelectorAll("[data-theme-toggle]").forEach(function(b){ b.setAttribute("aria-pressed", t==="dark" ? "true" : "false"); });
  }
  var saved=null;
  try{ saved=localStorage.getItem(KEY); }catch(e){}
  var sys = window.matchMedia && matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  var host = root.getAttribute("data-theme");
  apply(saved==="dark"||saved==="light" ? saved : (host==="dark"||host==="light" ? host : sys));
  document.querySelectorAll("[data-theme-toggle]").forEach(function(b){
    b.addEventListener("click",function(){
      var t = root.getAttribute("data-theme")==="dark" ? "light" : "dark";
      try{ localStorage.setItem(KEY,t); }catch(e){}
      apply(t);
    });
  });
  /* Files in the matrix: saved through the viewer's downloads capability when the
     host offers it; otherwise the link opens the SVG in a new tab. */
  try{
    if(window.claude && typeof window.claude.use==="function"){
      window.claude.use("downloads").then(function(dl){
        if(!dl) return;
        document.querySelectorAll("a[data-dl]").forEach(function(a){
          a.addEventListener("click",function(ev){
            ev.preventDefault();
            fetch(a.getAttribute("href")).then(function(r){ if(!r.ok) throw {code:"fetch"}; return r.blob(); })
              .then(function(b){ return dl.save({filename:a.getAttribute("data-dl"), data:b}); })
              .catch(function(e){
                var c = e && e.code;
                if(c==="declined"||c==="rate_limited") return;
                window.open(a.href,"_blank","noopener");
              });
          });
        });
      }).catch(function(){});
    }
  }catch(e){}
  var bar=document.getElementById("bar"), cover=document.getElementById("top");
  function onScroll(){ if(bar && cover) bar.classList.toggle("show", window.scrollY > cover.offsetHeight*0.72); }
  onScroll();
  window.addEventListener("scroll", onScroll, {passive:true});
  var links=[].slice.call(document.querySelectorAll(".bar-nav a[data-spy]"));
  var secs=links.map(function(a){ return document.getElementById(a.getAttribute("data-spy")); });
  if("IntersectionObserver" in window && secs.length){
    var io=new IntersectionObserver(function(entries){
      entries.forEach(function(en){
        if(en.isIntersecting && en.target.id){
          links.forEach(function(a){
            var on = a.getAttribute("data-spy")===en.target.id;
            a.classList.toggle("on", on);
            if(on) a.setAttribute("aria-current","true"); else a.removeAttribute("aria-current");
          });
        }
      });
    },{rootMargin:"-40% 0px -55% 0px", threshold:0});
    secs.forEach(function(s){ if(s) io.observe(s); });
  }
})();
</script>
"""

LIGHT = "--ground:#F4F0E7;--bd:#1A1713;--sk:#1E4A3A;--kd:inline;--kn:none;color:#1A1713;--muted:#675E50;border-color:#D8D0BF"
DARK = "--ground:#161411;--bd:#F2EDE2;--sk:#9FC3AB;--kd:none;--kn:inline;color:#F2EDE2;--muted:#A79C8B;border-color:#2E2923"
WHITE = "--ground:#FFFFFF;--bd:#000000;--sk:#000000;--kd:inline;--kn:none;color:#111111;--muted:#5A5A5A;border-color:#D8D0BF"
ONSEAL = "--ground:#1E4A3A;--bd:#F4F0E7;--sk:#F4F0E7;--kd:none;--kn:inline;color:#F4F0E7;--muted:#C9D8CD;border-color:#1E4A3A"
VEL = "--ground:#EFEADF;--bd:#1A1713;--sk:#1E4A3A;--kd:inline;--kn:none;border-color:#D8D0BF"


def body(g):
    a = g["a"]
    C = g["C"]
    vb_s = g["vb_s"]
    SGB = g["SG_BOX"]
    KX, KY, KR = round(g["KX"], 2), round(g["KY"], 2), g["KR"]
    SK = g["SIG_K"]
    h_range = g["h_range"]
    B = g["B"]
    st, tg, rl = g["ST_BOX"], g["TG_BOX"], g["RL_BOX"]
    green_on_ink = cr("#1E4A3A", "#1A1713")
    ring = KR / 3
    hole = KR + ring

    def sig(size, h, label=None):
        box = SGB[size]
        w = h * box[2] / box[3]
        lab = label or f"Signature, {size}, {h} pixels tall"
        return f'<svg viewBox="{vb_s(box)}" width="{w:.0f}" height="{h}" role="img" aria-label="{lab}"><use href="#sg-{size}"/></svg>'

    # the files matrix
    L = g["B"].LOGO
    names = sorted(p.name for p in L.glob("*.svg"))

    def row(title, base, ways=("", "-reverse", "-on-seal", "-mono")):
        cells = []
        for w in ways:
            n = f"{base}{w}.svg"
            cells.append(f"<td>{a(n)}</td>" if n in names else "<td></td>")
        return f"<tr><td>{title}</td>{''.join(cells)}</tr>"

    matrix = "\n".join([
        '<tr class="grp"><td colspan="5">A · The mark</td></tr>',
        row("Mark, 96 px up", "hush-mark"),
        row("Mark, 40–96 px", "hush-mark-small"),
        f'<tr><td>Mark, 32 px drawing</td><td>{a("hush-mark-32.svg")}</td><td></td><td></td><td></td></tr>',
        f'<tr><td>Mark, 24 px drawing</td><td>{a("hush-mark-24.svg")}</td><td></td><td></td><td></td></tr>',
        f'<tr><td>Mark, 16 px drawing</td><td>{a("hush-mark-16.svg")}</td><td></td><td></td><td></td></tr>',
        '<tr class="grp"><td colspan="5">B · The signature and the wordmark</td></tr>',
        row("Signature, 40–96 px", "hush-signature"),
        row("Signature, 96 px up", "hush-signature-large"),
        row("Signature, 22–40 px", "hush-signature-small"),
        row("Wordmark, plain", "hush-wordmark"),
        row("Wordmark, below 22 px", "hush-wordmark-small"),
        '<tr class="grp"><td colspan="5">C · Lockups</td></tr>',
        row("Stacked", "hush-lockup-stacked"),
        row("Tagline", "hush-lockup-tagline"),
        row("Relay", "hush-relay"),
        f'<tr><td>Relay mark</td><td>{a("hush-relay-mark.svg")}</td><td></td><td></td><td></td></tr>',
        '<tr class="grp"><td colspan="5">D · Icons and system colours</td></tr>',
        f'<tr><td>App tile, 1024</td><td>{a("hush-app-icon.svg")}</td><td>{a("hush-app-icon-dark.svg")}</td><td></td><td></td></tr>',
        f'<tr><td>Tab icon</td><td>{a("hush-favicon.svg")}</td><td></td><td></td><td></td></tr>',
        f'<tr><td>currentColor</td><td>{a("hush-mark-currentcolor.svg")}</td><td>{a("hush-signature-currentcolor.svg")}</td><td></td><td></td></tr>',
    ])
    n_masters = len(names)

    return f"""
<!-- ============ COVER ============ -->
<header class="cover" id="top">
  <div class="cover-top">
    <span class="cl">hush · identity system</span>
    <span class="cr">edition VI · mmxxvi</span>
  </div>
  <div class="cover-main">
    <span class="cover-kick">The door</span>
    <svg class="cover-sig" viewBox="{vb_s(SGB['large'])}" role="img" aria-label="hush"><use href="#sg-large"/></svg>
    <h1>A closed door, <em>with the Seal for its knob.</em></h1>
    <p class="cover-sub">Identity system for hush: private, end-to-end encrypted calls. Edition VI joins two drawings. The h of the name keeps the closed door of The unheard, and the Seal of Edition V sits in that door as its knob. A call can be seen to happen; what is said in it stays in the room.</p>
    <button class="pill" type="button" data-theme-toggle aria-pressed="false"><span data-tt>Night</span></button>
  </div>
  <div class="cover-meta">
    <div><span class="cm-k">For</span><span class="cm-v">hush · Windows &amp; Android · v1.0.0 · wire protocol v3</span></div>
    <div><span class="cm-k">Edition</span><span class="cm-v">VI · The door, with the Seal for its knob · December 2026</span></div>
    <div><span class="cm-k">By</span><span class="cm-v">Ayasya Kumar Batta · github.com/ayasya771/hush</span></div>
  </div>
</header>

<!-- ============ BAR ============ -->
<div class="bar" id="bar">
  <a class="bar-brand" href="#top" aria-label="hush, back to the cover">
    <svg viewBox="{vb_s(SGB['small'])}" style="height:17px;width:auto" aria-hidden="true"><use href="#sg-small"/></svg><i>The Door · VI</i>
  </a>
  <nav class="bar-nav" aria-label="Chapters">
    <a href="#idea" data-spy="idea">Idea</a>
    <a href="#mark" data-spy="mark">Mark</a>
    <a href="#signature" data-spy="signature">Signature</a>
    <a href="#colour" data-spy="colour">Colour</a>
    <a href="#lockups" data-spy="lockups">Lockups</a>
    <a href="#world" data-spy="world">In the world</a>
    <a href="#voice" data-spy="voice">Voice</a>
    <a href="#proof" data-spy="proof">Proof</a>
    <a href="#masters" data-spy="masters">Files</a>
    <a href="#changes" data-spy="changes">Changes</a>
  </nav>
  <button class="pill" type="button" data-theme-toggle aria-pressed="false"><span data-tt>Night</span></button>
</div>

<!-- ============ CONTENTS ============ -->
<nav class="toc" aria-label="Contents">
  <div class="wrap">
    <ol>
      <li><a href="#idea"><span class="n">01</span><span class="t">The idea</span></a></li>
      <li><a href="#mark"><span class="n">02</span><span class="t">The mark</span></a></li>
      <li><a href="#signature"><span class="n">03</span><span class="t">Signature &amp; type</span></a></li>
      <li><a href="#colour"><span class="n">04</span><span class="t">Colour</span></a></li>
      <li><a href="#lockups"><span class="n">05</span><span class="t">Lockups</span></a></li>
      <li><a href="#world"><span class="n">06</span><span class="t">In the world</span></a></li>
      <li><a href="#voice"><span class="n">07</span><span class="t">Voice</span></a></li>
      <li><a href="#proof"><span class="n">08</span><span class="t">Proof</span></a></li>
      <li><a href="#masters"><span class="n">09</span><span class="t">Masters &amp; files</span></a></li>
      <li><a href="#changes"><span class="n">10</span><span class="t">What changed</span></a></li>
    </ol>
  </div>
</nav>

<main>

<!-- ============ 01 THE IDEA ============ -->
<section class="sec" id="idea">
  <div class="wrap">
    <header class="sec-head">
      <div>
        <p class="kick">01 · The idea</p>
        <h2 class="sec-title">A door,<br><em>and its knob.</em></h2>
      </div>
      <p class="lede">hush is a private room that opens with a six-character code: the people you let in, one sealed call, nothing kept afterward. The mark says it with a door. The h of the name is shut, and the Seal is the knob on its door.</p>
    </header>

    <div class="two">
      <div class="prose">
        <p class="big">The mark is the h of the name with its counter shut by a fitted door. The knob on that door is the Seal.</p>
        <p>The h is the name's own letter, drawn heavy and lowercase. The panel in its counter is a door seen from outside. It stands on the baseline and sits one unit clear of the letter on three sides, and that even seam says the room exists and is closed. It never says what is inside.</p>
        <p>The knob is the Seal of Edition V: a green disc with the call's voice line cut through it, whose highest crest is itself a closed door. It sits where a hand meets a door, low and to the latch side, in a ring that is the Seal's own clear space. Small, it is a dot. Large, it is the whole Seal: a door within the door.</p>
        <p>The seam, the ring and the cut in the Seal are holes, not paint. Whatever the mark sits on shows through all three, on paper, kraft, foil or glass.</p>
        <p>The drawing shows no host and no middle. When a relay passes a call between two networks it carries only the sealed version and cannot open it. The door shows that a call is happening. It does not show the call.</p>
      </div>
      <div>
        <div class="truth">
          <span class="lab">Brand truth</span>
          <blockquote>The conversation is sealed before it leaves the room. The content is unheard; the fact of the call is not hidden.</blockquote>
        </div>
        <dl class="glance">
          <div><dt>Mark</dt><dd>120 × 120, eight units of 15</dd></div>
          <div><dt>Door</dt><dd>30 × 57.2, seam 15</dd></div>
          <div><dt>Knob</dt><dd>the Seal, r {KR:g}, ring {ring:g}</dd></div>
          <div><dt>Knob centre</dt><dd>10 from the latch edge, 25 up</dd></div>
          <div><dt>Colour</dt><dd>ink, and green on the knob</dd></div>
          <div><dt>Padlocks</dt><dd>0</dd></div>
        </dl>
      </div>
    </div>

    <h3 class="h3"><span>Reading the mark</span>What the door carries</h3>
    <div class="parts">
      <div class="part"><span class="pn">01</span><h4>The h<span>the name's own letter · stem 30 · shoulder 97.5</span></h4><p>The room belongs to the name. The mark and the first letter of the signature are the same drawing.</p></div>
      <div class="part"><span class="pn">02</span><h4>The door<span>a fitted panel · 30 × 57.2 · on the baseline</span></h4><p>A door seen from outside, shut. It is the room's only feature, and it is closed by construction.</p></div>
      <div class="part"><span class="pn">03</span><h4>The seam<span>one unit · 15 · even on three sides</span></h4><p>Shows that the room exists and that it is closed. Never what is inside.</p></div>
      <div class="part"><span class="pn">04</span><h4>The knob<span>the Seal · r {KR:g} · ring {ring:g}</span></h4><p>The call itself, at the point where a hand meets the door. The people you let in come through with the code.</p></div>
      <div class="part"><span class="pn">05</span><h4>Inside the knob<span>the voice line and its own door</span></h4><p>At large sizes the knob shows the Seal whole: the voice rising into a door that is also shut.</p></div>
      <div class="part"><span class="pn">06</span><h4>One green<span>seal by day · sage by night</span></h4><p>The knob is the only colour in the mark. Everything else is one ink.</p></div>
    </div>

    <h3 class="h3"><span>By omission</span>What it declines to draw</h3>
    <div class="declines">
      <div class="decl"><span class="x">✕</span><div><b>A padlock</b><span class="d">The most worn picture in security. The door is shut because the room is sealed, not because something is bolted to it.</span></div></div>
      <div class="decl"><span class="x">✕</span><div><b>An eye, or a peephole</b><span class="d">Surveillance is not the threat model. The knob sits low and to the latch side so it never reads as a spy hole.</span></div></div>
      <div class="decl"><span class="x">✕</span><div><b>A keyhole, a key</b><span class="d">The door has none. The code is a short secret passed by hand and used for one call.</span></div></div>
      <div class="decl"><span class="x">✕</span><div><b>An open door</b><span class="d">hush never shows the door ajar, lit from behind or with someone in it.</span></div></div>
      <div class="decl"><span class="x">✕</span><div><b>A shield</b><span class="d">Nothing is defended in the open. The call never stands in the open.</span></div></div>
      <div class="decl"><span class="x">✕</span><div><b>A bare waveform</b><span class="d">The voice appears once, inside the knob, inside the door. A wave on its own is a broadcast.</span></div></div>
      <div class="decl"><span class="x">✕</span><div><b>A crossed-out anything</b><span class="d">The mark is not a prohibition. It is a place where speech is already safe.</span></div></div>
      <div class="decl"><span class="x">✕</span><div><b>Gaps, glitches, dashed edges</b><span class="d">Nothing is missing from a sealed room. No breaks, no static, no bit-rot.</span></div></div>
    </div>
  </div>
</section>

<!-- ============ 02 THE MARK ============ -->
<section class="sec" id="mark">
  <div class="wrap">
    <header class="sec-head">
      <div>
        <p class="kick">02 · The mark</p>
        <h2 class="sec-title">One letter, one door,<br><em>one knob.</em></h2>
      </div>
      <p class="lede">The mark is drawn on a square of eight units of 15. The h and its door are The unheard's, unchanged. The knob is the Seal, placed by rule, so it lands in the same place on every door the system draws.</p>
    </header>

    <div class="two">
      <figure class="fig">
        <div class="plate">
          <svg class="cs" viewBox="-14 -24 158 180" role="img" aria-label="Construction of the mark on a 120 unit square of eight units: stem 30, seam 15, door 30 wide and 57.2 tall, the knob centred 10 units in from the latch edge and 25 above the baseline.">
            <defs><pattern id="cg" width="15" height="15" patternUnits="userSpaceOnUse"><path d="M15 0H0V15" fill="none" stroke="var(--rule)" stroke-width=".45"/></pattern></defs>
            <rect width="120" height="120" fill="url(#cg)"/>
            <rect width="120" height="120" fill="none" stroke="var(--rule)" stroke-width=".6"/>
            <use href="#mk" width="120" height="120"/>
            <path d="M{KX:g} 64V120M46 {KY:g}H74" fill="none" stroke="var(--leaf)" stroke-width=".5" stroke-dasharray="1.4 1.2"/>
            <path d="M{KX:g} 110V114M75 110V114M{KX:g} 112H75" fill="none" stroke="var(--leaf)" stroke-width=".5"/>
            <text x="{(KX + 75) / 2:g}" y="108.6" text-anchor="middle" class="tc">10</text>
            <text x="{KX - 2.4:g}" y="{(KY + 120) / 2 + 2:g}" text-anchor="end" class="tc">25</text>
            <g fill="none" stroke="var(--ink-2)" stroke-width=".6">
              <path d="M0 -14V-4M120 -14V-4M0 -9H120"/>
              <path d="M0 126V136M30 126V136M45 126V136M75 126V136M90 126V136M120 126V136M0 131H120"/>
              <path d="M126 62.79H136M126 120H136M131 62.79V120"/>
            </g>
            <text x="60" y="-11.5" text-anchor="middle" class="t">120 · eight units of 15</text>
            <text x="15" y="143" text-anchor="middle" class="t">30</text>
            <text x="37.5" y="143" text-anchor="middle" class="t">15</text>
            <text x="60" y="143" text-anchor="middle" class="t">30</text>
            <text x="82.5" y="143" text-anchor="middle" class="t">15</text>
            <text x="105" y="143" text-anchor="middle" class="t">30</text>
            <text x="140" y="93" text-anchor="middle" class="t" transform="rotate(90 140 93)">57.2</text>
          </svg>
        </div>
        <figcaption class="cap"><b>Fig. 01</b> The mark on its eight-unit square. Stem, seam, door, seam, leg: 30, 15, 30, 15, 30. The knob's centre lies 10 in from the latch edge and 25 above the threshold. Grid at 15 units.</figcaption>
      </figure>

      <div>
        <div class="prose">
          <p class="big">The h is the room. The panel is the door. The Seal is the knob. The seam is the only line between them.</p>
          <p><strong>The letter and the door.</strong> The h is eight units tall and eight wide: a stem of two units, a counter of four, a leg of two. Its shoulder is a superellipse quarter drawn with the oval pen of The unheard, and its x-height is six and a half units. The door fills the counter one unit clear of the stem, the arch and the leg, and stands on the baseline: 30 wide, 57.2 tall.</p>
          <p><strong>The knob, by rule.</strong> Its radius is 0.175 of the door's width. Its centre lies one third of the door's width in from the latch edge and 0.437 of the door's height above the threshold, where a hand meets a door. The ring around it is a third of its radius: the Seal's own clear space, cut through the door. On the mark that gives r {KR:g}, ring {ring:g}, centre ({KX:g}, {KY:g}). The same rule places the knob in the signature.</p>
          <p><strong>The Seal inside.</strong> The knob is the Edition V master, unchanged: a disc with one unbroken line, whose highest crest is a shut door, and a dot at each end. Where the disc is darker than its ground the cut is 6.4; where it is lighter, as by night or on seal green, the cut opens to 6.8 so the two read as one weight.</p>
        </div>
        <dl class="spec mt-s">
          <div><dt>Square</dt><dd><b>120 × 120</b>, eight units of 15; baseline at 120</dd></div>
          <div><dt>Letter</dt><dd>stem <b>30</b>, counter 60, leg 30; shoulder 97.5, ascender 120</dd></div>
          <div><dt>Door</dt><dd><b>30 × 57.2</b>, on the baseline, top 15 below the arch</dd></div>
          <div><dt>Seam</dt><dd><b>15</b>, one unit, on both sides and over the top</dd></div>
          <div><dt>Knob</dt><dd>r <b>{KR:g}</b> (0.175 × door width), centre ({KX:g}, {KY:g})</dd></div>
          <div><dt>Ring</dt><dd>r ÷ 3 = <b>{ring:g}</b>; the hole is r {hole:g}</dd></div>
          <div><dt>Seal</dt><dd>Edition V master: disc, voice, door, two dots; cut 6.4, or 6.8 on a light disc</dd></div>
          <div><dt>Colour</dt><dd>the letter and the door in one ink; the knob in seal green, or sage by night</dd></div>
        </dl>
      </div>
    </div>

    <h3 class="h3"><span>Four grounds</span>One mark, one green</h3>
    <div class="grid4">
      <figure class="state" style="{LIGHT};margin:0">
        <svg class="mark" viewBox="0 0 120 120" role="img" aria-label="Primary: ink letter and door on paper, the knob in seal green"><use href="#mk" width="120" height="120"/></svg>
        <figcaption class="state-l"><b>Primary</b><span>ink on paper · green knob</span></figcaption>
      </figure>
      <figure class="state" style="{DARK};margin:0">
        <svg class="mark" viewBox="0 0 120 120" role="img" aria-label="Reverse: plight letter and door on obsidian, the knob in sage"><use href="#mk" width="120" height="120"/></svg>
        <figcaption class="state-l"><b>Reverse</b><span>plight on obsidian · sage knob</span></figcaption>
      </figure>
      <figure class="state" style="{ONSEAL};margin:0">
        <svg class="mark" viewBox="0 0 120 120" role="img" aria-label="On seal green: paper letter and door, the knob a paper Seal whose cut shows the green"><use href="#mk" width="120" height="120"/></svg>
        <figcaption class="state-l"><b>On seal green</b><span>paper · the cut shows green</span></figcaption>
      </figure>
      <figure class="state" style="{WHITE};margin:0">
        <svg class="mark" viewBox="0 0 120 120" role="img" aria-label="One ink: black on white, every light area a hole"><use href="#mk" width="120" height="120"/></svg>
        <figcaption class="state-l"><b>One ink</b><span>every light area is the paper</span></figcaption>
      </figure>
    </div>
    <p class="cap mt-s"><b>Fig. 02</b> The four grounds. The letter and the door are one ink; green belongs to the knob alone. The seam, the ring and the cut in the Seal show the ground through.</p>

    <div class="two even mt">
      <figure class="fig">
        <div class="plate">
          <svg class="knobfig" viewBox="{KX - 12:g} {KY - 12:g} 24 24" role="img" aria-label="The knob enlarged: the ring cut through the door and the Seal inside it."><use href="#mk" width="120" height="120"/></svg>
        </div>
        <figcaption class="cap"><b>Fig. 03</b> The knob, enlarged from the master: the door, the ring of {ring:g} cut through it, and the Seal of radius {KR:g} with its own voice and door.</figcaption>
      </figure>
      <div>
        <div class="prose">
          <p><strong>Clear space.</strong> Keep one stem, 30 units or a quarter of the mark, empty on every side. Nothing is set in it and no rule touches it.</p>
          <p><strong>Never a second ring.</strong> The mark is not enclosed in a circle, a shield or a keyline. The only frame in the system is the relay's slot, where it means something.</p>
        </div>
        <div class="mins mt-s">
          <div class="min"><span class="mv">96 px</span><div><b>The primary drawing from here up</b><span class="ms">The Seal is drawn in the knob. From about 300 px its voice line can be read.</span></div></div>
          <div class="min"><span class="mv">40–96 px</span><div><b>The small drawing</b><span class="ms">The knob is its ring alone, a plain round hole, which stays a clear dot.</span></div></div>
          <div class="min"><span class="mv">32 px</span><div><b>The 32-pixel drawing</b><span class="ms">A two-pixel knob, one pixel in from the latch side.</span></div></div>
          <div class="min"><span class="mv">16–24 px</span><div><b>The pixel drawings</b><span class="ms">The door stays; the knob goes, because it would be under a pixel.</span></div></div>
          <div class="min"><span class="mv">print</span><div><b>By the knob's line</b><span class="ms">The primary from 40 mm, the small drawing from 10 to 40 mm, the 24-pixel drawing in one ink below 10 mm.</span></div></div>
        </div>
      </div>
    </div>

    <h3 class="h3"><span>Small sizes</span>Redrawn, not shrunk</h3>
    <div class="plate" style="flex-direction:column;gap:30px">
      <div class="size-row" style="width:100%">
        <figure><svg viewBox="0 0 120 120" width="192" height="192" role="img" aria-label="Primary mark at 192 pixels"><use href="#mk" width="120" height="120"/></svg><figcaption>192 · primary</figcaption></figure>
        <figure><svg viewBox="0 0 120 120" width="128" height="128" role="img" aria-label="Primary mark at 128 pixels"><use href="#mk" width="120" height="120"/></svg><figcaption>128</figcaption></figure>
        <figure><svg viewBox="0 0 120 120" width="96" height="96" role="img" aria-label="Primary mark at 96 pixels"><use href="#mk" width="120" height="120"/></svg><figcaption>96</figcaption></figure>
        <figure><svg viewBox="0 0 120 120" width="64" height="64" role="img" aria-label="Small mark at 64 pixels"><use href="#mk-sm" width="120" height="120"/></svg><figcaption>64 · small</figcaption></figure>
        <figure><svg viewBox="0 0 120 120" width="48" height="48" role="img" aria-label="Small mark at 48 pixels"><use href="#mk-sm" width="120" height="120"/></svg><figcaption>48</figcaption></figure>
        <figure><svg viewBox="0 0 32 32" width="32" height="32" role="img" aria-label="32-pixel drawing"><use href="#p32" width="32" height="32"/></svg><figcaption>32 · pixel</figcaption></figure>
        <figure><svg viewBox="0 0 24 24" width="24" height="24" role="img" aria-label="24-pixel drawing"><use href="#p24" width="24" height="24"/></svg><figcaption>24</figcaption></figure>
        <figure><svg viewBox="0 0 16 16" width="16" height="16" role="img" aria-label="16-pixel drawing"><use href="#p16" width="16" height="16"/></svg><figcaption>16</figcaption></figure>
      </div>
    </div>
    <p class="cap mt-s"><b>Fig. 04</b> True pixels: the primary from 192 down to 96, the small drawing at 64 and 48, and the pixel drawings at 32, 24 and 16. Chapter 08 shows the knob at size and the icons enlarged.</p>

    <h3 class="h3"><span>Not this</span>Nine ways to break the door</h3>
    <div class="grid3">
      <figure class="fig mis"><div class="mis-f" style="{VEL}"><svg viewBox="0 0 120 120" style="transform:rotate(12deg)" aria-hidden="true"><use href="#mk" width="120" height="120"/></svg></div><figcaption class="cap"><b>Turned</b>: the door stands on the baseline. One angle only.</figcaption></figure>
      <figure class="fig mis"><div class="mis-f" style="{VEL}"><svg viewBox="0 0 120 120" style="transform:scaleX(1.35)" aria-hidden="true"><use href="#mk" width="120" height="120"/></svg></div><figcaption class="cap"><b>Stretched</b>: the square is a square and the knob is round.</figcaption></figure>
      <figure class="fig mis"><div class="mis-f" style="{VEL}"><svg viewBox="0 0 120 120" aria-hidden="true"><use href="#mk-f" width="120" height="120" fill="#1A1713"/><use href="#mk-p" width="120" height="120" fill="#1E4A3A"/><use href="#mk-s" width="120" height="120" fill="#1E4A3A"/></svg></div><figcaption class="cap"><b>Green door</b>: green belongs to the knob alone. The door stays ink.</figcaption></figure>
      <figure class="fig mis"><div class="mis-f" style="{VEL}"><svg viewBox="0 0 120 120" aria-hidden="true"><use href="#mk-f" width="120" height="120" fill="#1A1713"/><use href="#mk-pn" width="120" height="120" fill="#1A1713"/><circle cx="60" cy="76" r="{hole:g}" fill="#EFEADF"/><use href="#mk-s" width="120" height="120" fill="#1E4A3A" transform="translate({60 - KX:g} {76 - KY:g})"/></svg></div><figcaption class="cap"><b>Peephole</b>: centred and high, the knob reads as a spy hole. It stays low, on the latch side.</figcaption></figure>
      <figure class="fig mis"><div class="mis-f" style="{VEL}"><svg viewBox="0 0 120 120" aria-hidden="true"><use href="#mk-f" width="120" height="120" fill="#1A1713"/><use href="#mk-pn" width="120" height="120" fill="#1A1713"/><circle cx="60" cy="92" r="{2 * hole:g}" fill="#EFEADF"/><use href="#mk-s" width="120" height="120" fill="#1E4A3A" transform="translate(60 92) scale(2) translate({-KX:g} {-KY:g})"/></svg></div><figcaption class="cap"><b>Porthole</b>: enlarged, the knob turns the door into a window.</figcaption></figure>
      <figure class="fig mis"><div class="mis-f" style="{VEL}"><svg viewBox="0 0 120 120" aria-hidden="true"><use href="#mk-f" width="120" height="120" fill="#1A1713"/><use href="#mk-pn" width="120" height="120" fill="#1A1713"/><use href="#mk-s" width="120" height="120" fill="#1E4A3A"/></svg></div><figcaption class="cap"><b>No ring</b>: green on the ink door measures {green_on_ink:.2f} : 1 and disappears. The ring is the Seal's clear space.</figcaption></figure>
      <figure class="fig mis"><div class="mis-f" style="{VEL}"><svg viewBox="0 0 120 120" aria-hidden="true"><use href="#mk-f" width="120" height="120" fill="#1A1713"/><circle cx="{KX:g}" cy="{KY:g}" r="{KR:g}" fill="#1E4A3A"/></svg></div><figcaption class="cap"><b>Opened</b>: without its door the h is open and the knob holds nothing. The door is always shut.</figcaption></figure>
      <figure class="fig mis"><div class="mis-f" style="{VEL}"><svg class="wide" viewBox="0 0 700 128" aria-hidden="true"><use href="#mk" x="0" y="8" width="120" height="120"/><use href="#sg-medium" x="150" y="0" width="{128 * SGB['medium'][2] / SGB['medium'][3]:.0f}" height="128"/></svg></div><figcaption class="cap"><b>Doubled</b>: one door per lockup. The mark never stands beside the signature.</figcaption></figure>
      <figure class="fig mis"><div class="mis-f" style="{VEL}"><svg viewBox="0 0 120 120" aria-hidden="true"><g opacity=".2" transform="translate(6 7)"><use href="#mk" width="120" height="120"/></g><use href="#mk" width="120" height="120"/></svg></div><figcaption class="cap"><b>Shadowed</b>: flat, always. No glow, no bevel, no depth.</figcaption></figure>
    </div>
    <p class="cap mt-s"><b>Fig. 05</b> Nine ways to break the door. In each case the drawing stops being the mark.</p>
  </div>
</section>

<!-- ============ 03 SIGNATURE & TYPE ============ -->
<section class="sec" id="signature">
  <div class="wrap">
    <header class="sec-head">
      <div>
        <p class="kick">03 · Signature &amp; type</p>
        <h2 class="sec-title">The name,<br><em>with its door.</em></h2>
      </div>
      <p class="lede">The signature is the drawn wordmark of The unheard with its first h shut and the knob in its door. The mark and the name are one line, so the door appears once.</p>
    </header>

    <figure class="fig">
      <div class="plate" style="padding:clamp(28px,5vw,64px)">
        <svg class="sig-hero" viewBox="{vb_s(SGB['large'])}" role="img" aria-label="The large signature"><use href="#sg-large"/></svg>
      </div>
      <figcaption class="cap"><b>Fig. 06</b> The large signature. x-height 100, ascender 126, stem 20. The knob follows the mark's rule: r {SK[2]:g} on a door 40 wide, centre ({SK[0]:.1f}, {SK[1]:.1f}).</figcaption>
    </figure>

    <div class="two mt-s">
      <div class="prose">
        <p><strong>Drawn, not set.</strong> The letters are drawn with the same oval pen and the same shoulder as the mark, lighter: the stem is a fifth of the x-height, ascenders are short at 1.26 x-heights, and every terminal is cut level. No font draws the shut h, so the name is never typeset; it is always one of these files.</p>
        <p><strong>One door per lockup.</strong> The signature sets the mark as the word's first letter. Where the signature appears, the mark does not appear beside it, and the plain wordmark, without a door, is used in running text and below 22 px.</p>
      </div>
      <div class="prose">
        <p><strong>Three sizes, by height.</strong> Tracking opens as the size drops, and the knob simplifies before it blurs: below 40 px tall it is its ring alone, a clear dot; from 40 px the Seal is drawn in it.</p>
        <p><strong>Where it lives.</strong> The lobby header, the installer, the README and the site header take the signature. App icons, avatars and favicons take the mark.</p>
      </div>
    </div>

    <div class="sizes mt">
      <div class="sizes-r"><div class="sizes-t"><b>Small</b><span>22 to 40 px tall · tracking 0.10 x-height · the knob a hole</span></div><div class="sizes-v"><figure>{sig('small', 28)}<figcaption>28 px</figcaption></figure></div></div>
      <div class="sizes-r"><div class="sizes-t"><b>Medium</b><span>40 to 96 px tall · tracking 0.07 · the Seal in the knob</span></div><div class="sizes-v"><figure>{sig('medium', 56)}<figcaption>56 px</figcaption></figure></div></div>
      <div class="sizes-r"><div class="sizes-t"><b>Large</b><span>96 px tall and up · tracking 0.055</span></div><div class="sizes-v"><figure>{sig('large', 112)}<figcaption>112 px</figcaption></figure></div></div>
      <div class="sizes-r"><div class="sizes-t"><b>Plain wordmark</b><span>below 22 px and in running text · no door</span></div><div class="sizes-v"><figure><svg viewBox="{vb_s(g['WMS_BOX'])}" width="{18 * g['WMS_BOX'][2] / g['WMS_BOX'][3]:.0f}" height="18" role="img" aria-label="Plain wordmark at 18 pixels"><use href="#wm-small"/></svg><figcaption>18 px</figcaption></figure></div></div>
    </div>
    <p class="cap mt-s"><b>Fig. 07</b> The signature at sizes it is drawn for, at real pixels.</p>

    <h3 class="h3"><span>Type</span>Three faces, none of them the name</h3>
    <div class="grid3">
      <div class="face face-bod"><div class="face-spec"><span>Display</span><span>Bodoni Moda</span></div><div class="face-big"><span>Aa</span><em>Aa</em></div><h4>Bodoni Moda</h4><p>Headlines in the book, on the site and in print. Medium for headings, italic for the turn of a line.</p></div>
      <div class="face face-man"><div class="face-spec"><span>Text</span><span>Manrope</span></div><div class="face-big"><span>Aa</span><em>Text, labels and the app's interface.</em></div><h4>Manrope</h4><p>Body text, interface labels and the relay badge. 400 for reading, 600 for emphasis.</p></div>
      <div class="face face-mono"><div class="face-spec"><span>Data</span><span>IBM Plex Mono</span></div><div class="face-big"><span>Xk7#pQ</span></div><h4>IBM Plex Mono</h4><p>Meeting codes, descriptors, figures and file names. Medium for codes, tracked 0.08 em.</p></div>
    </div>
    <p class="cap mt-s"><b>Fig. 08</b> The type. All three are under the SIL Open Font License 1.1 and ship in <code>fonts/</code>.</p>
  </div>
</section>

<!-- ============ 04 COLOUR ============ -->
<section class="sec" id="colour">
  <div class="wrap">
    <header class="sec-head">
      <div>
        <p class="kick">04 · Colour</p>
        <h2 class="sec-title">Paper and ink,<br><em>one green knob.</em></h2>
      </div>
      <p class="lede">Paper is the ground; ink carries the letter, the door and the text; seal green is the knob and nothing else in the mark. At night seal lifts to sage. The palette is Edition IV's, unchanged, and every figure below was measured again.</p>
    </header>

    <div class="panel" style="background:#F4F0E7;border-color:#D8D0BF;color:#1A1713;--leaf:#FAF8F3;--vellum:#EFEADF;--rule:#D8D0BF;--ink:#1A1713;--ink-2:#4A443B;--muted:#675E50;--seal:#1E4A3A">
      <h4>Day</h4>
      <p class="sub">Eight colours, measured against paper #F4F0E7. Every text colour clears 4.5 : 1.</p>
      <div class="sw-grid">
        <div class="sw"><div class="sw-f" style="background:#F4F0E7"></div><div class="sw-b"><div class="sw-top"><b>Paper</b><code>#F4F0E7</code></div><p>The page, the book, the lobby.</p><span class="ratio">ground</span></div></div>
        <div class="sw"><div class="sw-f" style="background:#FAF8F3"></div><div class="sw-b"><div class="sw-top"><b>Leaf</b><code>#FAF8F3</code></div><p>Plates, cards, inputs, fields.</p><span class="ratio">raised</span></div></div>
        <div class="sw"><div class="sw-f" style="background:#EFEADF"></div><div class="sw-b"><div class="sw-top"><b>Vellum</b><code>#EFEADF</code></div><p>Quiet blocks and strips.</p><span class="ratio">recessed</span></div></div>
        <div class="sw"><div class="sw-f" style="background:#1A1713"></div><div class="sw-b"><div class="sw-top"><b>Ink</b><code>#1A1713</code></div><p>The letter, the door, headings.</p><span class="ratio">{C['ink on paper']:.2f} : 1</span></div></div>
        <div class="sw"><div class="sw-f" style="background:#4A443B"></div><div class="sw-b"><div class="sw-top"><b>Ink II</b><code>#4A443B</code></div><p>Body text and secondary readings.</p><span class="ratio">8.47 : 1</span></div></div>
        <div class="sw"><div class="sw-f" style="background:#675E50"></div><div class="sw-b"><div class="sw-top"><b>Muted</b><code>#675E50</code></div><p>Labels, captions, metadata.</p><span class="ratio">{C['muted on paper']:.2f} : 1</span></div></div>
        <div class="sw"><div class="sw-f" style="background:#1E4A3A"></div><div class="sw-b"><div class="sw-top"><b>Seal</b><code>#1E4A3A</code></div><p>The knob; in text, links and emphasis.</p><span class="ratio">{C['seal knob on paper ring']:.2f} : 1</span></div></div>
        <div class="sw"><div class="sw-f" style="background:#7A5E33"></div><div class="sw-b"><div class="sw-top"><b>Brass</b><code>#7A5E33</code></div><p>Print only: brass type on stationery.</p><span class="ratio">5.31 : 1</span></div></div>
      </div>
    </div>
    <p class="cap" style="margin-top:10px"><b>Fig. 09</b> Day. The knob is seal on a paper ring: {C['seal knob on paper ring']:.2f} : 1, and {C['seal knob on white ring']:.2f} : 1 on white stock. The ring on the ink door measures {C['paper ring on ink door']:.2f} : 1.</p>

    <div class="panel mt-s dark-ground" style="background:#161411;border-color:#2E2923;color:#F2EDE2;--leaf:#1F1C18;--vellum:#1B1814;--rule:#2E2923;--ink:#F2EDE2;--ink-2:#C9C0B1;--muted:#A79C8B">
      <h4>Night</h4>
      <p class="sub">Chosen, not inverted. Measured against obsidian #161411.</p>
      <div class="sw-grid">
        <div class="sw"><div class="sw-f" style="background:#161411"></div><div class="sw-b"><div class="sw-top"><b>Obsidian</b><code>#161411</code></div><p>The room after hours.</p><span class="ratio">ground</span></div></div>
        <div class="sw"><div class="sw-f" style="background:#1F1C18"></div><div class="sw-b"><div class="sw-top"><b>Night 2</b><code>#1F1C18</code></div><p>Plates, cards, inputs.</p><span class="ratio">raised</span></div></div>
        <div class="sw"><div class="sw-f" style="background:#1B1814"></div><div class="sw-b"><div class="sw-top"><b>Night 3</b><code>#1B1814</code></div><p>Quiet recesses and strips.</p><span class="ratio">recessed</span></div></div>
        <div class="sw"><div class="sw-f" style="background:#F2EDE2"></div><div class="sw-b"><div class="sw-top"><b>Plight</b><code>#F2EDE2</code></div><p>The letter, the door, headings.</p><span class="ratio">{C['plight on obsidian']:.2f} : 1</span></div></div>
        <div class="sw"><div class="sw-f" style="background:#C9C0B1"></div><div class="sw-b"><div class="sw-top"><b>Ink II</b><code>#C9C0B1</code></div><p>Body text.</p><span class="ratio">10.21 : 1</span></div></div>
        <div class="sw"><div class="sw-f" style="background:#A79C8B"></div><div class="sw-b"><div class="sw-top"><b>Muted</b><code>#A79C8B</code></div><p>Labels and metadata.</p><span class="ratio">{C['night muted on obsidian']:.2f} : 1</span></div></div>
        <div class="sw"><div class="sw-f" style="background:#9FC3AB"></div><div class="sw-b"><div class="sw-top"><b>Sage</b><code>#9FC3AB</code></div><p>The knob by night.</p><span class="ratio">{C['sage knob on obsidian ring']:.2f} : 1</span></div></div>
        <div class="sw"><div class="sw-f" style="background:#C4A776"></div><div class="sw-b"><div class="sw-top"><b>Foil</b><code>#C4A776</code></div><p>Print only: a real foil, never type on paper.</p><span class="ratio">8.00 : 1</span></div></div>
      </div>
    </div>
    <p class="cap" style="margin-top:10px"><b>Fig. 10</b> Night. The knob is sage on an obsidian ring, {C['sage knob on obsidian ring']:.2f} : 1; the ring on the plight door measures {C['obsidian ring on plight door']:.2f} : 1.</p>

    <div class="mnotes mt">
      <div class="mnote"><b>Green belongs to the knob.</b><span>In the mark, seal green colours the knob and nothing else. The letter, the door and the seam are one ink; on seal green itself the whole mark turns paper.</span></div>
      <div class="mnote"><b>Tiles on dark shelves.</b><span>The seal-green tile measures {C['seal tile on dark taskbar #202020']:.2f} : 1 against a #202020 taskbar, so its edge goes quiet at night. The paper h inside measures {C['paper on dark taskbar #202020']:.2f} : 1 against the same taskbar, and the h is what people recognise.</span></div>
      <div class="mnote"><b>Brass and foil are materials.</b><span>They belong to printed matter: stationery, a foil knob on a box. They never appear in the logo files and never set type on paper.</span></div>
      <div class="mnote"><b>Depth is never faked.</b><span>No shadow, no glow, no bevel, no glass. The door is flat, the seam is flat, the knob is flat.</span></div>
    </div>

    <h3 class="h3"><span>In the app</span>App colours, corrected</h3>
    <div class="panel">
      <h4>Every token measured where it is drawn</h4>
      <p class="sub">Each value below was checked on every surface it appears on in <code>app.slint</code>: canvas, card, tile and input. Text needs 4.5 : 1; borders and icons need 3 : 1. Hue is kept; only lightness moves. The patch is <code>platforms/app/theme-colours.slint</code>, carried over from Edition V.</p>
      <div class="tbl-wrap">
        <table class="tbl tblw">
          <thead><tr><th>Token</th><th>Shipped (lowest)</th><th>Now (lowest)</th><th>Where it shows</th></tr></thead>
          <tbody>
            <tr><td>text-muted, day</td><td class="mn"><span class="strike">#847A6C · 3.35 : 1</span></td><td class="mn">#675E50 · 5.07 : 1</td><td>Labels, captions, the lobby footer.</td></tr>
            <tr><td>text-muted, night</td><td class="mn"><span class="strike">#887E72 · 4.17 : 1</span></td><td class="mn">#928879 · 4.76 : 1</td><td>The same, on night cards and tiles.</td></tr>
            <tr><td>speaking, day</td><td class="mn"><span class="strike">#2E7D4F · 4.05 : 1</span></td><td class="mn">#1F6B3F · 5.21 : 1</td><td>The live-audio ring and its label.</td></tr>
            <tr><td>danger, day</td><td class="mn"><span class="strike">#C44B3A · 4.18 : 1</span></td><td class="mn">#B23B2B · 5.20 : 1</td><td>Error text and the end-call button (hover #96301F).</td></tr>
            <tr><td>danger-text, night</td><td class="mn"><span class="strike">#C84C3B · 3.68 : 1</span></td><td class="mn">#E0705F · 5.26 : 1</td><td>A new token for error text only; the end-call button keeps #C84C3B behind its light icon (3.93 : 1).</td></tr>
            <tr><td>muted-soft-fg, day</td><td class="mn"><span class="strike">#B84233 · 4.18 : 1</span></td><td class="mn">#A93A2B · 4.85 : 1</td><td>The muted-microphone state on its tint.</td></tr>
            <tr><td>tile-active-border, day</td><td class="mn"><span class="strike">#5E9970 · 2.69 : 1</span></td><td class="mn">#4F8B62 · 3.24 : 1</td><td>The border that marks an active tile.</td></tr>
            <tr><td>screen-audio, day</td><td class="mn">#0284C7 · 3.29 : 1</td><td class="mn">unchanged</td><td>Drawn only as a border, where 3 : 1 applies; it passes.</td></tr>
          </tbody>
        </table>
      </div>
      <div class="legacy"><i style="background:#1A1713"></i><div><b>#1A1713</b>, the book's ink, is a shade darker than the app's text-primary <b>#231E17</b> (14.54 : 1 on paper). Both pass. Unify on one value at the next release.</div></div>
    </div>
    <p class="cap mt-s"><b>Fig. 11</b> App colours. Each ratio is the lowest across the surfaces the token is drawn on; struck values are the shipped ones.</p>
  </div>
</section>

<!-- ============ 05 LOCKUPS ============ -->
<section class="sec" id="lockups">
  <div class="wrap">
    <header class="sec-head">
      <div>
        <p class="kick">05 · Lockups</p>
        <h2 class="sec-title">One door,<br><em>five settings.</em></h2>
      </div>
      <p class="lede">The signature for headers and the lobby, stacked for square places, the tagline for first contact, the plain wordmark for running text, the relay lockup for operators. The door appears once in each.</p>
    </header>

    <div class="plate" style="flex-direction:column;gap:clamp(28px,4vw,48px)">
      <div class="lk-row">
        <figure><svg viewBox="{vb_s(st)}" width="{170 * st[2] / st[3]:.0f}" height="170" role="img" aria-label="Stacked lockup: the mark above the plain wordmark"><use href="#st"/></svg><figcaption>Stacked · splash, about, square places</figcaption></figure>
        <figure><svg viewBox="{vb_s(tg)}" width="{min(520, 120 * tg[2] / tg[3]):.0f}" height="{min(120, 520 * tg[3] / tg[2]):.0f}" role="img" aria-label="Tagline lockup: the signature above ENCRYPTED PEER-TO-PEER CALLS"><use href="#tg"/></svg><figcaption>Tagline · store listing, release page</figcaption></figure>
      </div>
    </div>
    <p class="cap mt-s"><b>Fig. 12</b> Stacked and tagline. The stacked lockup pairs the mark with the plain wordmark, so the door appears once; the tagline sets ENCRYPTED PEER-TO-PEER CALLS in IBM Plex Mono Medium under the large signature.</p>

    <div class="grid3 mt">
      <figure class="state" style="{LIGHT};margin:0;min-height:160px">
        <svg viewBox="{vb_s(SGB['medium'])}" style="width:84%;height:auto" role="img" aria-label="Signature on paper"><use href="#sg-medium"/></svg>
        <figcaption class="state-l"><b>On paper</b><span>ink · green knob</span></figcaption>
      </figure>
      <figure class="state" style="{DARK};margin:0;min-height:160px">
        <svg viewBox="{vb_s(SGB['medium'])}" style="width:84%;height:auto" role="img" aria-label="Signature on obsidian"><use href="#sg-medium"/></svg>
        <figcaption class="state-l"><b>On obsidian</b><span>plight · sage knob</span></figcaption>
      </figure>
      <figure class="state" style="{ONSEAL};margin:0;min-height:160px">
        <svg viewBox="{vb_s(SGB['medium'])}" style="width:84%;height:auto" role="img" aria-label="Signature on seal green"><use href="#sg-medium"/></svg>
        <figcaption class="state-l"><b>On seal green</b><span>paper · the cut shows green</span></figcaption>
      </figure>
    </div>
    <p class="cap mt-s"><b>Fig. 13</b> The signature on the three brand grounds. Files for each, and a one-ink version, are in chapter 09.</p>

    <div class="tbl-wrap mt">
      <table class="tbl tblw">
        <thead><tr><th>Lockup</th><th>Use it at</th><th>File</th></tr></thead>
        <tbody>
          <tr><td>Signature, small</td><td class="mn">22 to 40 px tall · {h_range(22, 40, SGB['small'])}</td><td class="mn">hush-signature-small.svg</td></tr>
          <tr><td>Signature, medium</td><td class="mn">40 to 96 px tall · {h_range(40, 96, SGB['medium'])}</td><td class="mn">hush-signature.svg</td></tr>
          <tr><td>Signature, large</td><td class="mn">96 px tall and up · {h_range(96, None, SGB['large'])}</td><td class="mn">hush-signature-large.svg</td></tr>
          <tr><td>Plain wordmark</td><td class="mn">below 22 px tall, running text, footers</td><td class="mn">hush-wordmark-small.svg</td></tr>
          <tr><td>Stacked</td><td class="mn">from 96 px wide</td><td class="mn">hush-lockup-stacked.svg</td></tr>
          <tr><td>Tagline</td><td class="mn">from 320 px wide, so the line stays 7 px tall or more</td><td class="mn">hush-lockup-tagline.svg</td></tr>
          <tr><td>Relay</td><td class="mn">operators only, from 240 px wide</td><td class="mn">hush-relay.svg</td></tr>
        </tbody>
      </table>
    </div>
    <p class="cap mt-s"><b>Fig. 14</b> Which file at which size. Between two sizes, take the smaller drawing. Clear space around a lockup is half its x-height on every side.</p>
  </div>
</section>

<!-- ============ 06 IN THE WORLD ============ -->
<section class="sec" id="world">
  <div class="wrap">
    <header class="sec-head">
      <div>
        <p class="kick">06 · In the world</p>
        <h2 class="sec-title">A tile, a tab,<br><em>a room code.</em></h2>
      </div>
      <p class="lede">The identity is judged at 16 px as much as at 16 inches: the app tile, the browser tab, the lobby header and the six characters someone passes on.</p>
    </header>

    <div class="two">
      <figure class="fig">
        <div class="plate" style="flex-direction:column;gap:24px">
          <div class="size-row" style="width:100%">
            <figure><svg viewBox="0 0 1024 1024" width="150" height="150" role="img" aria-label="App icon, seal green"><use href="#ticon" width="1024" height="1024"/></svg><figcaption>seal green</figcaption></figure>
            <figure><svg viewBox="0 0 1024 1024" width="150" height="150" role="img" aria-label="App icon, obsidian"><use href="#ticon-d" width="1024" height="1024"/></svg><figcaption>obsidian</figcaption></figure>
          </div>
          <div class="size-row" style="width:100%">
            <figure><svg viewBox="0 0 64 64" width="64" height="64" role="img" aria-label="App icon at 64 pixels"><use href="#t64" width="64" height="64"/></svg><figcaption>64</figcaption></figure>
            <figure><svg viewBox="0 0 48 48" width="48" height="48" role="img" aria-label="App icon at 48 pixels"><use href="#t48" width="48" height="48"/></svg><figcaption>48</figcaption></figure>
            <figure><svg viewBox="0 0 32 32" width="32" height="32" role="img" aria-label="App icon at 32 pixels"><use href="#t32" width="32" height="32"/></svg><figcaption>32</figcaption></figure>
            <figure><svg viewBox="0 0 24 24" width="24" height="24" role="img" aria-label="App icon at 24 pixels"><use href="#t24" width="24" height="24"/></svg><figcaption>24</figcaption></figure>
            <figure><svg viewBox="0 0 16 16" width="16" height="16" role="img" aria-label="App icon at 16 pixels"><use href="#t16" width="16" height="16"/></svg><figcaption>16</figcaption></figure>
          </div>
        </div>
        <figcaption class="cap"><b>Fig. 15</b> App icons. The tile carries the mark at 62.5 per cent, corner radius 8 on 38. From 128 px the knob holds the Seal; from 48 to 96 px it is a hole that shows the tile; at 32 px it is two pixels; at 24 and 16 px the door stands alone.</figcaption>
      </figure>
      <div class="prose">
        <p><strong>A tile, not a badge.</strong> The app icon is where the identity closes into an object: a rounded square and the mark. On the seal-green tile the letter, the door and the Seal are paper, and the ring and the cut show the green through. No ring around the tile, no gloss, no shadow.</p>
        <p><strong>Two tiles, never mixed.</strong> Seal green is the primary; obsidian with a plight mark and a sage knob is for shelves that already run dark. Pick one per platform and never put both in one row.</p>
        <p><strong>Small sizes are drawn on pixels.</strong> The 16, 24 and 32 px icons are separate drawings with stems of three pixels and a seam of two, so the door stays legible on a taskbar. The Windows icon carries nine sizes, the Android icon is adaptive with a monochrome layer, and both are in <code>platforms/</code>.</p>
      </div>
    </div>

    <div class="two mt">
      <figure class="fig">
        <div class="plate" style="flex-direction:column;gap:24px">
          <div class="tabwin">
            <div class="tabrow"><div class="tabx"><svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true"><use href="#t16" width="16" height="16"/></svg><span class="tt">hush: encrypted peer-to-peer calls</span><span class="x" aria-hidden="true">×</span></div></div>
            <div class="tabbar" aria-hidden="true"><i></i><i></i><i></i></div>
          </div>
          <div class="fav-row">
            <figure><svg viewBox="0 0 16 16" width="48" height="48" role="img" aria-label="Tab icon drawn for 16 pixels, shown at 48"><use href="#t16" width="16" height="16"/></svg><figcaption>48</figcaption></figure>
            <figure><svg viewBox="0 0 16 16" width="32" height="32" role="img" aria-label="Tab icon at 32 pixels"><use href="#t16" width="16" height="16"/></svg><figcaption>32</figcaption></figure>
            <figure><svg viewBox="0 0 16 16" width="16" height="16" role="img" aria-label="Tab icon at 16 pixels"><use href="#t16" width="16" height="16"/></svg><figcaption>16</figcaption></figure>
            <figure><svg viewBox="0 0 16 16" width="16" height="16" role="img" aria-label="Tab icon at 16 pixels, obsidian tile"><use href="#t16d" width="16" height="16"/></svg><figcaption>16 · dark</figcaption></figure>
          </div>
        </div>
        <figcaption class="cap"><b>Fig. 16</b> The tab icon: the 16-pixel drawing on a seal-green tile, stems of three pixels, the seam two, edges on whole pixels. It holds on light and dark tab strips alike.</figcaption>
      </figure>
      <figure class="fig">
        <div class="plate" style="flex-direction:column;gap:18px;align-items:stretch">
          <div class="state" style="{LIGHT};min-height:0;padding:18px 20px;align-items:flex-start">{sig('small', 28, 'Lobby header, light')}</div>
          <div class="state" style="{DARK};min-height:0;padding:18px 20px;align-items:flex-start">{sig('small', 28, 'Lobby header, dark')}</div>
        </div>
        <figcaption class="cap"><b>Fig. 17</b> The lobby header: the small signature at 28 px, the height of the letterspaced string it replaces. Files and the Slint snippet are in <code>platforms/app/</code>.</figcaption>
      </figure>
    </div>

    <div class="two mt">
      <figure class="fig">
        <div class="plate vellum">
          <div class="code-card">
            <svg class="sm" viewBox="0 0 120 120" aria-hidden="true"><use href="#mk-sm" width="120" height="120"/></svg>
            <span class="code-k">Meeting code · case-sensitive</span>
            <div class="code-v">Xk7#pQ</div>
            <div class="code-m">Six characters from a 78-character alphabet: capitals, small letters, figures 2 to 9 and sixteen symbols. Plex Mono Medium, tracked 0.08 em, always in its own case.</div>
          </div>
        </div>
        <figcaption class="cap"><b>Fig. 18</b> The meeting code. Never re-cased, never split with spaces or hyphens: - and _ are both in the alphabet. The rules are in <code>platforms/app/meeting-codes.md</code>.</figcaption>
      </figure>
      <figure class="fig">
        <div class="strip dark-ground" style="background:#161411;color:#F2EDE2;border:1px solid #2E2923;--bd:#F2EDE2;--sk:#9FC3AB;--kd:none;--kn:inline">
          <svg class="lk" viewBox="{vb_s(rl)}" style="max-width:420px" role="img" aria-label="hush relay lockup on obsidian"><use href="#rl"/></svg>
          <span class="strip-meta" style="color:#A79C8B">Operator product<br>stateless · blind · self-hosted · :3478</span>
        </div>
        <img class="badge mt-s" src="platforms/relay/hush-relay-badge-light.png" width="480" height="144" alt="Badge: This server relays hush calls. It holds no keys, so it cannot read them." style="width:100%;max-width:480px;height:auto;display:block">
        <figcaption class="cap" style="margin-top:10px"><b>Fig. 19</b> hush relay. The mark sits in a meeting-code slot: the relay keeps slots, never keys. The badge says what a relay does and what it cannot do.</figcaption>
      </figure>
    </div>
  </div>
</section>

<!-- ============ 07 VOICE ============ -->
<section class="sec" id="voice">
  <div class="wrap">
    <header class="sec-head">
      <div>
        <p class="kick">07 · Voice</p>
        <h2 class="sec-title">Say the thing.<br><em>Say it once.</em></h2>
      </div>
      <p class="lede">hush writes the way the door is drawn: plainly, nothing ornamented, no promise it cannot keep.</p>
    </header>
    <div class="two">
      <div class="prose">
        <p>Sentences are short and declarative, mostly lowercase, with verbs doing the work. The voice never sells safety and never borrows the vocabulary of war, secrecy or anonymity. Where a claim is partial, it says so first: the content is unheard; the fact of the call is not hidden.</p>
        <p>No exclamation marks. No emoji. No adjectives doing the work of facts: if a word such as <em>seamless</em>, <em>bulletproof</em>, <em>untraceable</em> or <em>military-grade</em> can be removed without losing information, it was never information. Show the seam; do not call it premium.</p>
      </div>
      <div class="vrules">
        <div class="vrule"><b>Plain over clever.</b><span>If a sentence needs a second reading, rewrite it. “Sealed before it leaves” needs none.</span></div>
        <div class="vrule"><b>State the limit first.</b><span>Say what hush does not hide before saying what it does. The content is unheard; the fact of the call is not hidden.</span></div>
        <div class="vrule"><b>Facts, not costumes.</b><span>Encrypted, not military-grade. Self-hosted, not bulletproof. A code and a name, not seamless onboarding.</span></div>
        <div class="vrule"><b>Lowercase-leaning, never cute.</b><span>Short declarative sentences, verbs first. No exclamation marks, no emoji, no wordplay on hush.</span></div>
        <div class="vrule"><b>Name things as the user meets them.</b><span>A meeting code, a name, a relay. Not a token, an identity, an endpoint.</span></div>
        <div class="vrule"><b>Count people honestly.</b><span>A call holds the people you let in. Say two only when there are two.</span></div>
      </div>
    </div>
    <div class="tbl-wrap mt">
      <table class="tbl tblw">
        <thead><tr><th>Say</th><th>Not</th><th>Why</th></tr></thead>
        <tbody>
          <tr><td>End-to-end encrypted</td><td><span class="strike">Military-grade encryption</span></td><td>The first is a fact; the second is a costume.</td></tr>
          <tr><td>No accounts. No history.</td><td><span class="strike">100% anonymous</span></td><td>hush hides what is said, not that a call happened.</td></tr>
          <tr><td>Nobody in the middle can listen</td><td><span class="strike">Nobody in the middle</span></td><td>A relay may carry the call. It cannot open it.</td></tr>
          <tr><td>The relay holds no keys</td><td><span class="strike">Zero-knowledge</span></td><td>Plain words for a precise claim.</td></tr>
          <tr><td>Self-host the relay</td><td><span class="strike">Bulletproof infrastructure</span></td><td>The relay is one more thing to keep, not a fortress.</td></tr>
          <tr><td>A code and a name</td><td><span class="strike">Seamless onboarding</span></td><td>It is a code and a name.</td></tr>
          <tr><td>Behind a closed door, nothing kept</td><td><span class="strike">Kept safe</span></td><td>hush keeps nothing. Kept belongs to the promise: nothing kept.</td></tr>
          <tr><td>It does not hide that a call is taking place</td><td><span class="strike">Invisible</span></td><td>The honest limit, stated first.</td></tr>
        </tbody>
      </table>
    </div>
    <p class="cap mt-s"><b>Fig. 20</b> The lexicon. Left: what the identity says. Middle: what it is tempted to say. Right: why the left column wins.</p>
  </div>
</section>

<!-- ============ 08 PROOF ============ -->
<section class="sec" id="proof">
  <div class="wrap">
    <header class="sec-head">
      <div>
        <p class="kick">08 · Proof</p>
        <h2 class="sec-title">Measured,<br><em>not asserted.</em></h2>
      </div>
      <p class="lede">Every image on this page was rendered from the master files by the scripts in <code>tools/</code>. View at 100 per cent: the small-size sheets are drawn pixel for pixel.</p>
    </header>

    <figure class="proof">
      <img src="proofs/proof-knob.png" alt="The mark at 48, 96, 192 and 320 pixels, and the knob alone from an 860 pixel render: a hole at 48, a green dot at 96, the Seal readable from about 300.">
      <figcaption class="cap"><b>Fig. 21</b> The knob at size. Below 96 px the knob is a hole; from 96 px the Seal is drawn in it; at 300 px and up its voice line and door can be told apart.</figcaption>
    </figure>

    <figure class="proof mt">
      <img src="proofs/proof-small-sizes.png" alt="The seal-green tile, the obsidian tile and the tab icon at 16, 24, 32 and 48 pixels, real size and three times enlarged, on light and dark taskbars.">
      <figcaption class="cap"><b>Fig. 22</b> Icons at real size and three times enlarged, on a light and a dark taskbar. The door holds at 16 px; the knob appears at 32.</figcaption>
    </figure>

    <figure class="proof mt">
      <img src="proofs/proof-any-ground.png" alt="The mark on white paper, kraft board, a photograph and seal-green board; the ring and the cut show each ground.">
      <figcaption class="cap"><b>Fig. 23</b> Any flat ground. The seam, the ring and the cut in the Seal are holes, so each shows what the mark sits on.</figcaption>
    </figure>

    <figure class="proof mt">
      <img src="proofs/proof-colour-vision.png" alt="The large signature on paper and on obsidian under simulated protanopia, deuteranopia and tritanopia, with measured contrast for each.">
      <figcaption class="cap"><b>Fig. 24</b> Colour vision, simulated (Machado, Oliveira and Fernandes, 2009). The knob holds by lightness, not hue: seal on its paper ring stays above 8 : 1.</figcaption>
    </figure>

    <div class="tbl-wrap mt">
      <table class="tbl tblw">
        <thead><tr><th>Check</th><th>Measured</th><th>Requirement</th><th>Result</th></tr></thead>
        <tbody>
          <tr><td>Letter and door: ink on paper, leaf, vellum, white</td><td class="mn">{C['ink on paper']:.2f} · {C['ink on leaf']:.2f} · {C['ink on vellum']:.2f} · {C['ink on white']:.2f}</td><td>3 : 1, graphics</td><td class="ok">pass</td></tr>
          <tr><td>Knob: seal on its paper ring, on white</td><td class="mn">{C['seal knob on paper ring']:.2f} · {C['seal knob on white ring']:.2f}</td><td>3 : 1, graphics</td><td class="ok">pass</td></tr>
          <tr><td>Knob by night: sage on its obsidian ring</td><td class="mn">{C['sage knob on obsidian ring']:.2f}</td><td>3 : 1, graphics</td><td class="ok">pass</td></tr>
          <tr><td>Ring against the door, day and night</td><td class="mn">{C['paper ring on ink door']:.2f} · {C['obsidian ring on plight door']:.2f}</td><td>3 : 1, graphics</td><td class="ok">pass</td></tr>
          <tr><td>Paper mark on the seal-green tile</td><td class="mn">{C['paper on seal tile']:.2f}</td><td>3 : 1, graphics</td><td class="ok">pass</td></tr>
          <tr><td>Knob placement on the mark and the signature</td><td class="mn">({KX:g}, {KY:g}) r {KR:g} · ({SK[0]:.2f}, {SK[1]:.2f}) r {SK[2]:g}</td><td>one rule for both</td><td class="ok">exact</td></tr>
          <tr><td>Forced colours</td><td class="mn">hush-mark-currentcolor.svg</td><td>follows system colours</td><td class="ok">by construction</td></tr>
        </tbody>
      </table>
    </div>
    <p class="cap mt-s"><b>Fig. 25</b> Measurements. Contrast is WCAG 2.2 relative luminance. The full set is in <code>proofs/measure.json</code>. Not yet done: tests on real Windows contrast themes and Android launchers, and a printed proof of the knob at 40 mm.</p>
  </div>
</section>

<!-- ============ 09 MASTERS ============ -->
<section class="sec" id="masters">
  <div class="wrap">
    <header class="sec-head">
      <div>
        <p class="kick">09 · Masters &amp; files</p>
        <h2 class="sec-title">{n_masters} masters,<br><em>nothing to install.</em></h2>
      </div>
      <p class="lede">Every drawing is a standalone SVG in <code>assets/hush-logo/</code>: outlines only, no fonts, no linked styles, no scripts. Platform files sit in <code>platforms/</code>, ready for the repository.</p>
    </header>

    <div class="tbl-wrap">
      <table class="tbl files matrix tblw">
        <thead><tr><th>Drawing</th><th>Light grounds</th><th>Reverse</th><th>On seal green</th><th>One ink</th></tr></thead>
        <tbody>
{matrix}
        </tbody>
      </table>
    </div>
    <p class="cap mt-s"><b>Fig. 26</b> The masters. The currentColor files follow the text colour around them, for inline SVG and Windows contrast themes. PNG exports for documents and slides are in <code>assets/hush-logo/png/</code>.</p>

    <div class="tbl-wrap mt">
      <table class="tbl tblw">
        <thead><tr><th>Platform</th><th>Folder</th><th>What is in it</th></tr></thead>
        <tbody>
          <tr><td>Windows</td><td class="mn">platforms/windows/</td><td><code>hush.ico</code> with nine sizes from 16 to 256, the installer header and welcome bitmaps, and an NSIS include.</td></tr>
          <tr><td>Android</td><td class="mn">platforms/android/</td><td>Adaptive icon with background, foreground and monochrome layers, legacy mipmaps for five densities, the 512 px Play Store icon, and the manifest lines that retire the speech-bubble placeholder.</td></tr>
          <tr><td>Web</td><td class="mn">platforms/web/</td><td><code>favicon.svg</code>, <code>favicon.ico</code>, the Apple touch icon, 192 and 512 px icons, a maskable icon, <code>site.webmanifest</code> and the head snippet.</td></tr>
          <tr><td>The app</td><td class="mn">platforms/app/</td><td>The lobby signature in light and dark (SVG and PNG at three densities), the Slint snippet, the colour patch and the meeting-code rules.</td></tr>
          <tr><td>The relay</td><td class="mn">platforms/relay/</td><td>Operator badges in light and dark, and plain-language usage notes.</td></tr>
          <tr><td>Type, proofs, tools</td><td class="mn">fonts/ · proofs/ · tools/</td><td>The three families with their licences; the proof sheets and <code>measure.json</code>; the scripts that rebuild every file.</td></tr>
        </tbody>
      </table>
    </div>
    <p class="cap mt-s"><b>Fig. 27</b> Platform files.</p>
  </div>
</section>

<!-- ============ 10 WHAT CHANGED ============ -->
<section class="sec" id="changes">
  <div class="wrap">
    <header class="sec-head">
      <div>
        <p class="kick">10 · What changed</p>
        <h2 class="sec-title">Two drawings,<br><em>one door.</em></h2>
      </div>
      <p class="lede">Edition VI keeps the letter, the door, the seam and the drawn wordmark of The unheard, and the Seal of Edition V, which becomes the knob. The palette, the voice, the app colour fixes and the meeting-code rules carry over unchanged.</p>
    </header>

    <div class="grid3">
      <figure class="state" style="{LIGHT};margin:0">
        <svg class="mark" viewBox="0 0 120 120" role="img" aria-label="The unheard: the h with its counter shut by a door"><use href="#mk-f" width="120" height="120" fill="#1A1713"/><use href="#mk-pn" width="120" height="120" fill="#1A1713"/></svg>
        <figcaption class="state-l"><b>The unheard</b><span>the h, the door, the seam</span></figcaption>
      </figure>
      <figure class="state" style="{LIGHT};margin:0">
        <svg class="mark" viewBox="{KX - 8:g} {KY - 8:g} 16 16" role="img" aria-label="Edition V: the Seal, a green disc whose voice line rises into a closed door"><use href="#mk-s" width="120" height="120" fill="#1E4A3A"/></svg>
        <figcaption class="state-l"><b>Edition V · The Seal</b><span>the voice with its own door</span></figcaption>
      </figure>
      <figure class="state" style="{LIGHT};margin:0">
        <svg class="mark" viewBox="0 0 120 120" role="img" aria-label="Edition VI: the door, with the Seal for its knob"><use href="#mk" width="120" height="120"/></svg>
        <figcaption class="state-l"><b>Edition VI · The door</b><span>the Seal as the knob</span></figcaption>
      </figure>
    </div>
    <p class="cap mt-s"><b>Fig. 28</b> Where the mark comes from: the closed door of The unheard and the Seal of Edition V, joined at the knob.</p>

    <div class="two even mt-s">
      <div class="prose">
        <p><strong>The reading.</strong> This edition was asked for a blend of the original logo and the new one: the new logo as the dot of the doorknob, and the rest kept as it was, the name and the door beneath it. It reads the original as The unheard, the first route, whose h is shut by a door and whose signature carries that door in the name, and the new logo as the Edition V Seal. The door, the seam and the drawn letters are unchanged; the Seal is placed in the door by the rule in chapter 02.</p>
      </div>
      <div class="prose">
        <p><strong>Considered and set aside.</strong> A green door with a paper knob: it moved the accent off the knob and onto the door. A larger knob: from about 0.25 of the door's width it reads as a porthole. A centred knob: it reads as a peephole. The Seal on the door without its ring: at {green_on_ink:.2f} : 1 it vanishes into the ink. The knob on the hinge side: it turned away from the rest of the name.</p>
      </div>
    </div>

    <div class="tbl-wrap mt">
      <table class="tbl chg tblw">
        <thead><tr><th>Topic</th><th>Edition V</th><th>Edition VI</th></tr></thead>
        <tbody>
          <tr><td>The mark</td><td class="was">The Seal: a disc with a voice line whose highest crest is a door</td><td class="now">The unheard's closed-door h, with the Seal set in the door as its knob</td></tr>
          <tr><td>The name</td><td class="was">Bodoni Moda outlines in three optical sizes</td><td class="now">The unheard's drawn wordmark; the signature shuts its first h and adds the knob</td></tr>
          <tr><td>Colour in the mark</td><td class="was">The whole disc in seal green</td><td class="now">One ink for the letter and the door; seal green on the knob alone</td></tr>
          <tr><td>Small sizes</td><td class="was">The Seal redrawn at 16, 24 and 32 px</td><td class="now">The door redrawn at 16, 24 and 32 px; the knob from 32 px, the Seal in it from 96 px</td></tr>
          <tr><td>App icon</td><td class="was">Paper disc on a seal-green tile</td><td class="now">Paper h on a seal-green tile, the ring and the cut showing the green</td></tr>
          <tr><td>Relay</td><td class="was">A brass rim around the Seal and an italic relay</td><td class="now">The mark in a meeting-code slot, relay in Plex Mono</td></tr>
          <tr><td>Kept</td><td class="was">Palette, voice, app colour fixes, meeting-code rules, platform file set</td><td class="now">Unchanged, and measured again</td></tr>
        </tbody>
      </table>
    </div>
    <p class="cap mt-s"><b>Fig. 29</b> The changes from Edition V.</p>
  </div>
</section>

</main>

<footer class="colophon">
  <div class="wrap">
    <div class="colo-grid">
      <div>
        <div class="colo-brand">
          <svg viewBox="{vb_s(SGB['medium'])}" style="height:34px;width:auto" role="img" aria-label="hush"><use href="#sg-medium"/></svg>
        </div>
        <a class="top-link" href="#top">Back to the cover ↑</a>
      </div>
      <div>
        <p>hush, Identity System, Edition VI, The Door. December 2026. © Ayasya Kumar Batta. The mark is the lowercase h of the name drawn on a square of eight units of 15, its counter shut by a fitted door with a seam of one unit, and the Edition V Seal set into the door as its knob at radius {KR:g}. The signature is the drawn wordmark of The unheard with its first h shut.</p>
        <p>Set in Bodoni Moda, Manrope and IBM Plex Mono, all under the SIL Open Font License 1.1. This book embeds its own type and links only files it ships. Contrast follows WCAG 2.2 relative luminance against the ground named on each figure. {n_masters} masters live in <code>assets/hush-logo/</code>.</p>
        <p class="note">A closed door, with the Seal for its knob.</p>
      </div>
    </div>
  </div>
</footer>
""" + SCRIPT
