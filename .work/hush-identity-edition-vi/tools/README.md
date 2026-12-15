# Rebuilding the kit

Python 3.11 or later with `picosvg`, `skia-pathops`, `fonttools`, `uharfbuzz`,
`brotli`, `Pillow` and `numpy`, plus `rsvg-convert` (librsvg) on the path.

    python3 tools/build_vi.py      # SVG masters, PNG exports and platform files
    python3 tools/proofs_vi.py     # proof sheets and proofs/measure.json
    python3 tools/make_book_vi.py  # index.html

The scripts were written for the build machine and use absolute paths near the
top of `build_vi.py`, `proofs_vi.py`, `make_book_vi.py`, `text.py` and
`book_css.py` (fonts, the kit folder, and the Edition IV book whose stylesheet
the book reuses). Point them at your own folders before running.

Where each rule lives:

- `hush.py` and `letters.py`: the h, its door and the seam, and the drawn
  wordmark (The unheard, unchanged). The mark is eight units of 15.
- `sealmark.py`: the Seal of Edition V, used inside the knob.
- `blend.py`: the knob. `KNOB_R` (0.175 of the door's width), `KNOB_RING` (a
  third of the knob's radius), `KNOB_X` (one third of the door's width in from
  the latch edge) and `KNOB_Y` (0.437 of the door's height above the
  threshold). Change them and rebuild; every file follows.
- `build_vi.py`: colourways, size bands, lockups, icon tiles and platform files.
