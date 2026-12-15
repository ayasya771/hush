# Meeting codes: how to set them

The code is six characters from a 78-character alphabet (core-crypto,
PIN_ALPHABET): A-Z without I and O, a-z without l and o, 2-9, and
! @ # $ % ^ & * ( ) - _ = + [ ] { } ? : ; /

- Case matters. Never change the case of a code for display: no
  text-transform, no small caps, no "uppercase for legibility".
- Set codes in the data face: IBM Plex Mono Medium in the brand, Consolas in
  the Windows app until Plex Mono is bundled. Both draw each glyph in this
  alphabet distinctly.
- Tracking 0.08 em. One cell per character in the entry field; never split
  the code with spaces or hyphens, because - and _ belong to the alphabet.
- Give the code an accessible label that says it is case-sensitive, and let
  screen readers spell it character by character.
- Example for layouts: Xk7#pQ  (any six from the alphabet).
