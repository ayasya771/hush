"""Contrast, OKLCH lightness search, colour-vision simulation."""
import numpy as np

def hex2rgb(h):
    h = h.lstrip('#')[:6]
    return np.array([int(h[i:i + 2], 16) / 255 for i in (0, 2, 4)])

def rgb2hex(c):
    c = np.clip(np.round(np.asarray(c) * 255), 0, 255).astype(int)
    return '#%02X%02X%02X' % tuple(c)

def lin(c):
    c = np.asarray(c, float)
    return np.where(c <= 0.04045, c / 12.92, ((c + 0.055) / 1.055) ** 2.4)

def delin(c):
    c = np.asarray(c, float)
    return np.where(c <= 0.0031308, 12.92 * c, 1.055 * np.power(np.clip(c, 0, None), 1 / 2.4) - 0.055)

def lum(h):
    r, g, b = lin(hex2rgb(h))
    return 0.2126 * r + 0.7152 * g + 0.0722 * b

def cr(a, b):
    la, lb = lum(a), lum(b)
    hi, lo = max(la, lb), min(la, lb)
    return (hi + 0.05) / (lo + 0.05)

def over(fg_hex_alpha, bg):
    """Composite #RRGGBBAA over an opaque background."""
    h = fg_hex_alpha.lstrip('#')
    a = int(h[6:8], 16) / 255 if len(h) == 8 else 1
    c = hex2rgb(h[:6]) * a + hex2rgb(bg) * (1 - a)
    return rgb2hex(c)

# OKLab (Ottosson)
def to_oklab(h):
    r, g, b = lin(hex2rgb(h))
    l = 0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b
    m = 0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b
    s = 0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b
    l, m, s = np.cbrt([l, m, s])
    return np.array([0.2104542553 * l + 0.7936177850 * m - 0.0040720468 * s,
                     1.9779984951 * l - 2.4285922050 * m + 0.4505937099 * s,
                     0.0259040371 * l + 0.7827717662 * m - 0.8086757660 * s])

def from_oklab(L, a, b):
    l = L + 0.3963377774 * a + 0.2158037573 * b
    m = L - 0.1055613458 * a - 0.0638541728 * b
    s = L - 0.0894841775 * a - 1.2914855480 * b
    l, m, s = l ** 3, m ** 3, s ** 3
    r = 4.0767416621 * l - 3.3077115913 * m + 0.2309699292 * s
    g = -1.2684380046 * l + 2.6097574011 * m - 0.3413193965 * s
    bb = -0.0041960863 * l - 0.7034186147 * m + 1.7076147010 * s
    return rgb2hex(delin(np.clip([r, g, bb], 0, 1)))

def nearest_passing(h, grounds, target=4.5, step=0.002):
    """Move only OKLCH lightness (hue and chroma kept) until every ground passes."""
    L, a, b = to_oklab(h)
    if min(cr(h, g) for g in grounds) >= target:
        return h
    darker = lum(grounds[0]) > 0.18   # light grounds need a darker colour
    d = -step if darker else step
    LL = L
    for _ in range(600):
        LL += d
        c = from_oklab(LL, a, b)
        if min(cr(c, g) for g in grounds) >= target:
            # nudge a hair past the line so rounding never fails it
            c2 = from_oklab(LL + d * 2, a, b)
            return c2
    return None

# Machado et al. 2009, severity 1.0
CVD = {
    'protan': np.array([[0.152286, 1.052583, -0.204868], [0.114503, 0.786281, 0.099216], [-0.003882, -0.048116, 1.051998]]),
    'deutan': np.array([[0.367322, 0.860646, -0.227968], [0.280085, 0.672501, 0.047413], [-0.011820, 0.042940, 0.968881]]),
    'tritan': np.array([[1.255528, -0.076749, -0.178779], [-0.078411, 0.930809, 0.147602], [0.004733, 0.691367, 0.303900]]),
}

def simulate(h, kind):
    c = CVD[kind] @ lin(hex2rgb(h))
    return rgb2hex(delin(np.clip(c, 0, 1)))
