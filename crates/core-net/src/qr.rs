#![forbid(unsafe_code)]

/// Minimal ISO/IEC 18004 Byte-mode QR Code generator (Versions 1..=10, ECC-L).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrMatrix {
    pub width: usize,
    pub modules: Vec<bool>,
}

struct VersionSpec {
    data_cw: usize,
    ec_cw: usize,
    blocks_g1: usize,
    g1_data: usize,
    blocks_g2: usize,
    g2_data: usize,
    align: &'static [usize],
}

// ISO/IEC 18004 Error Correction Level L (Versions 1..=10).
const VERSIONS: [VersionSpec; 10] = [
    VersionSpec {
        data_cw: 19,
        ec_cw: 7,
        blocks_g1: 1,
        g1_data: 19,
        blocks_g2: 0,
        g2_data: 0,
        align: &[],
    },
    VersionSpec {
        data_cw: 34,
        ec_cw: 10,
        blocks_g1: 1,
        g1_data: 34,
        blocks_g2: 0,
        g2_data: 0,
        align: &[6, 18],
    },
    VersionSpec {
        data_cw: 55,
        ec_cw: 15,
        blocks_g1: 1,
        g1_data: 55,
        blocks_g2: 0,
        g2_data: 0,
        align: &[6, 22],
    },
    VersionSpec {
        data_cw: 80,
        ec_cw: 20,
        blocks_g1: 1,
        g1_data: 80,
        blocks_g2: 0,
        g2_data: 0,
        align: &[6, 26],
    },
    VersionSpec {
        data_cw: 108,
        ec_cw: 26,
        blocks_g1: 1,
        g1_data: 108,
        blocks_g2: 0,
        g2_data: 0,
        align: &[6, 30],
    },
    VersionSpec {
        data_cw: 136,
        ec_cw: 18,
        blocks_g1: 2,
        g1_data: 68,
        blocks_g2: 0,
        g2_data: 0,
        align: &[6, 34],
    },
    VersionSpec {
        data_cw: 156,
        ec_cw: 20,
        blocks_g1: 2,
        g1_data: 78,
        blocks_g2: 0,
        g2_data: 0,
        align: &[6, 22, 38],
    },
    VersionSpec {
        data_cw: 194,
        ec_cw: 24,
        blocks_g1: 2,
        g1_data: 97,
        blocks_g2: 0,
        g2_data: 0,
        align: &[6, 24, 42],
    },
    VersionSpec {
        data_cw: 232,
        ec_cw: 30,
        blocks_g1: 2,
        g1_data: 116,
        blocks_g2: 0,
        g2_data: 0,
        align: &[6, 26, 46],
    },
    VersionSpec {
        data_cw: 274,
        ec_cw: 18,
        blocks_g1: 2,
        g1_data: 68,
        blocks_g2: 2,
        g2_data: 69,
        align: &[6, 28, 50],
    },
];

impl QrMatrix {
    pub fn encode(data: &[u8]) -> Option<Self> {
        let (ver, spec) = VERSIONS.iter().enumerate().find(|(idx, s)| {
            let count_bits = if *idx < 9 { 8 } else { 16 };
            (4 + count_bits + data.len() * 8).div_ceil(8) <= s.data_cw
        })?;
        let version = ver + 1;
        let count_bits = if version <= 9 { 8 } else { 16 };
        let width = 17 + 4 * version;

        let mut bits = Vec::with_capacity(spec.data_cw * 8);
        push_bits(&mut bits, 0b0100, 4);
        push_bits(&mut bits, data.len() as u32, count_bits);
        for &b in data {
            push_bits(&mut bits, u32::from(b), 8);
        }
        let max_bits = spec.data_cw * 8;
        let rem = max_bits - bits.len();
        push_bits(&mut bits, 0, rem.min(4));
        while !bits.len().is_multiple_of(8) {
            bits.push(false);
        }
        let mut data_cw = Vec::with_capacity(spec.data_cw);
        for chunk in bits.as_chunks::<8>().0 {
            let mut val = 0u8;
            for &bit in chunk {
                val = (val << 1) | u8::from(bit);
            }
            data_cw.push(val);
        }
        let mut pad_toggle = false;
        while data_cw.len() < spec.data_cw {
            data_cw.push(if pad_toggle { 0x11 } else { 0xEC });
            pad_toggle = !pad_toggle;
        }

        let poly = rs_divisor(spec.ec_cw);
        let mut data_blocks = Vec::new();
        let mut ec_blocks = Vec::new();
        let mut off = 0;
        for _ in 0..spec.blocks_g1 {
            let blk = &data_cw[off..off + spec.g1_data];
            off += spec.g1_data;
            ec_blocks.push(rs_remainder(blk, &poly));
            data_blocks.push(blk.to_vec());
        }
        for _ in 0..spec.blocks_g2 {
            let blk = &data_cw[off..off + spec.g2_data];
            off += spec.g2_data;
            ec_blocks.push(rs_remainder(blk, &poly));
            data_blocks.push(blk.to_vec());
        }

        let max_d = spec.g2_data.max(spec.g1_data);
        let mut stream =
            Vec::with_capacity(spec.data_cw + (spec.blocks_g1 + spec.blocks_g2) * spec.ec_cw);
        for i in 0..max_d {
            for blk in &data_blocks {
                if let Some(&b) = blk.get(i) {
                    stream.push(b);
                }
            }
        }
        for i in 0..spec.ec_cw {
            for ec in &ec_blocks {
                stream.push(ec[i]);
            }
        }

        let mut base = Grid::new(width);
        base.place_function_patterns(version, spec.align);
        base.place_data_bits(&stream);

        let mut best: Option<(u32, Vec<bool>)> = None;
        for mask in 0..8u8 {
            let mut trial = base.clone();
            trial.apply_mask(mask);
            trial.place_format_info(mask);
            if version >= 7 {
                trial.place_version_info(version);
            }
            let pen = trial.penalty();
            if best.as_ref().is_none_or(|(p, _)| pen < *p) {
                best = Some((pen, trial.dark));
            }
        }
        Some(Self {
            width,
            modules: best?.1,
        })
    }

    pub fn render_rgba(&self, target_px: usize) -> (u32, Vec<u8>) {
        let total_mods = self.width + 8;
        let cell = (target_px / total_mods).max(2);
        let side = total_mods * cell;
        let mut rgba = vec![0xFFu8; side * side * 4];
        for r in 0..self.width {
            for c in 0..self.width {
                if self.modules[r * self.width + c] {
                    let y0 = (r + 4) * cell;
                    let x0 = (c + 4) * cell;
                    for dy in 0..cell {
                        let row = (y0 + dy) * side;
                        for dx in 0..cell {
                            let idx = (row + x0 + dx) * 4;
                            rgba[idx] = 0x16;
                            rgba[idx + 1] = 0x14;
                            rgba[idx + 2] = 0x11;
                            rgba[idx + 3] = 0xFF;
                        }
                    }
                }
            }
        }
        (side as u32, rgba)
    }
}

#[derive(Clone)]
struct Grid {
    w: usize,
    dark: Vec<bool>,
    func: Vec<bool>,
}

impl Grid {
    fn new(w: usize) -> Self {
        Self {
            w,
            dark: vec![false; w * w],
            func: vec![false; w * w],
        }
    }

    fn set_func(&mut self, r: usize, c: usize, on: bool) {
        self.dark[r * self.w + c] = on;
        self.func[r * self.w + c] = true;
    }

    fn place_finder(&mut self, r0: isize, c0: isize) {
        for dr in -1..=7 {
            for dc in -1..=7 {
                let (r, c) = (r0 + dr, c0 + dc);
                if r >= 0 && c >= 0 && (r as usize) < self.w && (c as usize) < self.w {
                    let dist = dr.abs_diff(3).max(dc.abs_diff(3));
                    self.set_func(r as usize, c as usize, dist != 2 && dist != 4);
                }
            }
        }
    }

    fn place_alignment(&mut self, cr: usize, cc: usize) {
        for dr in 0..5usize {
            for dc in 0..5usize {
                let dist = dr.abs_diff(2).max(dc.abs_diff(2));
                self.set_func(cr + dr - 2, cc + dc - 2, dist != 1);
            }
        }
    }

    fn place_function_patterns(&mut self, version: usize, align: &[usize]) {
        self.place_finder(0, 0);
        self.place_finder(0, self.w as isize - 7);
        self.place_finder(self.w as isize - 7, 0);
        for &r in align {
            for &c in align {
                if !self.func[r * self.w + c] {
                    self.place_alignment(r, c);
                }
            }
        }
        for i in 8..self.w - 8 {
            self.set_func(6, i, i % 2 == 0);
            self.set_func(i, 6, i % 2 == 0);
        }
        for i in 0..9 {
            if i != 6 {
                self.set_func(8, i, false);
                self.set_func(i, 8, false);
            }
        }
        for i in 0..8 {
            self.set_func(8, self.w - 1 - i, false);
            self.set_func(self.w - 1 - i, 8, false);
        }
        self.set_func(self.w - 8, 8, true);
        if version >= 7 {
            for i in 0..18 {
                let (a, b) = (i / 3, self.w - 11 + (i % 3));
                self.set_func(a, b, false);
                self.set_func(b, a, false);
            }
        }
    }

    fn place_data_bits(&mut self, cw: &[u8]) {
        let mut bit_idx = 0usize;
        let total_bits = cw.len() * 8;
        let mut right = self.w as isize - 1;
        let mut up = true;
        while right >= 1 {
            if right == 6 {
                right -= 1;
            }
            for step in 0..self.w {
                let r = if up { self.w - 1 - step } else { step };
                for dc in [0isize, -1] {
                    let c = (right + dc) as usize;
                    let idx = r * self.w + c;
                    if !self.func[idx] && bit_idx < total_bits {
                        self.dark[idx] = ((cw[bit_idx / 8] >> (7 - (bit_idx % 8))) & 1) != 0;
                        bit_idx += 1;
                    }
                }
            }
            right -= 2;
            up = !up;
        }
    }

    fn apply_mask(&mut self, mask: u8) {
        for r in 0..self.w {
            for c in 0..self.w {
                let idx = r * self.w + c;
                if self.func[idx] {
                    continue;
                }
                let flip = match mask {
                    0 => (r + c).is_multiple_of(2),
                    1 => r.is_multiple_of(2),
                    2 => c.is_multiple_of(3),
                    3 => (r + c).is_multiple_of(3),
                    4 => (r / 2 + c / 3).is_multiple_of(2),
                    5 => (r * c).is_multiple_of(2) && (r * c).is_multiple_of(3),
                    6 => ((r * c) % 2 + (r * c) % 3).is_multiple_of(2),
                    _ => (((r + c) % 2) + ((r * c) % 3)).is_multiple_of(2),
                };
                if flip {
                    self.dark[idx] = !self.dark[idx];
                }
            }
        }
    }

    fn place_format_info(&mut self, mask: u8) {
        let data = 0b01_000 | u32::from(mask & 7); // ECC-L = 01
        let mut rem = data << 10;
        for i in (10..=14).rev() {
            if ((rem >> i) & 1) != 0 {
                rem ^= 0b101_0011_0111 << (i - 10);
            }
        }
        let bits = ((data << 10) | rem) ^ 0b101_0100_0001_0010;
        for i in 0..15 {
            let bit = ((bits >> i) & 1) != 0;
            if i < 6 {
                self.dark[8 * self.w + i] = bit;
            } else if i < 8 {
                self.dark[8 * self.w + i + 1] = bit;
            } else {
                self.dark[8 * self.w + (self.w - 15 + i)] = bit;
            }
            if i < 8 {
                self.dark[(self.w - 1 - i) * self.w + 8] = bit;
            } else if i < 9 {
                self.dark[7 * self.w + 8] = bit;
            } else {
                self.dark[(14 - i) * self.w + 8] = bit;
            }
        }
    }

    fn place_version_info(&mut self, version: usize) {
        let v = version as u32;
        let mut rem = v << 12;
        for i in (12..=17).rev() {
            if ((rem >> i) & 1) != 0 {
                rem ^= 0x1F25 << (i - 12);
            }
        }
        let bits = (v << 12) | rem;
        for i in 0..18 {
            let bit = ((bits >> i) & 1) != 0;
            let (a, b) = (i / 3, self.w - 11 + (i % 3));
            self.dark[a * self.w + b] = bit;
            self.dark[b * self.w + a] = bit;
        }
    }

    fn penalty(&self) -> u32 {
        let mut score = 0u32;
        for r in 0..self.w {
            let (mut run_col, mut run_row, mut prev_c, mut prev_r) = (0u32, 0u32, false, false);
            for c in 0..self.w {
                let vr = self.dark[r * self.w + c];
                let vc = self.dark[c * self.w + r];
                if vr == prev_r {
                    run_row += 1;
                } else {
                    if run_row >= 5 {
                        score += run_row - 2;
                    }
                    run_row = 1;
                    prev_r = vr;
                }
                if vc == prev_c {
                    run_col += 1;
                } else {
                    if run_col >= 5 {
                        score += run_col - 2;
                    }
                    run_col = 1;
                    prev_c = vc;
                }
            }
            if run_row >= 5 {
                score += run_row - 2;
            }
            if run_col >= 5 {
                score += run_col - 2;
            }
        }
        for r in 0..self.w - 1 {
            for c in 0..self.w - 1 {
                let b = self.dark[r * self.w + c];
                if self.dark[r * self.w + c + 1] == b
                    && self.dark[(r + 1) * self.w + c] == b
                    && self.dark[(r + 1) * self.w + c + 1] == b
                {
                    score += 3;
                }
            }
        }
        let darks = self.dark.iter().filter(|&&x| x).count();
        let pct = (darks * 100) / (self.w * self.w);
        score += (pct.abs_diff(50) / 5) as u32 * 10;
        score
    }
}

fn push_bits(out: &mut Vec<bool>, val: u32, count: usize) {
    for i in (0..count).rev() {
        out.push(((val >> i) & 1) != 0);
    }
}

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            r ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1D;
        }
        b >>= 1;
    }
    r
}

fn rs_divisor(degree: usize) -> Vec<u8> {
    let mut poly = vec![0u8; degree];
    poly[degree - 1] = 1;
    let mut root = 1u8;
    for _ in 0..degree {
        for j in 0..degree {
            poly[j] = gf_mul(poly[j], root);
            if j + 1 < degree {
                poly[j] ^= poly[j + 1];
            }
        }
        root = gf_mul(root, 2);
    }
    poly
}

fn rs_remainder(data: &[u8], poly: &[u8]) -> Vec<u8> {
    let mut rem = vec![0u8; poly.len()];
    for &b in data {
        let factor = b ^ rem[0];
        rem.rotate_left(1);
        rem[poly.len() - 1] = 0;
        for (slot, &coeff) in rem.iter_mut().zip(poly.iter()) {
            *slot ^= gf_mul(coeff, factor);
        }
    }
    rem
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_short_and_long_relay_uris_into_valid_square_matrices() {
        let short = QrMatrix::encode(b"hush://join?code=Ab3!kZ").unwrap();
        assert_eq!(short.width, 25);
        assert_eq!(short.modules.len(), 25 * 25);
        let uri = "hush://relay?addr=203.0.113.10:3478&cbr=1&key=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef&mode=zero-trace&v=4&cs=1234abcd";
        let qr = QrMatrix::encode(uri.as_bytes()).unwrap();
        assert!(qr.width >= 41);
        assert_eq!(qr.modules.len(), qr.width * qr.width);
        let (side, rgba) = qr.render_rgba(240);
        assert_eq!(rgba.len(), (side as usize) * (side as usize) * 4);
    }
}
