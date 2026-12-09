#![forbid(unsafe_code)]

use core::fmt;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const N: usize = 256;
pub const Q: u16 = 3329;
const Q_I16: i16 = 3329;
const Q_I32: i32 = 3329;
const QINV_I16: i16 = -3327;
const MONT_R2: i16 = 1353;
const INV128_MONT2: i16 = 1441;
#[cfg(test)]
const INV128_MONT1: i16 = 512;

pub const K: usize = 4;
pub const ETA1: usize = 2;
pub const ETA2: usize = 2;
pub const DU: usize = 11;
pub const DV: usize = 5;

pub const DK_PKE_BYTES: usize = 384 * K;
pub const EK_BYTES: usize = 384 * K + 32;
pub const DK_BYTES: usize = 768 * K + 96;
pub const CT_BYTES: usize = 32 * (DU * K + DV);
pub const SS_BYTES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqError {
    InvalidEncapsulationKey,
    InvalidDecapsulationKey,
    InvalidLength,
    EntropyFailure,
}

impl fmt::Display for PqError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEncapsulationKey => {
                write!(f, "ML-KEM-1024 encapsulation key failed §7.2 modulus check")
            }
            Self::InvalidDecapsulationKey => {
                write!(f, "ML-KEM-1024 decapsulation key failed §7.3 hash check")
            }
            Self::InvalidLength => write!(f, "invalid ML-KEM-1024 buffer length"),
            Self::EntropyFailure => write!(f, "CSPRNG entropy source failure"),
        }
    }
}

impl std::error::Error for PqError {}

pub trait EntropySource {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), PqError>;
}

#[derive(Default, Clone, Copy)]
pub struct OsEntropy;

impl EntropySource for OsEntropy {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), PqError> {
        getrandom::fill(dest).map_err(|_| PqError::EntropyFailure)
    }
}

const KECCAK_RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const fn build_keccak_pi_rho() -> ([usize; 24], [u32; 24]) {
    let mut pi = [0usize; 24];
    let mut rho = [0u32; 24];
    let mut x = 1usize;
    let mut y = 0usize;
    let mut t = 0usize;
    while t < 24 {
        let next_x = y;
        let next_y = (2 * x + 3 * y) % 5;
        pi[t] = next_x + 5 * next_y;
        rho[t] = ((((t + 1) * (t + 2)) / 2) % 64) as u32;
        x = next_x;
        y = next_y;
        t += 1;
    }
    (pi, rho)
}

const KECCAK_PI_RHO: ([usize; 24], [u32; 24]) = build_keccak_pi_rho();
const KECCAK_PI: [usize; 24] = KECCAK_PI_RHO.0;
const KECCAK_RHO: [u32; 24] = KECCAK_PI_RHO.1;

#[inline]
fn keccak_f1600(state: &mut [u64; 25]) {
    for &rc in &KECCAK_RC {
        let c0 = state[0] ^ state[5] ^ state[10] ^ state[15] ^ state[20];
        let c1 = state[1] ^ state[6] ^ state[11] ^ state[16] ^ state[21];
        let c2 = state[2] ^ state[7] ^ state[12] ^ state[17] ^ state[22];
        let c3 = state[3] ^ state[8] ^ state[13] ^ state[18] ^ state[23];
        let c4 = state[4] ^ state[9] ^ state[14] ^ state[19] ^ state[24];

        let d0 = c4 ^ c1.rotate_left(1);
        let d1 = c0 ^ c2.rotate_left(1);
        let d2 = c1 ^ c3.rotate_left(1);
        let d3 = c2 ^ c4.rotate_left(1);
        let d4 = c3 ^ c0.rotate_left(1);

        let mut row = 0;
        while row < 25 {
            state[row] ^= d0;
            state[row + 1] ^= d1;
            state[row + 2] ^= d2;
            state[row + 3] ^= d3;
            state[row + 4] ^= d4;
            row += 5;
        }

        let mut current = state[1];
        let mut t = 0;
        while t < 24 {
            let dst = KECCAK_PI[t];
            let temp = state[dst];
            state[dst] = current.rotate_left(KECCAK_RHO[t]);
            current = temp;
            t += 1;
        }

        let mut row = 0;
        while row < 25 {
            let t0 = state[row];
            let t1 = state[row + 1];
            let t2 = state[row + 2];
            let t3 = state[row + 3];
            let t4 = state[row + 4];
            state[row] = t0 ^ ((!t1) & t2);
            state[row + 1] = t1 ^ ((!t2) & t3);
            state[row + 2] = t2 ^ ((!t3) & t4);
            state[row + 3] = t3 ^ ((!t4) & t0);
            state[row + 4] = t4 ^ ((!t0) & t1);
            row += 5;
        }

        state[0] ^= rc;
    }
}

#[derive(Clone)]
struct KeccakSponge<const RATE: usize, const DOMAIN: u8> {
    state: [u64; 25],
    pos: usize,
    finalized: bool,
}

impl<const RATE: usize, const DOMAIN: u8> Drop for KeccakSponge<RATE, DOMAIN> {
    fn drop(&mut self) {
        self.state.zeroize();
        self.pos = 0;
    }
}

impl<const RATE: usize, const DOMAIN: u8> KeccakSponge<RATE, DOMAIN> {
    const LANES: usize = RATE / 8;

    #[inline]
    const fn new() -> Self {
        Self {
            state: [0u64; 25],
            pos: 0,
            finalized: false,
        }
    }

    #[inline(always)]
    fn xor_byte(&mut self, idx: usize, val: u8) {
        self.state[idx >> 3] ^= (val as u64) << ((idx & 7) * 8);
    }

    #[inline(always)]
    fn read_byte(&self, idx: usize) -> u8 {
        ((self.state[idx >> 3] >> ((idx & 7) * 8)) & 0xFF) as u8
    }

    fn absorb(&mut self, mut input: &[u8]) {
        debug_assert!(!self.finalized);
        if self.pos != 0 {
            let take = (RATE - self.pos).min(input.len());
            for &b in &input[..take] {
                self.xor_byte(self.pos, b);
                self.pos += 1;
            }
            input = &input[take..];
            if self.pos < RATE {
                return;
            }
            keccak_f1600(&mut self.state);
            self.pos = 0;
        }

        while input.len() >= RATE {
            for lane in 0..Self::LANES {
                let off = lane * 8;
                let word = u64::from_le_bytes([
                    input[off],
                    input[off + 1],
                    input[off + 2],
                    input[off + 3],
                    input[off + 4],
                    input[off + 5],
                    input[off + 6],
                    input[off + 7],
                ]);
                self.state[lane] ^= word;
            }
            keccak_f1600(&mut self.state);
            input = &input[RATE..];
        }

        let full_lanes = input.len() / 8;
        for lane in 0..full_lanes {
            let off = lane * 8;
            let word = u64::from_le_bytes([
                input[off],
                input[off + 1],
                input[off + 2],
                input[off + 3],
                input[off + 4],
                input[off + 5],
                input[off + 6],
                input[off + 7],
            ]);
            self.state[lane] ^= word;
        }
        self.pos = full_lanes * 8;
        for &b in &input[self.pos..] {
            self.xor_byte(self.pos, b);
            self.pos += 1;
        }
    }

    #[inline]
    fn finalize(&mut self) {
        if !self.finalized {
            self.xor_byte(self.pos, DOMAIN);
            self.xor_byte(RATE - 1, 0x80);
            keccak_f1600(&mut self.state);
            self.pos = 0;
            self.finalized = true;
        }
    }

    fn squeeze(&mut self, mut out: &mut [u8]) {
        self.finalize();
        while !out.is_empty() {
            if self.pos == RATE {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
            if self.pos == 0 && out.len() >= RATE {
                for lane in 0..Self::LANES {
                    out[lane * 8..lane * 8 + 8].copy_from_slice(&self.state[lane].to_le_bytes());
                }
                self.pos = RATE;
                out = &mut out[RATE..];
            } else if self.pos == 0 && out.len() >= 8 {
                let full_lanes = out.len() / 8;
                for lane in 0..full_lanes {
                    out[lane * 8..lane * 8 + 8].copy_from_slice(&self.state[lane].to_le_bytes());
                }
                self.pos = full_lanes * 8;
                out = &mut out[self.pos..];
            } else {
                let take = (RATE - self.pos).min(out.len());
                for b in &mut out[..take] {
                    *b = self.read_byte(self.pos);
                    self.pos += 1;
                }
                out = &mut out[take..];
            }
        }
    }
}

pub fn sha3_256(parts: &[&[u8]]) -> [u8; 32] {
    let mut sponge = KeccakSponge::<136, 0x06>::new();
    for p in parts {
        sponge.absorb(p);
    }
    let mut out = [0u8; 32];
    sponge.squeeze(&mut out);
    out
}

pub fn sha3_512(parts: &[&[u8]]) -> [u8; 64] {
    let mut sponge = KeccakSponge::<72, 0x06>::new();
    for p in parts {
        sponge.absorb(p);
    }
    let mut out = [0u8; 64];
    sponge.squeeze(&mut out);
    out
}

pub struct Shake128 {
    inner: KeccakSponge<168, 0x1F>,
}

impl Shake128 {
    pub fn new() -> Self {
        Self {
            inner: KeccakSponge::new(),
        }
    }

    pub fn absorb(&mut self, data: &[u8]) {
        self.inner.absorb(data);
    }

    pub fn squeeze(&mut self, out: &mut [u8]) {
        self.inner.squeeze(out);
    }
}

impl Default for Shake128 {
    fn default() -> Self {
        Self::new()
    }
}

pub struct Shake256 {
    inner: KeccakSponge<136, 0x1F>,
}

impl Shake256 {
    pub fn new() -> Self {
        Self {
            inner: KeccakSponge::new(),
        }
    }

    pub fn absorb(&mut self, data: &[u8]) {
        self.inner.absorb(data);
    }

    pub fn squeeze(&mut self, out: &mut [u8]) {
        self.inner.squeeze(out);
    }
}

impl Default for Shake256 {
    fn default() -> Self {
        Self::new()
    }
}

pub fn shake256_fill(parts: &[&[u8]], out: &mut [u8]) {
    let mut xof = Shake256::new();
    for p in parts {
        xof.absorb(p);
    }
    xof.squeeze(out);
}

type Poly = [i16; N];

const fn bit_rev_7(x: usize) -> u32 {
    ((x as u8).reverse_bits() >> 1) as u32
}

const fn const_mod_pow(mut base: u32, mut exp: u32) -> u32 {
    let mut acc = 1u32;
    while exp > 0 {
        if (exp & 1) == 1 {
            acc = (acc * base) % (Q as u32);
        }
        base = (base * base) % (Q as u32);
        exp >>= 1;
    }
    acc
}

const fn to_mont_centered(x: u32) -> i16 {
    let m = ((x as u64 * 65_536) % (Q as u64)) as i32;
    if m > 1664 {
        (m - Q_I32) as i16
    } else {
        m as i16
    }
}

const fn build_ntt_zetas_mont() -> [i16; 128] {
    let mut table = [0i16; 128];
    let mut i = 0;
    while i < 128 {
        table[i] = to_mont_centered(const_mod_pow(17, bit_rev_7(i)));
        i += 1;
    }
    table
}

const fn build_base_gammas_mont() -> [i16; 128] {
    let mut table = [0i16; 128];
    let mut i = 0;
    while i < 128 {
        table[i] = to_mont_centered(const_mod_pow(17, 2 * bit_rev_7(i) + 1));
        i += 1;
    }
    table
}

const NTT_ZETAS_MONT: [i16; 128] = build_ntt_zetas_mont();
const BASE_GAMMAS_MONT: [i16; 128] = build_base_gammas_mont();

#[inline(always)]
fn montgomery_reduce(a: i32) -> i16 {
    let t = (a as i16).wrapping_mul(QINV_I16);
    ((a - (t as i32) * Q_I32) >> 16) as i16
}

#[inline(always)]
fn fqmul(a: i16, b: i16) -> i16 {
    montgomery_reduce((a as i32) * (b as i32))
}

#[inline(always)]
fn barrett_reduce_i16(a: i16) -> i16 {
    const V: i32 = 20_159;
    let t = ((V * (a as i32) + (1 << 25)) >> 26) as i16;
    a.wrapping_sub(t.wrapping_mul(Q_I16))
}

#[inline(always)]
fn canonicalize_i16(a: i16) -> u16 {
    let r = barrett_reduce_i16(a);
    let is_neg = Choice::from(((r >> 15) & 1) as u8);
    let pos = r as u16;
    let shifted = (r + Q_I16) as u16;
    u16::conditional_select(&pos, &shifted, is_neg)
}

#[inline]
fn poly_tomont(f: &mut Poly) {
    for c in f.iter_mut() {
        *c = fqmul(*c, MONT_R2);
    }
}

#[inline]
fn poly_reduce(f: &mut Poly) {
    for c in f.iter_mut() {
        *c = barrett_reduce_i16(*c);
    }
}

fn poly_ntt(f: &mut Poly) {
    let mut k = 1usize;
    let mut len = 128usize;
    while len >= 2 {
        let mut start = 0usize;
        while start < N {
            let zeta = NTT_ZETAS_MONT[k];
            k += 1;
            for j in start..(start + len) {
                let t = fqmul(zeta, f[j + len]);
                let a = f[j];
                f[j + len] = a - t;
                f[j] = a + t;
            }
            start += 2 * len;
        }
        len >>= 1;
    }
    poly_reduce(f);
}

fn poly_inv_ntt_scaled(f: &mut Poly, final_scale: i16) {
    let mut k = 127usize;
    let mut len = 2usize;
    while len <= 128 {
        let mut start = 0usize;
        while start < N {
            let zeta = NTT_ZETAS_MONT[k];
            k = k.saturating_sub(1);
            for j in start..(start + len) {
                let t = f[j];
                let b = f[j + len];
                f[j] = barrett_reduce_i16(t + b);
                f[j + len] = fqmul(zeta, b - t);
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    for c in f.iter_mut() {
        *c = fqmul(*c, final_scale);
    }
}

#[inline]
fn poly_basemul_acc_mont(acc: &mut Poly, f: &Poly, g: &Poly) {
    for i in 0..128 {
        let a0 = f[2 * i];
        let a1 = f[2 * i + 1];
        let b0 = g[2 * i];
        let b1 = g[2 * i + 1];
        let gamma = BASE_GAMMAS_MONT[i];

        let mut r0 = fqmul(a1, b1);
        r0 = fqmul(r0, gamma);
        r0 += fqmul(a0, b0);

        let r1 = fqmul(a0, b1) + fqmul(a1, b0);

        acc[2 * i] = barrett_reduce_i16(acc[2 * i] + r0);
        acc[2 * i + 1] = barrett_reduce_i16(acc[2 * i + 1] + r1);
    }
}

#[inline]
fn poly_add_assign(dst: &mut Poly, rhs: &Poly) {
    for i in 0..N {
        dst[i] = barrett_reduce_i16(dst[i] + rhs[i]);
    }
}

#[inline]
fn poly_sub(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0i16; N];
    for i in 0..N {
        out[i] = barrett_reduce_i16(a[i] - b[i]);
    }
    out
}

#[inline(always)]
fn compress_coeff(d: usize, x_signed: i16) -> u16 {
    let x = canonicalize_i16(x_signed) as u64;
    let num = (x << d) + 1664;
    let q_approx = (num * 20_642_679) >> 36;
    (q_approx & ((1u64 << d) - 1)) as u16
}

#[inline(always)]
fn decompress_coeff(d: usize, y: u16) -> i16 {
    (((y as u32) * (Q as u32) + (1u32 << (d - 1))) >> d) as i16
}

fn byte_encode_12(poly: &Poly, out: &mut [u8]) {
    debug_assert_eq!(out.len(), 384);
    for i in 0..128 {
        let c0 = canonicalize_i16(poly[2 * i]);
        let c1 = canonicalize_i16(poly[2 * i + 1]);
        out[3 * i] = c0 as u8;
        out[3 * i + 1] = ((c0 >> 8) as u8) | (((c1 & 0x0F) as u8) << 4);
        out[3 * i + 2] = (c1 >> 4) as u8;
    }
}

fn byte_decode_12_checked(input: &[u8]) -> Result<Poly, PqError> {
    debug_assert_eq!(input.len(), 384);
    let mut poly = [0i16; N];
    let mut any_invalid = Choice::from(0u8);
    for i in 0..128 {
        let b0 = input[3 * i] as u16;
        let b1 = input[3 * i + 1] as u16;
        let b2 = input[3 * i + 2] as u16;
        let c0 = b0 | ((b1 & 0x0F) << 8);
        let c1 = (b1 >> 4) | (b2 << 4);
        let bad0 = Choice::from(((3328u32.wrapping_sub(c0 as u32)) >> 31) as u8);
        let bad1 = Choice::from(((3328u32.wrapping_sub(c1 as u32)) >> 31) as u8);
        any_invalid |= bad0 | bad1;
        poly[2 * i] = c0 as i16;
        poly[2 * i + 1] = c1 as i16;
    }
    if bool::from(any_invalid) {
        Err(PqError::InvalidEncapsulationKey)
    } else {
        Ok(poly)
    }
}

fn byte_decode_12_mod_q(input: &[u8]) -> Poly {
    debug_assert_eq!(input.len(), 384);
    let mut poly = [0i16; N];
    for i in 0..128 {
        let b0 = input[3 * i] as u16;
        let b1 = input[3 * i + 1] as u16;
        let b2 = input[3 * i + 2] as u16;
        let c0 = (b0 | ((b1 & 0x0F) << 8)) as i16;
        let c1 = ((b1 >> 4) | (b2 << 4)) as i16;
        poly[2 * i] = barrett_reduce_i16(c0);
        poly[2 * i + 1] = barrett_reduce_i16(c1);
    }
    poly
}

fn poly_compress_encode_11(poly: &Poly, out: &mut [u8]) {
    debug_assert_eq!(out.len(), 352);
    for i in 0..32 {
        let base = i * 8;
        let c0 = compress_coeff(11, poly[base]);
        let c1 = compress_coeff(11, poly[base + 1]);
        let c2 = compress_coeff(11, poly[base + 2]);
        let c3 = compress_coeff(11, poly[base + 3]);
        let c4 = compress_coeff(11, poly[base + 4]);
        let c5 = compress_coeff(11, poly[base + 5]);
        let c6 = compress_coeff(11, poly[base + 6]);
        let c7 = compress_coeff(11, poly[base + 7]);

        let o = i * 11;
        out[o] = c0 as u8;
        out[o + 1] = ((c0 >> 8) | (c1 << 3)) as u8;
        out[o + 2] = ((c1 >> 5) | (c2 << 6)) as u8;
        out[o + 3] = (c2 >> 2) as u8;
        out[o + 4] = ((c2 >> 10) | (c3 << 1)) as u8;
        out[o + 5] = ((c3 >> 7) | (c4 << 4)) as u8;
        out[o + 6] = ((c4 >> 4) | (c5 << 7)) as u8;
        out[o + 7] = (c5 >> 1) as u8;
        out[o + 8] = ((c5 >> 9) | (c6 << 2)) as u8;
        out[o + 9] = ((c6 >> 6) | (c7 << 5)) as u8;
        out[o + 10] = (c7 >> 3) as u8;
    }
}

fn poly_decode_decompress_11(input: &[u8]) -> Poly {
    debug_assert_eq!(input.len(), 352);
    let mut poly = [0i16; N];
    for i in 0..32 {
        let b = &input[i * 11..i * 11 + 11];
        let base = i * 8;
        let c0 = ((b[0] as u16) | ((b[1] as u16) << 8)) & 0x7FF;
        let c1 = (((b[1] >> 3) as u16) | ((b[2] as u16) << 5)) & 0x7FF;
        let c2 = (((b[2] >> 6) as u16) | ((b[3] as u16) << 2) | ((b[4] as u16) << 10)) & 0x7FF;
        let c3 = (((b[4] >> 1) as u16) | ((b[5] as u16) << 7)) & 0x7FF;
        let c4 = (((b[5] >> 4) as u16) | ((b[6] as u16) << 4)) & 0x7FF;
        let c5 = (((b[6] >> 7) as u16) | ((b[7] as u16) << 1) | ((b[8] as u16) << 9)) & 0x7FF;
        let c6 = (((b[8] >> 2) as u16) | ((b[9] as u16) << 6)) & 0x7FF;
        let c7 = (((b[9] >> 5) as u16) | ((b[10] as u16) << 3)) & 0x7FF;

        poly[base] = decompress_coeff(11, c0);
        poly[base + 1] = decompress_coeff(11, c1);
        poly[base + 2] = decompress_coeff(11, c2);
        poly[base + 3] = decompress_coeff(11, c3);
        poly[base + 4] = decompress_coeff(11, c4);
        poly[base + 5] = decompress_coeff(11, c5);
        poly[base + 6] = decompress_coeff(11, c6);
        poly[base + 7] = decompress_coeff(11, c7);
    }
    poly
}

fn poly_compress_encode_5(poly: &Poly, out: &mut [u8]) {
    debug_assert_eq!(out.len(), 160);
    for i in 0..32 {
        let base = i * 8;
        let c0 = compress_coeff(5, poly[base]);
        let c1 = compress_coeff(5, poly[base + 1]);
        let c2 = compress_coeff(5, poly[base + 2]);
        let c3 = compress_coeff(5, poly[base + 3]);
        let c4 = compress_coeff(5, poly[base + 4]);
        let c5 = compress_coeff(5, poly[base + 5]);
        let c6 = compress_coeff(5, poly[base + 6]);
        let c7 = compress_coeff(5, poly[base + 7]);

        let o = i * 5;
        out[o] = (c0 | (c1 << 5)) as u8;
        out[o + 1] = ((c1 >> 3) | (c2 << 2) | (c3 << 7)) as u8;
        out[o + 2] = ((c3 >> 1) | (c4 << 4)) as u8;
        out[o + 3] = ((c4 >> 4) | (c5 << 1) | (c6 << 6)) as u8;
        out[o + 4] = ((c6 >> 2) | (c7 << 3)) as u8;
    }
}

fn poly_decode_decompress_5(input: &[u8]) -> Poly {
    debug_assert_eq!(input.len(), 160);
    let mut poly = [0i16; N];
    for i in 0..32 {
        let b = &input[i * 5..i * 5 + 5];
        let base = i * 8;
        let c0 = (b[0] as u16) & 0x1F;
        let c1 = (((b[0] >> 5) as u16) | ((b[1] as u16) << 3)) & 0x1F;
        let c2 = ((b[1] >> 2) as u16) & 0x1F;
        let c3 = (((b[1] >> 7) as u16) | ((b[2] as u16) << 1)) & 0x1F;
        let c4 = (((b[2] >> 4) as u16) | ((b[3] as u16) << 4)) & 0x1F;
        let c5 = ((b[3] >> 1) as u16) & 0x1F;
        let c6 = (((b[3] >> 6) as u16) | ((b[4] as u16) << 2)) & 0x1F;
        let c7 = ((b[4] >> 3) as u16) & 0x1F;

        poly[base] = decompress_coeff(5, c0);
        poly[base + 1] = decompress_coeff(5, c1);
        poly[base + 2] = decompress_coeff(5, c2);
        poly[base + 3] = decompress_coeff(5, c3);
        poly[base + 4] = decompress_coeff(5, c4);
        poly[base + 5] = decompress_coeff(5, c5);
        poly[base + 6] = decompress_coeff(5, c6);
        poly[base + 7] = decompress_coeff(5, c7);
    }
    poly
}

fn poly_compress_encode_1(poly: &Poly, out: &mut [u8; 32]) {
    for i in 0..32 {
        let mut byte = 0u8;
        for b in 0..8 {
            byte |= (compress_coeff(1, poly[8 * i + b]) as u8) << b;
        }
        out[i] = byte;
    }
}

fn poly_decode_decompress_1(msg: &[u8; 32]) -> Poly {
    let mut poly = [0i16; N];
    for i in 0..32 {
        let byte = msg[i];
        for b in 0..8 {
            let bit = Choice::from((byte >> b) & 1);
            poly[8 * i + b] = i16::conditional_select(&0i16, &1665i16, bit);
        }
    }
    poly
}

fn sample_ntt(rho: &[u8; 32], idx1: u8, idx2: u8) -> Poly {
    let mut xof = Shake128::new();
    xof.absorb(rho);
    xof.absorb(&[idx1, idx2]);

    let mut a_hat = [0i16; N];
    let mut block = [0u8; 168];
    let mut j = 0usize;
    while j < N {
        xof.squeeze(&mut block);
        let mut pos = 0usize;
        while pos < 168 && j < N {
            let d1 = (block[pos] as u16) | (((block[pos + 1] & 0x0F) as u16) << 8);
            let d2 = ((block[pos + 1] >> 4) as u16) | ((block[pos + 2] as u16) << 4);
            pos += 3;
            if d1 < Q {
                a_hat[j] = d1 as i16;
                j += 1;
            }
            if j < N && d2 < Q {
                a_hat[j] = d2 as i16;
                j += 1;
            }
        }
    }
    a_hat
}

#[inline]
fn prf_eta2(seed: &[u8; 32], nonce: u8, out: &mut [u8; 64 * ETA1]) {
    shake256_fill(&[seed, &[nonce]], out);
}

fn sample_poly_cbd_2(bytes: &[u8; 128]) -> Poly {
    let mut poly = [0i16; N];
    for i in 0..128 {
        let b = bytes[i];
        let a0 = ((b & 1) + ((b >> 1) & 1)) as i16;
        let b0 = (((b >> 2) & 1) + ((b >> 3) & 1)) as i16;
        poly[2 * i] = a0 - b0;

        let a1 = (((b >> 4) & 1) + ((b >> 5) & 1)) as i16;
        let b1 = (((b >> 6) & 1) + ((b >> 7) & 1)) as i16;
        poly[2 * i + 1] = a1 - b1;
    }
    poly
}

fn kpke_keygen(d: &[u8; 32]) -> ([u8; EK_BYTES], [u8; DK_PKE_BYTES]) {
    let mut g_out = sha3_512(&[d, &[K as u8]]);
    let mut rho = [0u8; 32];
    let mut sigma = [0u8; 32];
    rho.copy_from_slice(&g_out[0..32]);
    sigma.copy_from_slice(&g_out[32..64]);
    g_out.zeroize();

    let mut prf_buf = [0u8; 128];
    let mut s_hat = [[0i16; N]; K];
    let mut e_hat = [[0i16; N]; K];
    let mut nonce = 0u8;

    for slot in &mut s_hat {
        prf_eta2(&sigma, nonce, &mut prf_buf);
        nonce += 1;
        *slot = sample_poly_cbd_2(&prf_buf);
        poly_ntt(slot);
    }
    for slot in &mut e_hat {
        prf_eta2(&sigma, nonce, &mut prf_buf);
        nonce += 1;
        *slot = sample_poly_cbd_2(&prf_buf);
        poly_ntt(slot);
    }
    prf_buf.zeroize();
    sigma.zeroize();

    let mut ek_pke = [0u8; EK_BYTES];
    let mut dk_pke = [0u8; DK_PKE_BYTES];

    for i in 0..K {
        let mut acc = [0i16; N];
        for j in 0..K {
            let a_ij = sample_ntt(&rho, j as u8, i as u8);
            poly_basemul_acc_mont(&mut acc, &a_ij, &s_hat[j]);
        }
        poly_tomont(&mut acc);
        poly_add_assign(&mut acc, &e_hat[i]);
        byte_encode_12(&acc, &mut ek_pke[i * 384..(i + 1) * 384]);
        byte_encode_12(&s_hat[i], &mut dk_pke[i * 384..(i + 1) * 384]);
    }
    ek_pke[1536..1568].copy_from_slice(&rho);

    s_hat.zeroize();
    e_hat.zeroize();
    (ek_pke, dk_pke)
}

fn kpke_encrypt_validated(ek: &[u8; EK_BYTES], msg: &[u8; 32], rand_coins: &[u8; 32]) -> [u8; CT_BYTES] {
    let mut t_hat = [[0i16; N]; K];
    for i in 0..K {
        t_hat[i] = byte_decode_12_mod_q(&ek[i * 384..(i + 1) * 384]);
    }
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&ek[1536..1568]);

    let mut prf_buf = [0u8; 128];
    let mut y_hat = [[0i16; N]; K];
    let mut e1 = [[0i16; N]; K];
    let mut nonce = 0u8;

    for slot in &mut y_hat {
        prf_eta2(rand_coins, nonce, &mut prf_buf);
        nonce += 1;
        *slot = sample_poly_cbd_2(&prf_buf);
        poly_ntt(slot);
    }
    for slot in &mut e1 {
        prf_eta2(rand_coins, nonce, &mut prf_buf);
        nonce += 1;
        *slot = sample_poly_cbd_2(&prf_buf);
    }
    prf_eta2(rand_coins, nonce, &mut prf_buf);
    let mut e2 = sample_poly_cbd_2(&prf_buf);
    prf_buf.zeroize();

    let mut ct = [0u8; CT_BYTES];
    for i in 0..K {
        let mut acc = [0i16; N];
        for j in 0..K {
            let a_t_ij = sample_ntt(&rho, i as u8, j as u8);
            poly_basemul_acc_mont(&mut acc, &a_t_ij, &y_hat[j]);
        }
        poly_inv_ntt_scaled(&mut acc, INV128_MONT2);
        poly_add_assign(&mut acc, &e1[i]);
        poly_compress_encode_11(&acc, &mut ct[i * 352..(i + 1) * 352]);
    }

    let mut mu = poly_decode_decompress_1(msg);
    let mut v_acc = [0i16; N];
    for i in 0..K {
        poly_basemul_acc_mont(&mut v_acc, &t_hat[i], &y_hat[i]);
    }
    poly_inv_ntt_scaled(&mut v_acc, INV128_MONT2);
    poly_add_assign(&mut v_acc, &e2);
    poly_add_assign(&mut v_acc, &mu);
    poly_compress_encode_5(&v_acc, &mut ct[1408..1568]);

    y_hat.zeroize();
    e1.zeroize();
    e2.zeroize();
    mu.zeroize();
    ct
}

fn kpke_decrypt(dk_pke: &[u8; DK_PKE_BYTES], ct: &[u8; CT_BYTES]) -> [u8; 32] {
    let mut inner = [0i16; N];
    for i in 0..K {
        let mut u_hat_i = poly_decode_decompress_11(&ct[i * 352..(i + 1) * 352]);
        poly_ntt(&mut u_hat_i);
        let mut s_hat_i = byte_decode_12_mod_q(&dk_pke[i * 384..(i + 1) * 384]);
        poly_basemul_acc_mont(&mut inner, &s_hat_i, &u_hat_i);
        s_hat_i.zeroize();
    }
    poly_inv_ntt_scaled(&mut inner, INV128_MONT2);
    let v = poly_decode_decompress_5(&ct[1408..1568]);
    let mut w = poly_sub(&v, &inner);
    inner.zeroize();

    let mut msg = [0u8; 32];
    poly_compress_encode_1(&w, &mut msg);
    w.zeroize();
    msg
}

#[derive(Clone, PartialEq, Eq)]
pub struct MlKem1024EncapsKey {
    bytes: [u8; EK_BYTES],
}

impl MlKem1024EncapsKey {
    pub fn from_bytes(raw: &[u8]) -> Result<Self, PqError> {
        if raw.len() != EK_BYTES {
            return Err(PqError::InvalidLength);
        }
        let mut bytes = [0u8; EK_BYTES];
        bytes.copy_from_slice(raw);
        for i in 0..K {
            let _ = byte_decode_12_checked(&bytes[i * 384..(i + 1) * 384])?;
        }
        Ok(Self { bytes })
    }

    pub fn as_bytes(&self) -> &[u8; EK_BYTES] {
        &self.bytes
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MlKem1024DecapsKey {
    bytes: [u8; DK_BYTES],
}

impl MlKem1024DecapsKey {
    pub fn from_bytes(raw: &[u8]) -> Result<Self, PqError> {
        with_scrubbed_stack(|| Self::from_bytes_unscrubbed(raw))
    }

    fn from_bytes_unscrubbed(raw: &[u8]) -> Result<Self, PqError> {
        if raw.len() != DK_BYTES {
            return Err(PqError::InvalidLength);
        }
        let expected_h = sha3_256(&[&raw[DK_PKE_BYTES..DK_PKE_BYTES + EK_BYTES]]);
        let stored_h = &raw[DK_PKE_BYTES + EK_BYTES..DK_PKE_BYTES + EK_BYTES + 32];
        if !bool::from(expected_h.ct_eq(stored_h)) {
            return Err(PqError::InvalidDecapsulationKey);
        }
        let mut bytes = [0u8; DK_BYTES];
        bytes.copy_from_slice(raw);
        Ok(Self { bytes })
    }

    pub fn as_bytes(&self) -> &[u8; DK_BYTES] {
        &self.bytes
    }

    pub fn encapsulation_key(&self) -> MlKem1024EncapsKey {
        let mut ek = [0u8; EK_BYTES];
        ek.copy_from_slice(&self.bytes[DK_PKE_BYTES..DK_PKE_BYTES + EK_BYTES]);
        MlKem1024EncapsKey { bytes: ek }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct MlKem1024Ciphertext {
    bytes: [u8; CT_BYTES],
}

impl MlKem1024Ciphertext {
    pub fn from_bytes(raw: &[u8]) -> Result<Self, PqError> {
        if raw.len() != CT_BYTES {
            return Err(PqError::InvalidLength);
        }
        let mut bytes = [0u8; CT_BYTES];
        bytes.copy_from_slice(raw);
        Ok(Self { bytes })
    }

    pub fn as_bytes(&self) -> &[u8; CT_BYTES] {
        &self.bytes
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MlKem1024SharedSecret {
    bytes: [u8; SS_BYTES],
}

impl MlKem1024SharedSecret {
    pub fn as_bytes(&self) -> &[u8; SS_BYTES] {
        &self.bytes
    }

    pub fn constant_time_eq(&self, other: &Self) -> bool {
        bool::from(self.bytes.ct_eq(&other.bytes))
    }
}

const STACK_SCRUB_WORDS: usize = if cfg!(debug_assertions) { 8192 } else { 4096 };

struct StackScrub;

impl Drop for StackScrub {
    fn drop(&mut self) {
        scrub_stack();
    }
}

#[inline(never)]
fn scrub_stack() {
    let mut area = [0u64; STACK_SCRUB_WORDS];
    area.zeroize();
}

#[inline(never)]
fn call_below<R>(operation: impl FnOnce() -> R) -> R {
    operation()
}

fn with_scrubbed_stack<R>(operation: impl FnOnce() -> R) -> R {
    let _scrub = StackScrub;
    call_below(operation)
}

pub fn mlkem1024_keygen_internal(
    d: &[u8; 32],
    z: &[u8; 32],
) -> (MlKem1024EncapsKey, MlKem1024DecapsKey) {
    with_scrubbed_stack(|| keygen_unscrubbed(d, z))
}

fn keygen_unscrubbed(d: &[u8; 32], z: &[u8; 32]) -> (MlKem1024EncapsKey, MlKem1024DecapsKey) {
    let (ek_pke, mut dk_pke) = kpke_keygen(d);
    let h_ek = sha3_256(&[&ek_pke]);

    let mut dk = [0u8; DK_BYTES];
    dk[0..1536].copy_from_slice(&dk_pke);
    dk[1536..3104].copy_from_slice(&ek_pke);
    dk[3104..3136].copy_from_slice(&h_ek);
    dk[3136..3168].copy_from_slice(z);
    dk_pke.zeroize();

    (
        MlKem1024EncapsKey { bytes: ek_pke },
        MlKem1024DecapsKey { bytes: dk },
    )
}

pub fn mlkem1024_keygen<R: EntropySource>(
    rng: &mut R,
) -> Result<(MlKem1024EncapsKey, MlKem1024DecapsKey), PqError> {
    let mut d = [0u8; 32];
    let mut z = [0u8; 32];
    rng.fill_bytes(&mut d)?;
    rng.fill_bytes(&mut z)?;
    let pair = mlkem1024_keygen_internal(&d, &z);
    d.zeroize();
    z.zeroize();
    Ok(pair)
}

pub fn mlkem1024_encaps_internal(
    ek: &MlKem1024EncapsKey,
    m: &[u8; 32],
) -> (MlKem1024Ciphertext, MlKem1024SharedSecret) {
    with_scrubbed_stack(|| encaps_unscrubbed(ek, m))
}

fn encaps_unscrubbed(
    ek: &MlKem1024EncapsKey,
    m: &[u8; 32],
) -> (MlKem1024Ciphertext, MlKem1024SharedSecret) {
    let h_ek = sha3_256(&[ek.as_bytes()]);
    let mut kr = sha3_512(&[m, &h_ek]);

    let mut k_shared = [0u8; 32];
    let mut r_coins = [0u8; 32];
    k_shared.copy_from_slice(&kr[0..32]);
    r_coins.copy_from_slice(&kr[32..64]);
    kr.zeroize();

    let ct = kpke_encrypt_validated(ek.as_bytes(), m, &r_coins);
    r_coins.zeroize();

    (
        MlKem1024Ciphertext { bytes: ct },
        MlKem1024SharedSecret { bytes: k_shared },
    )
}

pub fn mlkem1024_encaps<R: EntropySource>(
    ek: &MlKem1024EncapsKey,
    rng: &mut R,
) -> Result<(MlKem1024Ciphertext, MlKem1024SharedSecret), PqError> {
    let mut m = [0u8; 32];
    rng.fill_bytes(&mut m)?;
    let res = mlkem1024_encaps_internal(ek, &m);
    m.zeroize();
    Ok(res)
}

pub fn mlkem1024_decaps(
    dk: &MlKem1024DecapsKey,
    ct: &MlKem1024Ciphertext,
) -> MlKem1024SharedSecret {
    with_scrubbed_stack(|| decaps_unscrubbed(dk, ct))
}

fn decaps_unscrubbed(dk: &MlKem1024DecapsKey, ct: &MlKem1024Ciphertext) -> MlKem1024SharedSecret {
    let mut dk_pke = [0u8; DK_PKE_BYTES];
    let mut ek_pke = [0u8; EK_BYTES];
    let mut h_ek = [0u8; 32];
    let mut z = [0u8; 32];

    dk_pke.copy_from_slice(&dk.bytes[0..1536]);
    ek_pke.copy_from_slice(&dk.bytes[1536..3104]);
    h_ek.copy_from_slice(&dk.bytes[3104..3136]);
    z.copy_from_slice(&dk.bytes[3136..3168]);

    let mut m_prime = kpke_decrypt(&dk_pke, ct.as_bytes());
    let mut kr_prime = sha3_512(&[&m_prime, &h_ek]);

    let mut k_prime = [0u8; 32];
    let mut r_prime = [0u8; 32];
    k_prime.copy_from_slice(&kr_prime[0..32]);
    r_prime.copy_from_slice(&kr_prime[32..64]);

    let mut k_bar = [0u8; 32];
    shake256_fill(&[&z, ct.as_bytes()], &mut k_bar);

    let mut ct_prime = kpke_encrypt_validated(&ek_pke, &m_prime, &r_prime);
    let valid = ct.as_bytes().ct_eq(&ct_prime);

    let mut final_ss = [0u8; 32];
    for i in 0..32 {
        final_ss[i] = u8::conditional_select(&k_bar[i], &k_prime[i], valid);
    }

    dk_pke.zeroize();
    z.zeroize();
    m_prime.zeroize();
    kr_prime.zeroize();
    k_prime.zeroize();
    r_prime.zeroize();
    k_bar.zeroize();
    ct_prime.zeroize();

    MlKem1024SharedSecret { bytes: final_ss }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct HybridSessionBundle {
    pub media_aead_key: [u8; 32],
    pub ratchet: PqSymmetricRatchet,
    pub host_confirm_mac: [u8; 64],
    pub joiner_confirm_mac: [u8; 64],
    #[zeroize(skip)]
    pub security_code: (String, String),
}

pub fn combine_hybrid_mlkem1024_p384(
    pq_secret: &MlKem1024SharedSecret,
    p384_secret: &[u8; 32],
    pq_ek: &MlKem1024EncapsKey,
    pq_ct: &MlKem1024Ciphertext,
    handshake_transcript: &[u8],
) -> HybridSessionBundle {
    let mut xof = Shake256::new();
    xof.absorb(b"HUSH-HYBRID-KEM-MLKEM1024-P384-SHAKE256-V1");
    xof.absorb(pq_secret.as_bytes());
    xof.absorb(p384_secret);
    xof.absorb(pq_ek.as_bytes());
    xof.absorb(pq_ct.as_bytes());
    xof.absorb(&(handshake_transcript.len() as u64).to_be_bytes());
    xof.absorb(handshake_transcript);

    let mut okm = [0u8; 224];
    xof.squeeze(&mut okm);

    let mut media_aead_key = [0u8; 32];
    let mut chain_key = [0u8; 32];
    let mut host_confirm_mac = [0u8; 64];
    let mut joiner_confirm_mac = [0u8; 64];
    let mut fp_bytes = [0u8; 32];

    media_aead_key.copy_from_slice(&okm[0..32]);
    chain_key.copy_from_slice(&okm[32..64]);
    host_confirm_mac.copy_from_slice(&okm[64..128]);
    joiner_confirm_mac.copy_from_slice(&okm[128..192]);
    fp_bytes.copy_from_slice(&okm[192..224]);
    okm.zeroize();

    let mut groups = Vec::with_capacity(8);
    for chunk in fp_bytes.chunks_exact(4) {
        let num = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) % 100_000;
        groups.push(format!("{num:05}"));
    }
    let security_code = (groups[0..4].join("  "), groups[4..8].join("  "));

    HybridSessionBundle {
        media_aead_key,
        ratchet: PqSymmetricRatchet::new(chain_key),
        host_confirm_mac,
        joiner_confirm_mac,
        security_code,
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PqSymmetricRatchet {
    chain_key: [u8; 32],
    epoch: u64,
}

impl PqSymmetricRatchet {
    pub fn new(initial_chain_key: [u8; 32]) -> Self {
        Self {
            chain_key: initial_chain_key,
            epoch: 0,
        }
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn advance(&mut self) -> Zeroizing<[u8; 32]> {
        with_scrubbed_stack(|| self.advance_unscrubbed())
    }

    fn advance_unscrubbed(&mut self) -> Zeroizing<[u8; 32]> {
        let epoch_be = self.epoch.to_be_bytes();
        let mut digest = sha3_512(&[b"HUSH-PQ-RATCHET-SHA3-512-V1", &epoch_be, &self.chain_key]);

        let mut epoch_key = Zeroizing::new([0u8; 32]);
        epoch_key.copy_from_slice(&digest[32..64]);
        self.chain_key.copy_from_slice(&digest[0..32]);
        self.epoch = self.epoch.saturating_add(1);
        digest.zeroize();

        epoch_key
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestDrbg {
        xof: Shake256,
    }

    impl TestDrbg {
        fn from_seed(seed: &[u8]) -> Self {
            let mut xof = Shake256::new();
            xof.absorb(seed);
            Self { xof }
        }
    }

    impl EntropySource for TestDrbg {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), PqError> {
            self.xof.squeeze(dest);
            Ok(())
        }
    }

    fn hex_lower(bytes: &[u8]) -> String {
        const LUT: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            s.push(LUT[(b >> 4) as usize] as char);
            s.push(LUT[(b & 0x0F) as usize] as char);
        }
        s
    }

    #[test]
    fn fips202_lane_aligned_vectors_and_chunked_streaming() {
        assert_eq!(
            hex_lower(&sha3_256(&[b""])),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
        assert_eq!(
            hex_lower(&sha3_512(&[b""])),
            "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6\
             15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
        );
        assert_eq!(
            hex_lower(&sha3_256(&[b"abc"])),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );

        let mut payload = [0u8; 500];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = ((i * 73 + 19) & 0xFF) as u8;
        }
        let mut one_shot = [0u8; 400];
        shake256_fill(&[&payload], &mut one_shot);

        let mut chunked_xof = Shake256::new();
        for chunk in payload.chunks(7) {
            chunked_xof.absorb(chunk);
        }
        let mut chunked_out = [0u8; 400];
        for chunk in chunked_out.chunks_mut(13) {
            chunked_xof.squeeze(chunk);
        }
        assert_eq!(one_shot, chunked_out);
    }

    #[test]
    fn exhaustive_signed_barrett_canonicalize_montgomery_and_compress() {
        for a in i16::MIN..=i16::MAX {
            let expected = (a as i32).rem_euclid(Q_I32) as u16;
            assert_eq!(canonicalize_i16(a), expected, "canonicalize failed for {a}");
        }

        for a in (-3328i16..=3328).step_by(17) {
            for b in (-1664i16..=1664).step_by(31) {
                let prod_mont = fqmul(a, b);
                let got = canonicalize_i16(prod_mont);
                let exact = (((a as i64) * (b as i64) * 169).rem_euclid(Q as i64)) as u16;
                assert_eq!(got, exact);
            }
        }

        for d in [1usize, 5, 11] {
            for x in 0..Q {
                let exact = ((((x as u64) << d) + 1664) / (Q as u64)) & ((1u64 << d) - 1);
                assert_eq!(compress_coeff(d, x as i16), exact as u16);
            }
        }
    }

    #[test]
    fn montgomery_ntt_and_negacyclic_mul_exact() {
        let mut a = [0i16; N];
        let mut b = [0i16; N];
        for i in 0..N {
            a[i] = ((i * 37 + 13) % (Q as usize)) as i16;
            b[i] = ((i * 91 + 5) % (Q as usize)) as i16;
        }

        let mut rt = a;
        poly_ntt(&mut rt);
        poly_inv_ntt_scaled(&mut rt, INV128_MONT1);
        for i in 0..N {
            assert_eq!(canonicalize_i16(rt[i]), a[i] as u16);
        }

        let mut a_ntt = a;
        let mut b_ntt = b;
        poly_ntt(&mut a_ntt);
        poly_ntt(&mut b_ntt);
        let mut acc = [0i16; N];
        poly_basemul_acc_mont(&mut acc, &a_ntt, &b_ntt);
        poly_inv_ntt_scaled(&mut acc, INV128_MONT2);

        let mut schoolbook = [0i64; N];
        for i in 0..N {
            for j in 0..N {
                let prod = (a[i] as i64) * (b[j] as i64);
                if i + j < N {
                    schoolbook[i + j] += prod;
                } else {
                    schoolbook[i + j - N] -= prod;
                }
            }
        }
        for i in 0..N {
            let expected = schoolbook[i].rem_euclid(Q as i64) as u16;
            assert_eq!(canonicalize_i16(acc[i]), expected);
        }
    }

    #[test]
    fn mlkem1024_roundtrip_dk_check_and_cca2_implicit_rejection() {
        let mut rng = TestDrbg::from_seed(b"hush-phase1-mlkem1024-seed");
        for _ in 0..8 {
            let (ek, dk) = mlkem1024_keygen(&mut rng).unwrap();
            let ek_parsed = MlKem1024EncapsKey::from_bytes(ek.as_bytes()).unwrap();
            let dk_parsed = MlKem1024DecapsKey::from_bytes(dk.as_bytes()).unwrap();

            let (ct, ss_sender) = mlkem1024_encaps(&ek_parsed, &mut rng).unwrap();
            let ss_receiver = mlkem1024_decaps(&dk_parsed, &ct);
            assert!(ss_sender.constant_time_eq(&ss_receiver));

            let mut tampered = *ct.as_bytes();
            tampered[77] ^= 0x80;
            let ct_bad = MlKem1024Ciphertext::from_bytes(&tampered).unwrap();
            let ss_bad = mlkem1024_decaps(&dk_parsed, &ct_bad);
            assert!(!ss_sender.constant_time_eq(&ss_bad));

            let mut expected_reject = [0u8; 32];
            shake256_fill(&[&dk.as_bytes()[3136..3168], &tampered], &mut expected_reject);
            assert_eq!(ss_bad.as_bytes(), &expected_reject);

            let mut bad_dk = *dk.as_bytes();
            bad_dk[3110] ^= 0x01;
            assert_eq!(
                MlKem1024DecapsKey::from_bytes(&bad_dk).err(),
                Some(PqError::InvalidDecapsulationKey)
            );
        }
    }
}