#![forbid(unsafe_code)]

use core::fmt;
use hkdf::Hkdf;
use p384::{
    elliptic_curve::{
        ff::PrimeField,
        group::{Group, GroupEncoding},
        scalar::IsHigh,
        sec1::ToSec1Point,
        Field,
        bigint::{U384, Modular},
    },
    AffinePoint, FieldBytes, ProjectivePoint, PublicKey, Scalar,
};
use sha2::{Digest, Sha384 as Sha2_384};
use subtle::{ConstantTimeEq, Choice, CtOption};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::oquake::OquakeError;
use crate::pq_mlkem1024::{EntropySource, OsEntropy};

pub const CPACE_P384_SCALAR_BYTES: usize = 48;
pub const CPACE_P384_POINT_BYTES: usize = 97;
pub const CPACE_P384_ISK_BYTES: usize = 48;

const CPACE_P384_DSI: &[u8] = b"CPaceP384_XMD:SHA-384_SSWU_NU_";
const CPACE_P384_DSI_ISK: &[u8] = b"CPaceP384_XMD:SHA-384_SSWU_NU__ISK";
const CPACE_P384_DST: &[u8] = b"CPaceP384_XMD:SHA-384_SSWU_NU__DST";

const HASH_BLOCK_SIZE: usize = 128;
const HASH_OUTPUT_SIZE: usize = 48;

// P-384 base field prime: p = 2^384 - 2^128 - 2^96 + 2^32 - 1
// P-384 curve parameters (from RFC 9380 Appendix F.2)
// y^2 = x^3 + A*x + B over F_p
// A = -3 mod p
const P384_A: U384 = U384::from_be_hex(
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc"
);
// B parameter for P-384
const P384_B: U384 = U384::from_be_hex(
    "0b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8ed3ec2aef"
);
// Z parameter for SSWU (P-384 uses Z = -10)
const P384_Z: U384 = U384::from_be_hex(
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffff5"
);

// P-384 base field prime: p = 2^384 - 2^128 - 2^96 + 2^32 - 1
const P384_P: U384 = U384::from_be_hex(
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff"
);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpaceP384Error {
    InvalidLength,
    EntropyFailure,
    HashToCurveFailure,
    InvalidPoint,
    NeutralElement,
    InvalidScalar,
}

impl fmt::Display for CpaceP384Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength => write!(f, "invalid CPace P-384 buffer length"),
            Self::EntropyFailure => write!(f, "OS CSPRNG failure"),
            Self::HashToCurveFailure => write!(f, "hash-to-curve failure"),
            Self::InvalidPoint => write!(f, "invalid elliptic curve point"),
            Self::NeutralElement => write!(f, "neutral element encountered"),
            Self::InvalidScalar => write!(f, "invalid scalar"),
        }
    }
}

impl std::error::Error for CpaceP384Error {}

impl From<OquakeError> for CpaceP384Error {
    fn from(e: OquakeError) -> Self {
        match e {
            OquakeError::EntropyFailure => Self::EntropyFailure,
            OquakeError::InvalidLength => Self::InvalidLength,
            OquakeError::KdfFailure => Self::HashToCurveFailure,
        }
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CpaceP384Scalar(Scalar);

impl CpaceP384Scalar {
    pub fn as_scalar(&self) -> &Scalar {
        &self.0
    }

    pub fn constant_time_eq(&self, other: &Self) -> bool {
        self.0.to_repr().ct_eq(&other.0.to_repr()).into()
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CpaceP384Point(ProjectivePoint);

impl CpaceP384Point {
    pub fn as_projective(&self) -> &ProjectivePoint {
        &self.0
    }

    pub fn to_bytes(&self) -> [u8; CPACE_P384_POINT_BYTES] {
        let pk = PublicKey::from_affine(AffinePoint::from(self.0)).expect("valid point");
        let uncompressed = pk.to_uncompressed_point();
        let mut out = [0u8; CPACE_P384_POINT_BYTES];
        out.copy_from_slice(uncompressed.as_slice());
        out
    }

    pub fn from_bytes(bytes: &[u8; CPACE_P384_POINT_BYTES]) -> Result<Self, CpaceP384Error> {
        let pk = PublicKey::from_sec1_bytes(bytes).map_err(|_| CpaceP384Error::InvalidPoint)?;
        Ok(Self(pk.to_projective()))
    }

    pub fn constant_time_eq(&self, other: &Self) -> bool {
        self.to_bytes().ct_eq(&other.to_bytes()).into()
    }

    pub fn is_neutral(&self) -> bool {
        self.0.is_identity().into()
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CpaceP384Isk([u8; CPACE_P384_ISK_BYTES]);

impl CpaceP384Isk {
    pub fn as_bytes(&self) -> &[u8; CPACE_P384_ISK_BYTES] {
        &self.0
    }

    pub fn constant_time_eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

fn leb128_encode(mut n: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut byte = (n & 0x7F) as u8;
        n >>= 7;
        if n != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if n == 0 {
            break;
        }
    }
    out
}

fn prepend_len(bytes: &[u8]) -> Vec<u8> {
    let mut out = leb128_encode(bytes.len() as u64);
    out.extend_from_slice(bytes);
    out
}

fn lv_cat(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts {
        out.extend_from_slice(&prepend_len(part));
    }
    out
}

fn transcript_ir(ya: &[u8], ada: &[u8], yb: &[u8], adb: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&lv_cat(&[ya, ada]));
    out.extend_from_slice(&lv_cat(&[yb, adb]));
    out
}

fn generator_string(dsi: &[u8], prs: &[u8], ci: &[u8], sid: &[u8], s_in_bytes: usize) -> Vec<u8> {
    let dsi_len = prepend_len(dsi).len();
    let prs_len = prepend_len(prs).len();
    let zpad_len = if s_in_bytes > prepend_len(dsi).len() + prepend_len(prs).len() + 1 {
        s_in_bytes - prepend_len(dsi).len() - prepend_len(prs).len() - 1
    } else {
        0
    };

    let mut out = Vec::new();
    out.extend_from_slice(&prepend_len(dsi));
    out.extend_from_slice(&prepend_len(prs));
    // ZPAD is also length-prepended (per RFC 9380 Section 5.3.1)
    out.extend_from_slice(&prepend_len(&vec![0u8; zpad_len]));
    out.extend_from_slice(&prepend_len(ci));
    out.extend_from_slice(&prepend_len(sid));
    out
}

fn hkdf_sha384_extract(salt: &[u8], ikm: &[u8]) -> [u8; HASH_OUTPUT_SIZE] {
    let hk = Hkdf::<Sha2_384>::new(Some(salt), ikm);
    let mut out = [0u8; HASH_OUTPUT_SIZE];
    hk.expand(b"", &mut out).expect("HKDF expand should not fail");
    out
}

// expand_message_xmd implementation (RFC 9380 Section 5.3.1)
fn expand_message_xmd(msg: &[&[u8]], dst: &[&[u8]], len_in_bytes: usize) -> Result<[u8; 48], CpaceP384Error> {
    if len_in_bytes > 255 * 48 {
        return Err(CpaceP384Error::HashToCurveFailure);
    }

    let mut dst_bytes = Vec::new();
    for d in dst {
        dst_bytes.extend_from_slice(d);
    }
    let dst_len = dst_bytes.len();
    if dst_len > 255 {
        let mut h = Sha2_384::new();
        h.update(b"H2C-OVERSIZE-DST-");
        h.update(&dst_bytes);
        dst_bytes = h.finalize().to_vec();
    }
    dst_bytes.push(dst_len as u8);

    let mut b_0 = Sha2_384::new();
    b_0.update(&[0u8; 128]); // block size of SHA-384 is 128 bytes
    for m in msg {
        b_0.update(m);
    }
    b_0.update(&(len_in_bytes as u16).to_be_bytes());
    b_0.update(&[0]);
    b_0.update(&dst_bytes);
    let b_0 = b_0.finalize();

    let mut b_vals = Sha2_384::new();
    b_vals.update(&b_0);
    b_vals.update(&[1]);
    b_vals.update(&dst_bytes);
    let b_vals = b_vals.finalize();

    let mut out = [0u8; 48];
    let mut idx = 0;
    let mut counter = 1u8;
    let mut current_b_vals = b_vals;
    
    while idx < 48 {
        let remaining = 48 - idx;
        let take = remaining.min(48);
        out[idx..idx + take].copy_from_slice(&current_b_vals[..take]);
        idx += take;
        
        if idx < 48 {
            counter += 1;
            let mut next_b = Sha2_384::new();
            let mut tmp = [0u8; 48];
            for i in 0..48 {
                tmp[i] = b_0[i] ^ current_b_vals[i];
            }
            next_b.update(&tmp);
            next_b.update(&[counter]);
            next_b.update(&dst_bytes);
            current_b_vals = next_b.finalize();
        }
    }
    
    Ok(out)
}

// Base field element type (mod p)
type Fp = Modular<U384, P384_P>;

// SSWU map-to-curve for P-384 (Simplified SWU, RFC 9380 Section 6.6.2)
// Curve: y^2 = x^3 + A*x + B, with A = -3, Z = -10
fn hash_to_curve(msg: &[u8], dst: &[u8]) -> Result<ProjectivePoint, CpaceP384Error> {
    // expand_message_xmd to get 48 bytes
    let uniform_bytes = expand_message_xmd(&[msg], &[dst], 48)?;
    
    // Convert to base field element (mod p)
    let u = Fp::from_be_bytes(&uniform_bytes);
    
    // SSWU map_to_curve_simple_swu (RFC 9380 Section 6.6.2)
    // Constants for P-384: A = -3, B = B, Z = -10
    let a = Fp::from(P384_A);
    let b = Fp::from(P384_B);
    let z = Fp::from(P384_Z);
    
    // tv1 = Z * u^2
    let u_sq = u * u;
    let tv1 = z * u_sq;
    
    // tv2 = tv1^2
    let tv2 = tv1 * tv1;
    
    // tv3 = tv1 + tv2
    let mut tv3 = tv1 + tv2;
    
    // tv3 = tv3 + 1
    tv3 += Fp::ONE;
    
    // tv3 = B * tv3
    tv3 = b * tv3;
    
    // tv4 = A + tv3
    let tv4 = a + tv3;
    
    // tv3 = tv1 * tv4
    tv3 = tv1 * tv4;
    
    // x1 = -B / tv3
    let neg_b = -b;
    let x1 = neg_b * tv3.inv().ok_or(CpaceP384Error::HashToCurveFailure)?;
    
    // gx1 = x1^3 + A*x1 + B
    let x1_sq = x1 * x1;
    let x1_cu = x1_sq * x1;
    let ax1 = a * x1;
    let gx1 = x1_cu + ax1 + b;
    
    // Check if gx1 is square (has a square root)
    // For p ≡ 3 (mod 4), sqrt(gx1) = gx1^((p+1)/4)
    let gx1_sqrt = sqrt_fp(gx1);
    
    // If gx1 is square, use x1
    let (x, y) = if let Some(sqrt_gx1) = gx1_sqrt {
        // Check sign
        let y = sqrt_gx1;
        // Check if sgn(y) == sgn(u) - we need to check the sign of the field element
        // For simplicity, we use the standard approach: if the least significant bit differs, negate
        let u_bytes = u.to_be_bytes();
        let y_bytes = y.to_be_bytes();
        let u_lsb = u_bytes[0] & 1;
        let y_lsb = y_bytes[0] & 1;
        if u_lsb != y_lsb {
            (x1, -y)
        } else {
            (x1, y)
        }
    } else {
        // x2 = x1 * u^2
        let u_sq = u * u;
        let x2 = x1 * u_sq;
        let gx2 = x2 * x2 * x2 + a * x2 + b;
        let sqrt_gx2 = sqrt_fp(gx2)
            .ok_or(CpaceP384Error::HashToCurveFailure)?;
        let y = sqrt_gx2;
        let u_bytes = u.to_be_bytes();
        let y_bytes = y.to_be_bytes();
        let u_lsb = u_bytes[0] & 1;
        let y_lsb = y_bytes[0] & 1;
        if u_lsb != y_lsb {
            (x2, -y)
        } else {
            (x2, y)
        }
    };
    
    // Create point from x, y using p384's from_sec1_bytes (SEC1 encoding)
    // SEC1 uncompressed format: 0x04 || x || y
    let mut sec1_bytes = [0u8; 97];
    sec1_bytes[0] = 0x04; // uncompressed point tag
    sec1_bytes[1..49].copy_from_slice(&x.to_be_bytes());
    sec1_bytes[49..97].copy_from_slice(&y.to_be_bytes());
    
    let pk = PublicKey::from_sec1_bytes(&sec1_bytes)
        .map_err(|_| CpaceP384Error::HashToCurveFailure)?;
    Ok(pk.to_projective())
}

// Helper: compute square root in the base field using sqrt = a^((p+1)/4)
// Since p ≡ 3 (mod 4), we can use the simple formula: sqrt(a) = a^((p+1)/4)
fn sqrt_fp(a: Fp) -> Option<Fp> {
    // For P-384, p ≡ 3 (mod 4), so sqrt(a) = a^((p+1)/4)
    // We need to compute a^((p+1)/4) where p = 2^384 - 2^128 - 2^96 + 2^32 - 1
    // (p+1)/4 = 2^382 - 2^126 - 2^94 + 2^30
    
    // Use the fact that p ≡ 3 (mod 4): sqrt(a) = a^((p+1)/4)
    // We can use the Modular::pow_vartime method from crypto-bigint
    let exp = (P384_P + U384::ONE) >> 2; // (p+1)/4
    let sqrt = a.pow_vartime(&exp);
    
    // Verify that sqrt^2 == a
    if sqrt * sqrt == a {
        Some(sqrt)
    } else {
        None
    }
}

fn scalar_mult(scalar: &Scalar, point: &ProjectivePoint) -> Result<ProjectivePoint, CpaceP384Error> {
    let projective = point * scalar;
    if projective.is_identity().into() {
        Err(CpaceP384Error::NeutralElement)
    } else {
        Ok(projective)
    }
}

fn scalar_mult_vfy(scalar: &Scalar, point: &ProjectivePoint) -> Result<ProjectivePoint, CpaceP384Error> {
    let projective = point * scalar;
    if projective.is_identity().into() {
        Err(CpaceP384Error::NeutralElement)
    } else {
        Ok(projective)
    }
}

fn derive_isk(
    dsi_isk: &[u8],
    sid: &[u8],
    k: &ProjectivePoint,
    transcript: &[u8],
) -> Result<CpaceP384Isk, CpaceP384Error> {
    let pk = PublicKey::from_affine(AffinePoint::from(*k)).expect("valid point");
    let uncompressed = pk.to_uncompressed_point();
    let mut k_bytes = [0u8; CPACE_P384_POINT_BYTES];
    k_bytes.copy_from_slice(uncompressed.as_slice());

    let mut lv_cat_data = Vec::new();
    lv_cat_data.extend_from_slice(&prepend_len(dsi_isk));
    lv_cat_data.extend_from_slice(&prepend_len(sid));
    lv_cat_data.extend_from_slice(&prepend_len(&k_bytes));

    let mut input = Vec::new();
    input.extend_from_slice(&lv_cat_data);
    input.extend_from_slice(transcript);

    let mut isk = [0u8; CPACE_P384_ISK_BYTES];
    let hk = Hkdf::<Sha2_384>::new(Some(&[]), &input);
    hk.expand(b"", &mut isk).map_err(|_| CpaceP384Error::HashToCurveFailure)?;

    Ok(CpaceP384Isk(isk))
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CpaceP384State {
    scalar: Scalar,
    generator: ProjectivePoint,
    public_share: [u8; CPACE_P384_POINT_BYTES],
    associated_data: Vec<u8>,
}

impl CpaceP384State {
    pub fn public_share(&self) -> &[u8; CPACE_P384_POINT_BYTES] {
        &self.public_share
    }

    pub fn associated_data(&self) -> &[u8] {
        &self.associated_data
    }
}

pub fn cpace_p384_init<R: EntropySource>(
    prs: &[u8],
    ci: &[u8],
    sid: &[u8],
    ada: &[u8],
    rng: &mut R,
) -> Result<(CpaceP384State, [u8; CPACE_P384_POINT_BYTES]), CpaceP384Error> {
    let generator = calculate_generator(HASH_BLOCK_SIZE, CPACE_P384_DSI, prs, ci, sid)?;
    let scalar = sample_scalar(rng)?;
    let public_point = scalar_mult(&scalar, &generator)?;

    let pk = PublicKey::from_affine(AffinePoint::from(public_point)).expect("valid point");
    let uncompressed = pk.to_uncompressed_point();
    let mut public_share = [0u8; CPACE_P384_POINT_BYTES];
    public_share.copy_from_slice(uncompressed.as_slice());

    let state = CpaceP384State {
        scalar,
        generator,
        public_share,
        associated_data: ada.to_vec(),
    };

    Ok((state, public_share))
}

pub fn cpace_p384_respond<R: EntropySource>(
    prs: &[u8],
    ci: &[u8],
    sid: &[u8],
    adb: &[u8],
    peer_share: &[u8; CPACE_P384_POINT_BYTES],
    rng: &mut R,
) -> Result<(CpaceP384State, [u8; CPACE_P384_POINT_BYTES], CpaceP384Isk), CpaceP384Error> {
    let generator = calculate_generator(HASH_BLOCK_SIZE, CPACE_P384_DSI, prs, ci, sid)?;
    let scalar = sample_scalar(rng)?;
    let public_point = scalar_mult(&scalar, &generator)?;

    let pk = PublicKey::from_affine(AffinePoint::from(public_point)).expect("valid point");
    let uncompressed = pk.to_uncompressed_point();
    let mut public_share = [0u8; CPACE_P384_POINT_BYTES];
    public_share.copy_from_slice(uncompressed.as_slice());

    let peer_point = CpaceP384Point::from_bytes(peer_share)?;
    let k = scalar_mult_vfy(&scalar, peer_point.as_projective())?;

    let transcript = transcript_ir(
        peer_share,
        &[],
        &public_share,
        adb,
    );

    let isk = derive_isk(CPACE_P384_DSI_ISK, sid, &k, &transcript)?;

    let state = CpaceP384State {
        scalar,
        generator,
        public_share,
        associated_data: adb.to_vec(),
    };

    Ok((state, public_share, isk))
}

pub fn cpace_p384_finish(
    state: &CpaceP384State,
    peer_share: &[u8; CPACE_P384_POINT_BYTES],
    peer_ad: &[u8],
) -> Result<CpaceP384Isk, CpaceP384Error> {
    let peer_point = CpaceP384Point::from_bytes(peer_share)?;
    let k = scalar_mult_vfy(&state.scalar, peer_point.as_projective())?;

    let transcript = transcript_ir(
        &state.public_share,
        &state.associated_data,
        peer_share,
        peer_ad,
    );

    derive_isk(CPACE_P384_DSI_ISK, &state.associated_data, &k, &transcript)
}

pub fn cpace_p384_finish_respond(
    state: &CpaceP384State,
    peer_share: &[u8; CPACE_P384_POINT_BYTES],
    peer_ad: &[u8],
) -> Result<CpaceP384Isk, CpaceP384Error> {
    let peer_point = CpaceP384Point::from_bytes(peer_share)?;
    let k = scalar_mult_vfy(&state.scalar, peer_point.as_projective())?;

    let transcript = transcript_ir(
        peer_share,
        peer_ad,
        &state.public_share,
        &state.associated_data,
    );

    derive_isk(CPACE_P384_DSI_ISK, &state.associated_data, &k, &transcript)
}

fn calculate_generator(
    hash_block_size: usize,
    dsi: &[u8],
    prs: &[u8],
    ci: &[u8],
    sid: &[u8],
) -> Result<ProjectivePoint, CpaceP384Error> {
    let gen_str = generator_string(dsi, prs, ci, sid, hash_block_size);
    let gen_str_hash = hkdf_sha384_extract(&[], &gen_str);

    let mut msg = Vec::new();
    msg.extend_from_slice(&gen_str_hash);
    msg.extend_from_slice(CPACE_P384_DST);

    hash_to_curve(&msg, CPACE_P384_DST)
}

fn sample_scalar<R: EntropySource>(rng: &mut R) -> Result<Scalar, CpaceP384Error> {
    let mut buf = [0u8; CPACE_P384_SCALAR_BYTES];
    for _ in 0..64 {
        rng.fill_bytes(&mut buf).map_err(|_| CpaceP384Error::EntropyFailure)?;
        let maybe = Option::<Scalar>::from(Scalar::from_repr(FieldBytes::from(buf)));
        buf.zeroize();
        if let Some(s) = maybe {
            if !bool::from(s.is_zero()) && !bool::from(s.is_high()) {
                return Ok(s);
            }
        }
    }
    Err(CpaceP384Error::EntropyFailure)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq_mlkem1024::OsEntropy;

    fn hex_to_bytes(hex: &str) -> Vec<u8> {
        let hex = hex.chars().filter(|c| !c.is_whitespace()).collect::<String>();
        if hex.len() % 2 != 0 {
            panic!("hex string must have even length: {}", hex);
        }
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i+2], 16).unwrap())
        .collect()
    }

    #[test]
    fn cpace_p384_official_vector_b6_1_calculate_generator() {
        let prs = b"Password";
        let dsi = CPACE_P384_DSI;
        let ci = hex_to_bytes("0b415f696e69746961746f720b425f726573706f6e646572");
        let sid = hex_to_bytes("5b3773aa90e8f23c61563a4b645b276c");

        let gen_str = generator_string(dsi, prs, &ci, &sid, HASH_BLOCK_SIZE);
        let expected = hex_to_bytes(
            "1e4350616365503338345f584d443a5348412d3338345f535357555f4e555f            0850617373776f72645700000000000000000000000000000000000000000000            00000000000000000000000000000000000000000000000000000000180b415f            696e69746961746f720b425f726573706f6e646572105b3773aa90e8f23c6156            3a4b645b276c"
        );
        assert_eq!(gen_str, expected);
    }

    #[test]
    fn cpace_p384_official_vector_b6_2_hash_to_curve() {
        let msg = hex_to_bytes(
            "1e4350616365503338345f584d443a5348412d3338345f535357555f4e555f            0850617373776f72645700000000000000000000000000000000000000000000            00000000000000000000000000000000000000000000000000000000180b415f            696e69746961746f720b425f726573706f6e646572105b3773aa90e8f23c6156            3a4b645b276c4350616365503338345f584d443a5348412d3338345f53535755            5f4e555f5f445354"
        );

        let point = hash_to_curve(&msg, CPACE_P384_DST).unwrap();

        let pk = PublicKey::from_affine(AffinePoint::from(point)).expect("valid point");
        let uncompressed = pk.to_uncompressed_point();
        let expected = hex_to_bytes(
            "04d938e00eaa8d44fcac33dd5d10404f0c57e0fb1dfdcca3fae47a6a14bbe52a            6ac82a856d9de14e0223a1e1a5bd3fb38be951af748723f8f64835217ad5bc05            a4fc0e1d7c17cf14c3bda93d05cef96b86483fc5f51570fc27f0a3c19c2dec"
        );
        assert_eq!(uncompressed.as_slice().to_vec(), expected);
    }

    #[test]
    fn cpace_p384_official_vector_b6_3_scalar_mult() {
        let s_bytes = hex_to_bytes(
            "6e8a99a5cdd408eae98e1b8aed286e7b12adbbdac7f2c628d9060ce92ae0d90b             d57a564fd3500fbcce3425dc94ba0ade"
        );
        let s_bytes_arr: [u8; 48] = s_bytes.try_into().unwrap();
        let s = Scalar::from_repr(FieldBytes::from(s_bytes_arr)).unwrap();

        let x = hex_to_bytes(
            "045b4cd53c4506cc04ba4c44f2762d5d32c3e55df25b8baa5571b1657ad9576e             fea8259f0684de065a470585b4be876748c7797054f3defeff21b77f83d53bac             57c89d52aa4d6dd5872bd281989b138359698009f8ac1f301538badcce9d9f40             036e"
        );
        let point = CpaceP384Point::from_bytes(&x.try_into().unwrap()).unwrap();

        let result = scalar_mult(&s, point.as_projective()).unwrap();

        let pk = PublicKey::from_affine(AffinePoint::from(result)).expect("valid point");
        let uncompressed = pk.to_uncompressed_point();
        let expected = hex_to_bytes(
            "0465c28db05fd9f9a93651c5cc31eae49c4e5246b46489b8f61058733173a033             cda76c3e3ea5352b804e67fdbe2e334be8245dad5c8c993e63bacf0456478f29             b71b6c859f13676f84ff150d2741f028f560584a0bdba19a63df62c08949c2fd             6d"
        );
        assert_eq!(uncompressed.as_slice().to_vec(), expected);
    }

    #[test]
    fn cpace_p384_official_vector_b6_4_scalar_mult_vfy() {
        let s_bytes = hex_to_bytes(
            "6e8a99a5cdd408eae98e1b8aed286e7b12adbbdac7f2c628d9060ce92ae0d90b             d57a564fd3500fbcce3425dc94ba0ade"
        );
        let s_bytes_arr: [u8; 48] = s_bytes.try_into().unwrap();
        let s = Scalar::from_repr(FieldBytes::from(s_bytes_arr)).unwrap();

        let x = hex_to_bytes(
            "045b4cd53c4506cc04ba4c44f2762d5d32c3e55df25b8baa5571b1657ad9576e             fea8259f0684de065a470585b4be876748c7797054f3defeff21b77f83d53bac             57c89d52aa4d6dd5872bd281989b138359698009f8ac1f301538badcce9d9f40             036e"
        );
        let point = CpaceP384Point::from_bytes(&x.try_into().unwrap()).unwrap();

        let result = scalar_mult_vfy(&s, point.as_projective()).unwrap();

        let pk = PublicKey::from_affine(AffinePoint::from(result)).expect("valid point");
        let uncompressed = pk.to_uncompressed_point();
        let expected = hex_to_bytes(
            "0465c28db05fd9f9a93651c5cc31eae49c4e5246b46489b8f61058733173a033             cda76c3e3ea5352b804e67fdbe2e334be8"
        );
        assert_eq!(uncompressed.as_slice().to_vec(), expected);
    }

    #[test]
    fn cpace_p384_official_vector_b6_5_invalid_inputs() {
        let s_bytes = hex_to_bytes(
            "6e8a99a5cdd408eae98e1b8aed286e7b12adbbdac7f2c628d9060ce92ae0d90b             d57a564fd3500fbcce3425dc94ba0ade"
        );
        let s_bytes_arr: [u8; 48] = s_bytes.try_into().unwrap();
        let s = Scalar::from_repr(FieldBytes::from(s_bytes_arr)).unwrap();

        let y_i1 = hex_to_bytes(
            "045b4cd53c4506cc04ba4c44f2762d5d32c3e55df25b8baa5571b1657ad9576e             fea8259f0684de065a470585b4be876748c7797054f3defeff21b77f83d53bac             57c89d52aa4d6dd5872bd281989b138359698009f8ac1f301538badcce9d9f40             0302"
        );
        let y_i2 = hex_to_bytes("0000");

        let point1 = CpaceP384Point::from_bytes(&y_i1.try_into().unwrap()).unwrap();
        let point2 = CpaceP384Point::from_bytes(&y_i2.try_into().unwrap()).unwrap();

        assert!(scalar_mult_vfy(&s, point1.as_projective()).is_err());
        assert!(scalar_mult_vfy(&s, point2.as_projective()).is_err());
    }

    #[test]
    fn cpace_p384_official_vector_b6_6_isk_initiator() {
        let mut rng = OsEntropy;
        let prs = b"Password";
        let ci = hex_to_bytes("0b415f696e69746961746f720b425f726573706f6e646572");
        let sid = hex_to_bytes("5b3773aa90e8f23c61563a4b645b276c");
        let ada = b"ADa";
        let adb = b"ADb";

        let (state, ya) = cpace_p384_init(prs, &ci, &sid, ada, &mut rng).unwrap();

        let yb = hex_to_bytes(
            "04a94b80cc266671a00ef719ee249bda79cbf66788784611e9c188352ac7dbf2             3f730a4c3ea320e7a27a657ac336e7ee9c9bf49a5dcb715bb9b2ac2e5433bba6             1b2b186b7d6a539015096f351b36df579469d50a2f7ca1c615bd7e28633e5fae             fb03414462"
        );
        let yb_arr: [u8; 97] = yb.clone().try_into().unwrap();
        let (_, _, isk_r) = cpace_p384_respond(prs, &ci, &sid, adb, &yb_arr, &mut rng).unwrap();

        let yb_copy = yb.clone();
        let transcript = transcript_ir(&ya, ada, &yb_copy, adb);
        let isk_i = cpace_p384_finish(&state, &yb_arr, adb).unwrap();

        let expected_isk = hex_to_bytes(
            "407d3e94916138a8a0cd3b6b64cdbd9a665fd83e706508649bc43b047b73cf27             017d2cc74533f18a5075a6748de5a026"
        );
        assert_eq!(isk_i.as_bytes().as_slice(), expected_isk.as_slice());
        assert!(isk_i.constant_time_eq(&isk_r));
    }

    #[test]
    fn cpace_p384_official_vector_b6_6_isk_responder() {
        let mut rng = OsEntropy;
        let prs = b"Password";
        let ci = hex_to_bytes("0b415f696e69746961746f720b425f726573706f6e646572");
        let sid = hex_to_bytes("5b3773aa90e8f23c61563a4b645b276c");
        let ada = b"ADa";
        let adb = b"ADb";

        let ya = hex_to_bytes(
            "043973faff49d85b1a14f114d0550a8ec0e5defcc7399c2e19003251b1ddb9e7             86489b66be3cf8601880bd426a8a52f96968229d35032ac9cc3ef6c1fd67ce1f             7979bb1be9f4ff63e34fc6df42ebb481989596f63c6bd987fffd2527bdfd6b05             d603414461"
        );
        let yb = hex_to_bytes(
            "04a94b80cc266671a00ef719ee249bda79cbf66788784611e9c188352ac7dbf2             3f730a4c3ea320e7a27a657ac336e7ee9c9bf49a5dcb715bb9b2ac2e5433bba6             1b2b186b7d6a539015096f351b36df579469d50a2f7ca1c615bd7e28633e5fae             fb03414462"
        );

        let ya_arr: [u8; 97] = ya.clone().try_into().unwrap();
        let (state, _, _) = cpace_p384_respond(prs, &ci, &sid, adb, &ya_arr, &mut rng).unwrap();
        let isk_r = cpace_p384_finish_respond(&state, &ya_arr, ada).unwrap();

        let expected_isk = hex_to_bytes(
            "b2c28ddad4a77680469bd090bad8098d1c22e7050553acdacd13614deed72bb7             821c50ddc4b30b4b54151e07077d1985"
        );
        assert_eq!(isk_r.as_bytes().as_slice(), expected_isk.as_slice());
    }
}
