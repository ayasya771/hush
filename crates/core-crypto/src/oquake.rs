#![forbid(unsafe_code)]

use crate::pq_mlkem1024::{
    CT_BYTES as MLKEM_CT_BYTES, EK_BYTES as MLKEM_EK_BYTES, EntropySource, MlKem1024Ciphertext,
    MlKem1024DecapsKey, MlKem1024EncapsKey, mlkem1024_decaps, mlkem1024_encaps_internal,
    mlkem1024_keygen_internal,
};
use core::fmt;
use hkdf::{Hkdf, HkdfExtract};
use sha2::Sha256;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const MLBUA_POLY_BYTES: usize = 391;
pub const MLBUA_NT: usize = 4 * MLBUA_POLY_BYTES;
pub const MLBUA_NRHO: usize = 32;
pub const MLBUA_PK_LEN: usize = MLBUA_NT + MLBUA_NRHO;
pub const MLBUA_CT_LEN: usize = MLKEM_CT_BYTES;
pub const OQUAKE_NR: usize = 64;
pub const OQUAKE_NKC: usize = 32;
pub const OQUAKE_KEY_LEN: usize = 32;
pub const OQUAKE_TH_LEN: usize = 32;
pub const OQUAKE_INIT_LEN: usize = OQUAKE_NR + MLBUA_PK_LEN;
pub const OQUAKE_RESP_LEN: usize = MLBUA_CT_LEN + OQUAKE_NKC;

pub const DST_OQUAKE_1024: [u8; 32] = [
    0x60, 0x1e, 0xd3, 0x84, 0xc5, 0x77, 0x5d, 0xdd, 0x30, 0x21, 0xf5, 0x1a, 0x46, 0x60, 0xff, 0xf2,
    0x4b, 0xf4, 0xea, 0xa7, 0x84, 0x5a, 0x95, 0x8b, 0x2c, 0xad, 0xe7, 0x52, 0x89, 0xd1, 0x84, 0xcd,
];

pub const DST_CPACEOQUAKE_X25519_1024: [u8; 32] = [
    0x44, 0x3e, 0x30, 0x89, 0x98, 0x5f, 0x0f, 0x8d, 0xdd, 0xfb, 0x20, 0xcc, 0x5e, 0x86, 0x18, 0xf4,
    0x47, 0xbd, 0xcf, 0xe6, 0xdd, 0x39, 0xab, 0xb2, 0x39, 0x11, 0xcd, 0x78, 0x4c, 0x07, 0x51, 0x20,
];

pub const DST_CPACEOQUAKE_P384_1024: [u8; 32] = [
    0x1c, 0x86, 0x04, 0xe0, 0x10, 0x71, 0xbc, 0x2b, 0xee, 0x8e, 0x41, 0x32, 0x39, 0x9d, 0xed, 0x88,
    0xa9, 0xf8, 0x3c, 0x23, 0xed, 0x8a, 0xb7, 0x13, 0x0d, 0x2d, 0x2e, 0x0b, 0x59, 0x7c, 0x0f, 0xb5,
];

const Q: u64 = 3329;
const INV_3329: u128 = 5_541_226_816_974_933;
const _: () =
    assert!(3329u128 * INV_3329 > (1u128 << 64) && 3329u128 * (INV_3329 - 1) < (1u128 << 64));
pub const KEMELEON_Q: [u64; 3] = compute_kemeleon_q();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OquakeError {
    InvalidLength,
    EntropyFailure,
    KdfFailure,
}

impl fmt::Display for OquakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength => write!(f, "invalid OQUAKE buffer length"),
            Self::EntropyFailure => write!(f, "OS CSPRNG failure"),
            Self::KdfFailure => write!(f, "HKDF-SHA-256 expansion failure"),
        }
    }
}

impl std::error::Error for OquakeError {}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct OquakeKey([u8; OQUAKE_KEY_LEN]);

impl OquakeKey {
    pub fn as_bytes(&self) -> &[u8; OQUAKE_KEY_LEN] {
        &self.0
    }

    pub fn constant_time_eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct OquakeState {
    dst: [u8; 32],
    effective_prs: [u8; OQUAKE_KEY_LEN],
    sk: MlKem1024DecapsKey,
    pk: [u8; MLBUA_PK_LEN],
    s: [u8; OQUAKE_NR],
    t: [u8; MLBUA_NT],
    rho: [u8; MLBUA_NRHO],
    public_context: Vec<u8>,
}

const fn compute_kemeleon_q() -> [u64; 3] {
    let mut limbs = [0u64; 49];
    limbs[48] = 1u64 << 56;
    let mut step = 0;
    while step < 256 {
        let mut rem = 0u64;
        let mut idx = 49;
        while idx > 0 {
            idx -= 1;
            let limb = limbs[idx];
            let hi = (rem << 32) | (limb >> 32);
            let q_hi = ((hi as u128 * INV_3329) >> 64) as u64;
            let rem_hi = hi - q_hi * Q;
            let lo = (rem_hi << 32) | (limb & 0xffff_ffff);
            let q_lo = ((lo as u128 * INV_3329) >> 64) as u64;
            rem = lo - q_lo * Q;
            limbs[idx] = (q_hi << 32) | q_lo;
        }
        step += 1;
    }
    [limbs[0], limbs[1], limbs[2]]
}

fn sample_m<R: EntropySource>(rng: &mut R) -> Result<[u64; 3], OquakeError> {
    let mut raw = Zeroizing::new([0u8; 48]);
    rng.fill_bytes(&mut raw[..])
        .map_err(|_| OquakeError::EntropyFailure)?;
    let mut rem = Zeroizing::new([0u64; 4]);
    for &byte in raw.iter().rev() {
        for shift in (0..8).rev() {
            let bit = u64::from((byte >> shift) & 1);
            rem[3] = (rem[3] << 1) | (rem[2] >> 63);
            rem[2] = (rem[2] << 1) | (rem[1] >> 63);
            rem[1] = (rem[1] << 1) | (rem[0] >> 63);
            rem[0] = (rem[0] << 1) | bit;

            let (d0, b0) = rem[0].overflowing_sub(KEMELEON_Q[0]);
            let (d1a, b1a) = rem[1].overflowing_sub(KEMELEON_Q[1]);
            let (d1, b1b) = d1a.overflowing_sub(u64::from(b0));
            let (d2a, b2a) = rem[2].overflowing_sub(KEMELEON_Q[2]);
            let (d2, b2b) = d2a.overflowing_sub(u64::from(b1a | b1b));
            let (d3, b3) = rem[3].overflowing_sub(u64::from(b2a | b2b));

            let ge = Choice::from(u8::from(!b3));
            rem[0].conditional_assign(&d0, ge);
            rem[1].conditional_assign(&d1, ge);
            rem[2].conditional_assign(&d2, ge);
            rem[3].conditional_assign(&d3, ge);
        }
    }
    Ok([rem[0], rem[1], rem[2]])
}

fn encode_poly(ek_poly: &[u8; 384], m: [u64; 3]) -> [u8; MLBUA_POLY_BYTES] {
    let mut coeffs = [0u16; 256];
    for (pair, &[b0, b1, b2]) in coeffs
        .as_chunks_mut::<2>()
        .0
        .iter_mut()
        .zip(ek_poly.as_chunks::<3>().0)
    {
        pair[0] = u16::from(b0) | (u16::from(b1 & 0x0f) << 8);
        pair[1] = u16::from(b1 >> 4) | (u16::from(b2) << 4);
    }

    let mut limbs = Zeroizing::new([0u64; 49]);
    limbs[0] = m[0];
    limbs[1] = m[1];
    limbs[2] = m[2];
    for &c in coeffs.iter().rev() {
        let mut carry = u128::from(c);
        for limb in limbs.iter_mut() {
            let prod = u128::from(*limb) * u128::from(Q) + carry;
            *limb = prod as u64;
            carry = prod >> 64;
        }
    }

    let mut out = [0u8; MLBUA_POLY_BYTES];
    let (chunks, tail) = out.as_chunks_mut::<8>();
    for (dst, &limb) in chunks.iter_mut().zip(&limbs[..48]) {
        *dst = limb.to_le_bytes();
    }
    tail.copy_from_slice(&limbs[48].to_le_bytes()[..7]);
    out
}

fn decode_poly(encoded: &[u8; MLBUA_POLY_BYTES]) -> [u8; 384] {
    let mut limbs = Zeroizing::new([0u64; 49]);
    let (chunks, tail) = encoded.as_chunks::<8>();
    for (limb, &src) in limbs[..48].iter_mut().zip(chunks) {
        *limb = u64::from_le_bytes(src);
    }
    let mut top = [0u8; 8];
    top[..7].copy_from_slice(tail);
    limbs[48] = u64::from_le_bytes(top);

    let mut coeffs = [0u16; 256];
    for coeff in &mut coeffs {
        let mut rem = 0u64;
        for limb in limbs.iter_mut().rev() {
            let hi = (rem << 32) | (*limb >> 32);
            let q_hi = ((u128::from(hi) * INV_3329) >> 64) as u64;
            let rem_hi = hi - q_hi * Q;
            let lo = (rem_hi << 32) | (*limb & 0xffff_ffff);
            let q_lo = ((u128::from(lo) * INV_3329) >> 64) as u64;
            rem = lo - q_lo * Q;
            *limb = (q_hi << 32) | q_lo;
        }
        *coeff = rem as u16;
    }

    let mut out = [0u8; 384];
    for (dst, &[c0, c1]) in out
        .as_chunks_mut::<3>()
        .0
        .iter_mut()
        .zip(coeffs.as_chunks::<2>().0)
    {
        dst[0] = c0 as u8;
        dst[1] = ((c0 >> 8) as u8) | ((c1 as u8) << 4);
        dst[2] = (c1 >> 4) as u8;
    }
    out
}

pub fn kemeleon_encode_ek_with_m(
    ek: &[u8; MLKEM_EK_BYTES],
    m_vals: &[[u64; 3]; 4],
) -> [u8; MLBUA_PK_LEN] {
    let mut out = [0u8; MLBUA_PK_LEN];
    for ((dst, src), &m) in out[..MLBUA_NT]
        .as_chunks_mut::<MLBUA_POLY_BYTES>()
        .0
        .iter_mut()
        .zip(ek[..1536].as_chunks::<384>().0)
        .zip(m_vals)
    {
        *dst = encode_poly(src, m);
    }
    out[MLBUA_NT..].copy_from_slice(&ek[1536..]);
    out
}

pub fn kemeleon_decode_ek(upk: &[u8; MLBUA_PK_LEN]) -> [u8; MLKEM_EK_BYTES] {
    let mut out = [0u8; MLKEM_EK_BYTES];
    for (dst, src) in out[..1536]
        .as_chunks_mut::<384>()
        .0
        .iter_mut()
        .zip(upk[..MLBUA_NT].as_chunks::<MLBUA_POLY_BYTES>().0)
    {
        *dst = decode_poly(src);
    }
    out[1536..].copy_from_slice(&upk[MLBUA_NT..]);
    out
}

pub fn ml_bua_skem_keygen_derand(
    d: &[u8; 32],
    z: &[u8; 32],
    m_vals: &[[u64; 3]; 4],
) -> (MlKem1024DecapsKey, [u8; MLBUA_PK_LEN]) {
    let (ek, dk) = mlkem1024_keygen_internal(d, z);
    let upk = kemeleon_encode_ek_with_m(ek.as_bytes(), m_vals);
    (dk, upk)
}

pub fn ml_bua_skem_keygen<R: EntropySource>(
    rng: &mut R,
) -> Result<(MlKem1024DecapsKey, [u8; MLBUA_PK_LEN]), OquakeError> {
    let mut d = Zeroizing::new([0u8; 32]);
    let mut z = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut d[..])
        .map_err(|_| OquakeError::EntropyFailure)?;
    rng.fill_bytes(&mut z[..])
        .map_err(|_| OquakeError::EntropyFailure)?;
    let mut m_vals = Zeroizing::new([[0u64; 3]; 4]);
    for m in m_vals.iter_mut() {
        *m = sample_m(rng)?;
    }
    Ok(ml_bua_skem_keygen_derand(&d, &z, &m_vals))
}

pub fn ml_bua_skem_encaps_derand(
    upk: &[u8; MLBUA_PK_LEN],
    m: &[u8; 32],
) -> (OquakeKey, [u8; MLBUA_CT_LEN]) {
    let ek_bytes = kemeleon_decode_ek(upk);
    let ek = MlKem1024EncapsKey::from_bytes(&ek_bytes).expect("kemeleon decode always canonical");
    let (ct, ss) = mlkem1024_encaps_internal(&ek, m);
    (OquakeKey(*ss.as_bytes()), *ct.as_bytes())
}

pub fn ml_bua_skem_decaps(ct: &[u8; MLBUA_CT_LEN], dk: &MlKem1024DecapsKey) -> OquakeKey {
    let ct = MlKem1024Ciphertext::from_bytes(ct).expect("exact ML-KEM-1024 ciphertext length");
    OquakeKey(*mlkem1024_decaps(dk, &ct).as_bytes())
}

pub fn encode_public_context(sid: &[u8], client_id: &[u8], server_id: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + sid.len() + client_id.len() + server_id.len());
    for field in [sid, client_id, server_id] {
        out.extend_from_slice(&(field.len() as u32).to_be_bytes());
        out.extend_from_slice(field);
    }
    out
}

fn hkdf_extract(salt: &[u8], parts: &[&[u8]]) -> Hkdf<Sha256> {
    let mut ext = HkdfExtract::<Sha256>::new(Some(salt));
    for part in parts {
        ext.input_ikm(part);
    }
    ext.finalize().1
}

fn hkdf_expand(
    hk: &Hkdf<Sha256>,
    dst: &[u8; 32],
    label: &[u8],
    out: &mut [u8],
) -> Result<(), OquakeError> {
    hk.expand_multi_info(&[dst.as_slice(), label], out)
        .map_err(|_| OquakeError::KdfFailure)
}

pub fn transcript_hash(
    dst: &[u8; 32],
    label: &[u8],
    fields: &[&[u8]],
) -> Result<[u8; OQUAKE_TH_LEN], OquakeError> {
    let mut salt = Vec::with_capacity(32 + 3 + label.len());
    salt.extend_from_slice(dst);
    salt.extend_from_slice(b"TH-");
    salt.extend_from_slice(label);
    let mut ext = HkdfExtract::<Sha256>::new(Some(&salt));
    for &f in fields {
        let len = u16::try_from(f.len()).map_err(|_| OquakeError::InvalidLength)?;
        ext.input_ikm(&len.to_be_bytes());
        ext.input_ikm(f);
    }
    Ok(ext.finalize().0.into())
}

fn derive_effective_prs(
    dst: &[u8; 32],
    prs: &[u8],
    public_context: &[u8],
    secret_context: &[u8],
) -> Result<Zeroizing<[u8; OQUAKE_KEY_LEN]>, OquakeError> {
    let pub_len = u16::try_from(public_context.len())
        .map_err(|_| OquakeError::InvalidLength)?
        .to_be_bytes();
    let sec_len = u16::try_from(secret_context.len())
        .map_err(|_| OquakeError::InvalidLength)?
        .to_be_bytes();
    let hk = hkdf_extract(
        prs,
        &[
            dst,
            b"OQUAKE-context",
            &pub_len,
            public_context,
            &sec_len,
            secret_context,
        ],
    );
    let mut eff = Zeroizing::new([0u8; OQUAKE_KEY_LEN]);
    hkdf_expand(&hk, dst, b"effective_PRS", &mut eff[..])?;
    Ok(eff)
}

fn xor_into(dst: &mut [u8], a: &[u8], b: &[u8]) {
    for ((o, &x), &y) in dst.iter_mut().zip(a).zip(b) {
        *o = x ^ y;
    }
}

pub fn oquake_init_derand(
    dst: &[u8; 32],
    prs: &[u8],
    public_context: &[u8],
    secret_context: &[u8],
    keygen_seed: &[u8; 64],
    kemeleon_m: &[[u64; 3]; 4],
    r: &[u8; OQUAKE_NR],
) -> Result<(OquakeState, [u8; OQUAKE_INIT_LEN]), OquakeError> {
    let eff = derive_effective_prs(dst, prs, public_context, secret_context)?;
    let d: &[u8; 32] = keygen_seed[..32].try_into().unwrap();
    let z: &[u8; 32] = keygen_seed[32..].try_into().unwrap();
    let (sk, pk) = ml_bua_skem_keygen_derand(d, z, kemeleon_m);
    let ut = &pk[..MLBUA_NT];
    let mut rho = [0u8; MLBUA_NRHO];
    rho.copy_from_slice(&pk[MLBUA_NT..]);

    let mut t_pad = Zeroizing::new([0u8; MLBUA_NT]);
    let hk_t = hkdf_extract(&eff[..], &[dst, b"OQUAKE", &rho, r]);
    hkdf_expand(&hk_t, dst, b"T_pad", &mut t_pad[..])?;
    let mut t = [0u8; MLBUA_NT];
    xor_into(&mut t, ut, &t_pad[..]);

    let mut s_pad = Zeroizing::new([0u8; OQUAKE_NR]);
    let hk_s = hkdf_extract(&eff[..], &[dst, b"OQUAKE", &rho, &t]);
    hkdf_expand(&hk_s, dst, b"s_pad", &mut s_pad[..])?;
    let mut s = [0u8; OQUAKE_NR];
    xor_into(&mut s, r, &s_pad[..]);

    let mut msg = [0u8; OQUAKE_INIT_LEN];
    msg[..OQUAKE_NR].copy_from_slice(&s);
    msg[OQUAKE_NR..OQUAKE_NR + MLBUA_NT].copy_from_slice(&t);
    msg[OQUAKE_NR + MLBUA_NT..].copy_from_slice(&rho);

    let state = OquakeState {
        dst: *dst,
        effective_prs: *eff,
        sk,
        pk,
        s,
        t,
        rho,
        public_context: public_context.to_vec(),
    };
    Ok((state, msg))
}

pub fn oquake_init<R: EntropySource>(
    dst: &[u8; 32],
    prs: &[u8],
    public_context: &[u8],
    secret_context: &[u8],
    rng: &mut R,
) -> Result<(OquakeState, [u8; OQUAKE_INIT_LEN]), OquakeError> {
    let mut seed = Zeroizing::new([0u8; 64]);
    let mut r = Zeroizing::new([0u8; OQUAKE_NR]);
    let mut m_vals = Zeroizing::new([[0u64; 3]; 4]);
    rng.fill_bytes(&mut seed[..])
        .map_err(|_| OquakeError::EntropyFailure)?;
    rng.fill_bytes(&mut r[..])
        .map_err(|_| OquakeError::EntropyFailure)?;
    for m in m_vals.iter_mut() {
        *m = sample_m(rng)?;
    }
    oquake_init_derand(dst, prs, public_context, secret_context, &seed, &m_vals, &r)
}

pub fn oquake_respond_derand(
    dst: &[u8; 32],
    prs: &[u8],
    public_context: &[u8],
    secret_context: &[u8],
    init_msg: &[u8],
    encaps_m: &[u8; 32],
) -> Result<([u8; OQUAKE_RESP_LEN], OquakeKey, [u8; OQUAKE_TH_LEN]), OquakeError> {
    if init_msg.len() != OQUAKE_INIT_LEN {
        return Err(OquakeError::InvalidLength);
    }
    let s = &init_msg[..OQUAKE_NR];
    let t = &init_msg[OQUAKE_NR..OQUAKE_NR + MLBUA_NT];
    let rho = &init_msg[OQUAKE_NR + MLBUA_NT..];

    let eff = derive_effective_prs(dst, prs, public_context, secret_context)?;

    let mut s_pad = Zeroizing::new([0u8; OQUAKE_NR]);
    let hk_s = hkdf_extract(&eff[..], &[dst, b"OQUAKE", rho, t]);
    hkdf_expand(&hk_s, dst, b"s_pad", &mut s_pad[..])?;
    let mut r = Zeroizing::new([0u8; OQUAKE_NR]);
    xor_into(&mut r[..], s, &s_pad[..]);

    let mut t_pad = Zeroizing::new([0u8; MLBUA_NT]);
    let hk_t = hkdf_extract(&eff[..], &[dst, b"OQUAKE", rho, &r[..]]);
    hkdf_expand(&hk_t, dst, b"T_pad", &mut t_pad[..])?;
    let mut pk = Zeroizing::new([0u8; MLBUA_PK_LEN]);
    xor_into(&mut pk[..MLBUA_NT], t, &t_pad[..]);
    pk[MLBUA_NT..].copy_from_slice(rho);

    let (k, ct) = ml_bua_skem_encaps_derand(&pk, encaps_m);
    let hk_sk = hkdf_extract(
        &eff[..],
        &[dst, b"OQUAKE", s, t, rho, &pk[..], &ct, k.as_bytes()],
    );
    let mut h = [0u8; OQUAKE_NKC];
    let mut key = Zeroizing::new([0u8; OQUAKE_KEY_LEN]);
    hkdf_expand(&hk_sk, dst, b"confirm", &mut h)?;
    hkdf_expand(&hk_sk, dst, b"key", &mut key[..])?;

    let mut resp = [0u8; OQUAKE_RESP_LEN];
    resp[..MLBUA_CT_LEN].copy_from_slice(&ct);
    resp[MLBUA_CT_LEN..].copy_from_slice(&h);
    let th = transcript_hash(dst, b"OQUAKE", &[public_context, s, t, rho, &ct, &h])?;
    Ok((resp, OquakeKey(*key), th))
}

pub fn oquake_respond<R: EntropySource>(
    dst: &[u8; 32],
    prs: &[u8],
    public_context: &[u8],
    secret_context: &[u8],
    init_msg: &[u8],
    rng: &mut R,
) -> Result<([u8; OQUAKE_RESP_LEN], OquakeKey, [u8; OQUAKE_TH_LEN]), OquakeError> {
    let mut m = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut m[..])
        .map_err(|_| OquakeError::EntropyFailure)?;
    oquake_respond_derand(dst, prs, public_context, secret_context, init_msg, &m)
}

pub fn oquake_finish<R: EntropySource>(
    state: &OquakeState,
    resp_msg: &[u8],
    rng: &mut R,
) -> Result<(OquakeKey, [u8; OQUAKE_TH_LEN]), OquakeError> {
    if resp_msg.len() != OQUAKE_RESP_LEN {
        return Err(OquakeError::InvalidLength);
    }
    let ct: &[u8; MLBUA_CT_LEN] = resp_msg[..MLBUA_CT_LEN].try_into().unwrap();
    let h = &resp_msg[MLBUA_CT_LEN..];

    let th = transcript_hash(
        &state.dst,
        b"OQUAKE",
        &[&state.public_context, &state.s, &state.t, &state.rho, ct, h],
    )?;

    let k = ml_bua_skem_decaps(ct, &state.sk);
    let hk_sk = hkdf_extract(
        &state.effective_prs,
        &[
            &state.dst,
            b"OQUAKE",
            &state.s,
            &state.t,
            &state.rho,
            &state.pk,
            ct,
            k.as_bytes(),
        ],
    );
    let mut h_expected = Zeroizing::new([0u8; OQUAKE_NKC]);
    let mut candidate = Zeroizing::new([0u8; OQUAKE_KEY_LEN]);
    let mut fallback = Zeroizing::new([0u8; OQUAKE_KEY_LEN]);
    hkdf_expand(&hk_sk, &state.dst, b"confirm", &mut h_expected[..])?;
    hkdf_expand(&hk_sk, &state.dst, b"key", &mut candidate[..])?;
    rng.fill_bytes(&mut fallback[..])
        .map_err(|_| OquakeError::EntropyFailure)?;

    let eq = h.ct_eq(&h_expected[..]);
    let mut out = Zeroizing::new([0u8; OQUAKE_KEY_LEN]);
    for ((o, fb), cand) in out.iter_mut().zip(fallback.iter()).zip(candidate.iter()) {
        *o = u8::conditional_select(fb, cand, eq);
    }
    Ok((OquakeKey(*out), th))
}

pub fn combine_cpace_oquake_key(
    dst: &[u8; 32],
    key1: &[u8],
    key2: &OquakeKey,
    th2: &[u8; OQUAKE_TH_LEN],
) -> Result<OquakeKey, OquakeError> {
    let hk = hkdf_extract(key2.as_bytes(), &[dst, b"CPaceOQUAKE", th2, key1]);
    let mut out = Zeroizing::new([0u8; OQUAKE_KEY_LEN]);
    hkdf_expand(&hk, dst, b"key", &mut out[..])?;
    Ok(OquakeKey(*out))
}
