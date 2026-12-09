#![forbid(unsafe_code)]

use core::fmt;
use p384::elliptic_curve::ff::PrimeField;
use p384::elliptic_curve::point::AffineCoordinates;
use p384::elliptic_curve::sec1::ToSec1Point;
use p384::{AffinePoint, FieldBytes, ProjectivePoint, PublicKey, Scalar};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::pq_mlkem1024::{
    CT_BYTES as MLKEM_CT_BYTES, EK_BYTES as MLKEM_EK_BYTES, EntropySource, MlKem1024Ciphertext,
    MlKem1024DecapsKey, MlKem1024EncapsKey, PqError, mlkem1024_decaps, mlkem1024_encaps_internal,
    mlkem1024_keygen_internal, sha3_256, shake256_fill,
};

pub const LABEL: &[u8; 14] = b"MLKEM1024-P384";
pub const SEED_BYTES: usize = 32;
pub const P384_ELEMENT_BYTES: usize = 97;
pub const P384_SCALAR_BYTES: usize = 48;
pub const EK_BYTES: usize = MLKEM_EK_BYTES + P384_ELEMENT_BYTES;
pub const CT_BYTES: usize = MLKEM_CT_BYTES + P384_ELEMENT_BYTES;
pub const SS_BYTES: usize = 32;
pub const ENCAPS_RANDOMNESS_BYTES: usize = MLKEM_MESSAGE_BYTES + P384_SEED_BYTES;

const MLKEM_SEED_BYTES: usize = 64;
const MLKEM_MESSAGE_BYTES: usize = 32;
const P384_SEED_BYTES: usize = 48;
const P384_SHARED_SECRET_BYTES: usize = 48;
const EXPANDED_SEED_BYTES: usize = MLKEM_SEED_BYTES + P384_SEED_BYTES;
const SEC1_UNCOMPRESSED_TAG: u8 = 0x04;
const STACK_SCRUB_WORDS: usize = if cfg!(debug_assertions) { 16384 } else { 8192 };

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HybridKemError {
    InvalidLength,
    InvalidEncapsulationKey,
    InvalidCiphertext,
    ScalarRejected,
    EntropyFailure,
}

impl fmt::Display for HybridKemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength => write!(f, "invalid MLKEM1024-P384 buffer length"),
            Self::InvalidEncapsulationKey => {
                write!(
                    f,
                    "MLKEM1024-P384 encapsulation key is not a valid ML-KEM-1024 key and P-384 point"
                )
            }
            Self::InvalidCiphertext => {
                write!(
                    f,
                    "MLKEM1024-P384 ciphertext does not end in a valid uncompressed P-384 point"
                )
            }
            Self::ScalarRejected => {
                write!(f, "P-384 rejection sampling found no scalar in the seed")
            }
            Self::EntropyFailure => write!(f, "CSPRNG entropy source failure"),
        }
    }
}

impl std::error::Error for HybridKemError {}

impl From<PqError> for HybridKemError {
    fn from(error: PqError) -> Self {
        match error {
            PqError::InvalidLength => Self::InvalidLength,
            PqError::EntropyFailure => Self::EntropyFailure,
            PqError::InvalidEncapsulationKey | PqError::InvalidDecapsulationKey => {
                Self::InvalidEncapsulationKey
            }
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct MlKem1024P384EncapsKey {
    bytes: [u8; EK_BYTES],
    pq: MlKem1024EncapsKey,
    t: PublicKey,
}

impl MlKem1024P384EncapsKey {
    pub fn from_bytes(raw: &[u8]) -> Result<Self, HybridKemError> {
        if raw.len() != EK_BYTES {
            return Err(HybridKemError::InvalidLength);
        }
        let pq = MlKem1024EncapsKey::from_bytes(&raw[..MLKEM_EK_BYTES])
            .map_err(|_| HybridKemError::InvalidEncapsulationKey)?;
        let t = decode_element(&raw[MLKEM_EK_BYTES..])
            .ok_or(HybridKemError::InvalidEncapsulationKey)?;
        let mut bytes = [0u8; EK_BYTES];
        bytes.copy_from_slice(raw);
        Ok(Self { bytes, pq, t })
    }

    pub fn as_bytes(&self) -> &[u8; EK_BYTES] {
        &self.bytes
    }

    fn t_bytes(&self) -> &[u8] {
        &self.bytes[MLKEM_EK_BYTES..]
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MlKem1024P384DecapsKey {
    seed: [u8; SEED_BYTES],
    pq: MlKem1024DecapsKey,
    t: [u8; P384_SCALAR_BYTES],
    #[zeroize(skip)]
    ek: MlKem1024P384EncapsKey,
}

impl MlKem1024P384DecapsKey {
    pub fn from_seed(seed: &[u8; SEED_BYTES]) -> Result<Self, HybridKemError> {
        with_scrubbed_stack(|| derive_key_pair_unscrubbed(seed).map(|(_, dk)| dk))
    }

    pub fn as_seed(&self) -> &[u8; SEED_BYTES] {
        &self.seed
    }

    pub fn encapsulation_key(&self) -> MlKem1024P384EncapsKey {
        self.ek.clone()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct MlKem1024P384Ciphertext {
    bytes: [u8; CT_BYTES],
}

impl MlKem1024P384Ciphertext {
    pub fn from_bytes(raw: &[u8]) -> Result<Self, HybridKemError> {
        if raw.len() != CT_BYTES {
            return Err(HybridKemError::InvalidLength);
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
pub struct MlKem1024P384SharedSecret {
    bytes: [u8; SS_BYTES],
}

impl MlKem1024P384SharedSecret {
    pub fn as_bytes(&self) -> &[u8; SS_BYTES] {
        &self.bytes
    }

    pub fn constant_time_eq(&self, other: &Self) -> bool {
        bool::from(self.bytes.ct_eq(&other.bytes))
    }
}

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

fn random_scalar(seed: &[u8; P384_SEED_BYTES]) -> Result<Scalar, HybridKemError> {
    let candidate = Option::<Scalar>::from(Scalar::from_repr(FieldBytes::from(*seed)));
    match candidate {
        Some(scalar) if !bool::from(scalar.is_zero()) => Ok(scalar),
        _ => Err(HybridKemError::ScalarRejected),
    }
}

fn encode_element(point: &AffinePoint) -> [u8; P384_ELEMENT_BYTES] {
    let mut out = [0u8; P384_ELEMENT_BYTES];
    out.copy_from_slice(point.to_uncompressed_point().as_slice());
    out
}

fn decode_element(bytes: &[u8]) -> Option<PublicKey> {
    if bytes.len() != P384_ELEMENT_BYTES || bytes[0] != SEC1_UNCOMPRESSED_TAG {
        return None;
    }
    PublicKey::from_sec1_bytes(bytes).ok()
}

fn element_to_shared_secret(point: &AffinePoint) -> [u8; P384_SHARED_SECRET_BYTES] {
    let mut out = [0u8; P384_SHARED_SECRET_BYTES];
    out.copy_from_slice(point.x().as_slice());
    out
}

fn combine(
    ss_pq: &[u8],
    ss_t: &[u8; P384_SHARED_SECRET_BYTES],
    ct_t: &[u8],
    ek_t: &[u8],
) -> [u8; SS_BYTES] {
    sha3_256(&[ss_pq, ss_t, ct_t, ek_t, LABEL])
}

pub fn mlkem1024_p384_keygen<R: EntropySource>(
    rng: &mut R,
) -> Result<(MlKem1024P384EncapsKey, MlKem1024P384DecapsKey), HybridKemError> {
    with_scrubbed_stack(|| {
        let mut seed = [0u8; SEED_BYTES];
        let result = rng
            .fill_bytes(&mut seed)
            .map_err(|_| HybridKemError::EntropyFailure)
            .and_then(|()| derive_key_pair_unscrubbed(&seed));
        seed.zeroize();
        result
    })
}

pub fn mlkem1024_p384_derive_key_pair(
    seed: &[u8; SEED_BYTES],
) -> Result<(MlKem1024P384EncapsKey, MlKem1024P384DecapsKey), HybridKemError> {
    with_scrubbed_stack(|| derive_key_pair_unscrubbed(seed))
}

fn derive_key_pair_unscrubbed(
    seed: &[u8; SEED_BYTES],
) -> Result<(MlKem1024P384EncapsKey, MlKem1024P384DecapsKey), HybridKemError> {
    let mut expanded = [0u8; EXPANDED_SEED_BYTES];
    shake256_fill(&[seed], &mut expanded);
    let mut d = [0u8; 32];
    let mut z = [0u8; 32];
    let mut t = [0u8; P384_SEED_BYTES];
    d.copy_from_slice(&expanded[..32]);
    z.copy_from_slice(&expanded[32..MLKEM_SEED_BYTES]);
    t.copy_from_slice(&expanded[MLKEM_SEED_BYTES..]);
    expanded.zeroize();

    let static_scalar = match random_scalar(&t) {
        Ok(scalar) => scalar,
        Err(error) => {
            d.zeroize();
            z.zeroize();
            t.zeroize();
            return Err(error);
        }
    };
    let (pq_ek, pq_dk) = mlkem1024_keygen_internal(&d, &z);
    d.zeroize();
    z.zeroize();

    let static_point = (ProjectivePoint::GENERATOR * static_scalar).to_affine();
    let static_public = match PublicKey::from_affine(static_point) {
        Ok(public) => public,
        Err(_) => {
            t.zeroize();
            return Err(HybridKemError::ScalarRejected);
        }
    };
    let mut bytes = [0u8; EK_BYTES];
    bytes[..MLKEM_EK_BYTES].copy_from_slice(pq_ek.as_bytes());
    bytes[MLKEM_EK_BYTES..].copy_from_slice(&encode_element(&static_point));

    let ek = MlKem1024P384EncapsKey {
        bytes,
        pq: pq_ek,
        t: static_public,
    };
    let dk = MlKem1024P384DecapsKey {
        seed: *seed,
        pq: pq_dk,
        t,
        ek: ek.clone(),
    };
    Ok((ek, dk))
}

pub fn mlkem1024_p384_encaps<R: EntropySource>(
    ek: &MlKem1024P384EncapsKey,
    rng: &mut R,
) -> Result<(MlKem1024P384Ciphertext, MlKem1024P384SharedSecret), HybridKemError> {
    with_scrubbed_stack(|| {
        let mut randomness = [0u8; ENCAPS_RANDOMNESS_BYTES];
        let result = rng
            .fill_bytes(&mut randomness)
            .map_err(|_| HybridKemError::EntropyFailure)
            .and_then(|()| encaps_unscrubbed(ek, &randomness));
        randomness.zeroize();
        result
    })
}

pub fn mlkem1024_p384_encaps_derand(
    ek: &MlKem1024P384EncapsKey,
    randomness: &[u8; ENCAPS_RANDOMNESS_BYTES],
) -> Result<(MlKem1024P384Ciphertext, MlKem1024P384SharedSecret), HybridKemError> {
    with_scrubbed_stack(|| encaps_unscrubbed(ek, randomness))
}

fn encaps_unscrubbed(
    ek: &MlKem1024P384EncapsKey,
    randomness: &[u8; ENCAPS_RANDOMNESS_BYTES],
) -> Result<(MlKem1024P384Ciphertext, MlKem1024P384SharedSecret), HybridKemError> {
    let mut m = [0u8; MLKEM_MESSAGE_BYTES];
    let mut ephemeral_seed = [0u8; P384_SEED_BYTES];
    m.copy_from_slice(&randomness[..MLKEM_MESSAGE_BYTES]);
    ephemeral_seed.copy_from_slice(&randomness[MLKEM_MESSAGE_BYTES..]);
    let ephemeral = random_scalar(&ephemeral_seed);
    ephemeral_seed.zeroize();
    let ephemeral = match ephemeral {
        Ok(scalar) => scalar,
        Err(error) => {
            m.zeroize();
            return Err(error);
        }
    };

    let (pq_ct, pq_ss) = mlkem1024_encaps_internal(&ek.pq, &m);
    m.zeroize();

    let ct_t = encode_element(&(ProjectivePoint::GENERATOR * ephemeral).to_affine());
    let mut ss_t = element_to_shared_secret(&(ek.t.to_projective() * ephemeral).to_affine());
    let ss = combine(pq_ss.as_bytes(), &ss_t, &ct_t, ek.t_bytes());
    ss_t.zeroize();

    let mut bytes = [0u8; CT_BYTES];
    bytes[..MLKEM_CT_BYTES].copy_from_slice(pq_ct.as_bytes());
    bytes[MLKEM_CT_BYTES..].copy_from_slice(&ct_t);
    Ok((
        MlKem1024P384Ciphertext { bytes },
        MlKem1024P384SharedSecret { bytes: ss },
    ))
}

pub fn mlkem1024_p384_decaps(
    dk: &MlKem1024P384DecapsKey,
    ct: &MlKem1024P384Ciphertext,
) -> Result<MlKem1024P384SharedSecret, HybridKemError> {
    with_scrubbed_stack(|| decaps_unscrubbed(dk, ct))
}

fn decaps_unscrubbed(
    dk: &MlKem1024P384DecapsKey,
    ct: &MlKem1024P384Ciphertext,
) -> Result<MlKem1024P384SharedSecret, HybridKemError> {
    let ct_t = &ct.bytes[MLKEM_CT_BYTES..];
    let ephemeral_public = decode_element(ct_t).ok_or(HybridKemError::InvalidCiphertext)?;
    let pq_ct = MlKem1024Ciphertext::from_bytes(&ct.bytes[..MLKEM_CT_BYTES])?;
    let pq_ss = mlkem1024_decaps(&dk.pq, &pq_ct);
    let static_scalar = random_scalar(&dk.t)?;
    let mut ss_t =
        element_to_shared_secret(&(ephemeral_public.to_projective() * static_scalar).to_affine());
    let ss = combine(pq_ss.as_bytes(), &ss_t, ct_t, dk.ek.t_bytes());
    ss_t.zeroize();
    Ok(MlKem1024P384SharedSecret { bytes: ss })
}
