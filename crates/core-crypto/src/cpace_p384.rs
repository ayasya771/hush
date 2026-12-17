#![forbid(unsafe_code)]

use core::fmt;
use p384::{
    FieldBytes, NistP384, ProjectivePoint, Scalar,
    elliptic_curve::{ff::PrimeField, group::Group, sec1::ToSec1Point},
    hash2curve::GroupDigest,
};
use sha2::{Digest, Sha384};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::oquake::OquakeError;
use crate::pq_mlkem1024::EntropySource;

pub const CPACE_P384_SCALAR_BYTES: usize = 48;
pub const CPACE_P384_POINT_BYTES: usize = 97;
pub const CPACE_P384_ISK_BYTES: usize = 48;

const CPACE_P384_DSI: &[u8] = b"CPaceP384_XMD:SHA-384_SSWU_NU_";
const CPACE_P384_DSI_ISK: &[u8] = b"CPaceP384_XMD:SHA-384_SSWU_NU__ISK";
const CPACE_P384_DST: &[u8] = b"CPaceP384_XMD:SHA-384_SSWU_NU__DST";
const HASH_BLOCK_SIZE: usize = 128;
type TranscriptFn = fn(&[u8], &[u8], &[u8], &[u8]) -> Vec<u8>;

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
pub struct CpaceP384Element(ProjectivePoint);

impl CpaceP384Element {
    pub fn as_projective(&self) -> &ProjectivePoint {
        &self.0
    }

    pub fn to_bytes(&self) -> [u8; CPACE_P384_POINT_BYTES] {
        point_to_bytes(&self.0)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CpaceP384Error> {
        if bytes.len() != CPACE_P384_POINT_BYTES {
            return Err(CpaceP384Error::InvalidLength);
        }
        let pk =
            p384::PublicKey::from_sec1_bytes(bytes).map_err(|_| CpaceP384Error::InvalidPoint)?;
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
pub struct CpaceP384Secret([u8; CPACE_P384_ISK_BYTES]);

impl CpaceP384Secret {
    pub fn as_bytes(&self) -> &[u8; CPACE_P384_ISK_BYTES] {
        &self.0
    }

    pub fn constant_time_eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CpaceP384Exchange {
    scalar: Scalar,
    sid: Vec<u8>,
    public_share: [u8; CPACE_P384_POINT_BYTES],
    associated_data: Vec<u8>,
}

impl CpaceP384Exchange {
    pub fn public_share(&self) -> &[u8; CPACE_P384_POINT_BYTES] {
        &self.public_share
    }

    pub fn scalar_bytes(&self) -> [u8; CPACE_P384_SCALAR_BYTES] {
        self.scalar.to_repr().into()
    }

    pub fn associated_data(&self) -> &[u8] {
        &self.associated_data
    }
}

fn leb128_len(mut n: usize) -> usize {
    let mut len = 1;
    while n >= 0x80 {
        n >>= 7;
        len += 1;
    }
    len
}

fn leb128_encode(mut n: usize, out: &mut [u8; 10]) -> usize {
    let mut len = 0;
    loop {
        let mut byte = (n & 0x7f) as u8;
        n >>= 7;
        if n != 0 {
            byte |= 0x80;
        }
        out[len] = byte;
        len += 1;
        if n == 0 {
            return len;
        }
    }
}

fn push_lv(out: &mut Vec<u8>, bytes: &[u8]) {
    let mut len = [0u8; 10];
    let n = leb128_encode(bytes.len(), &mut len);
    out.extend_from_slice(&len[..n]);
    out.extend_from_slice(bytes);
}

fn lv_cat(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        parts
            .iter()
            .map(|part| leb128_len(part.len()) + part.len())
            .sum(),
    );
    for part in parts {
        push_lv(&mut out, part);
    }
    out
}

fn update_lv_cat<D: Digest>(hasher: &mut D, parts: &[&[u8]]) {
    let mut len = [0u8; 10];
    for part in parts {
        let n = leb128_encode(part.len(), &mut len);
        hasher.update(&len[..n]);
        hasher.update(part);
    }
}

fn generator_string(dsi: &[u8], prs: &[u8], ci: &[u8], sid: &[u8], s_in_bytes: usize) -> Vec<u8> {
    let zpad = s_in_bytes
        .saturating_sub(leb128_len(dsi.len()) + dsi.len() + leb128_len(prs.len()) + prs.len() + 1);
    let mut out = Vec::with_capacity(
        leb128_len(dsi.len())
            + dsi.len()
            + leb128_len(prs.len())
            + prs.len()
            + leb128_len(zpad)
            + zpad
            + leb128_len(ci.len())
            + ci.len()
            + leb128_len(sid.len())
            + sid.len(),
    );
    push_lv(&mut out, dsi);
    push_lv(&mut out, prs);
    let mut len = [0u8; 10];
    let n = leb128_encode(zpad, &mut len);
    out.extend_from_slice(&len[..n]);
    out.resize(out.len() + zpad, 0);
    push_lv(&mut out, ci);
    push_lv(&mut out, sid);
    out
}

fn transcript_ir(ya: &[u8], ada: &[u8], yb: &[u8], adb: &[u8]) -> Vec<u8> {
    lv_cat(&[ya, ada, yb, adb])
}

fn transcript_oc(ya: &[u8], ada: &[u8], yb: &[u8], adb: &[u8]) -> Vec<u8> {
    let (first, second) = ordered_lv_pair(ya, ada, yb, adb);
    let mut out = Vec::with_capacity(2 + first.len() + second.len());
    out.extend_from_slice(b"oc");
    out.extend_from_slice(&first);
    out.extend_from_slice(&second);
    out
}

fn ordered_lv_pair(ya: &[u8], ada: &[u8], yb: &[u8], adb: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let a = lv_cat(&[ya, ada]);
    let b = lv_cat(&[yb, adb]);
    if a > b { (a, b) } else { (b, a) }
}

fn point_to_bytes(point: &ProjectivePoint) -> [u8; CPACE_P384_POINT_BYTES] {
    let encoded = point.to_affine().to_uncompressed_point();
    encoded.as_slice().try_into().unwrap()
}

fn point_to_x(point: &ProjectivePoint) -> [u8; CPACE_P384_SCALAR_BYTES] {
    let encoded = point.to_affine().to_uncompressed_point();
    encoded.as_slice()[1..=CPACE_P384_SCALAR_BYTES]
        .try_into()
        .unwrap()
}

fn calculate_generator(
    prs: &[u8],
    ci: &[u8],
    sid: &[u8],
) -> Result<ProjectivePoint, CpaceP384Error> {
    let gen_str = Zeroizing::new(generator_string(
        CPACE_P384_DSI,
        prs,
        ci,
        sid,
        HASH_BLOCK_SIZE,
    ));
    NistP384::encode_from_bytes(&[gen_str.as_slice()], &[CPACE_P384_DST])
        .map_err(|_| CpaceP384Error::HashToCurveFailure)
}

fn sample_scalar<R: EntropySource>(rng: &mut R) -> Result<Scalar, CpaceP384Error> {
    let mut buf = Zeroizing::new([0u8; CPACE_P384_SCALAR_BYTES]);
    for _ in 0..64 {
        rng.fill_bytes(&mut buf[..])
            .map_err(|_| CpaceP384Error::EntropyFailure)?;
        let candidate = Option::<Scalar>::from(Scalar::from_repr(FieldBytes::from(*buf)));
        if let Some(scalar) = candidate
            && !bool::from(scalar.is_zero())
        {
            return Ok(scalar);
        }
    }
    Err(CpaceP384Error::InvalidScalar)
}

fn scalar_mult(
    scalar: &Scalar,
    point: &ProjectivePoint,
) -> Result<ProjectivePoint, CpaceP384Error> {
    let out = point * scalar;
    if out.is_identity().into() {
        Err(CpaceP384Error::NeutralElement)
    } else {
        Ok(out)
    }
}

fn scalar_mult_vfy(
    scalar: &Scalar,
    encoded: &[u8],
) -> Result<[u8; CPACE_P384_SCALAR_BYTES], CpaceP384Error> {
    let point = CpaceP384Element::from_bytes(encoded)?;
    let shared = Zeroizing::new(scalar_mult(scalar, point.as_projective())?);
    Ok(point_to_x(&shared))
}

fn derive_isk(sid: &[u8], k: &[u8; CPACE_P384_SCALAR_BYTES], transcript: &[u8]) -> CpaceP384Secret {
    let mut hasher = Sha384::new();
    update_lv_cat(&mut hasher, &[CPACE_P384_DSI_ISK, sid, k]);
    hasher.update(transcript);
    CpaceP384Secret(hasher.finalize().into())
}

pub fn cpace_p384_offer<R: EntropySource>(
    prs: &[u8],
    ci: &[u8],
    sid: &[u8],
    ada: &[u8],
    rng: &mut R,
) -> Result<(CpaceP384Exchange, [u8; CPACE_P384_POINT_BYTES]), CpaceP384Error> {
    let generator = calculate_generator(prs, ci, sid)?;
    let scalar = sample_scalar(rng)?;
    let public_share = point_to_bytes(&scalar_mult(&scalar, &generator)?);
    let state = CpaceP384Exchange {
        scalar,
        sid: sid.to_vec(),
        public_share,
        associated_data: ada.to_vec(),
    };
    Ok((state, public_share))
}

pub fn cpace_p384_answer<R: EntropySource>(
    prs: &[u8],
    ci: &[u8],
    sid: &[u8],
    adb: &[u8],
    peer_share: &[u8],
    peer_ad: &[u8],
    rng: &mut R,
) -> Result<
    (
        CpaceP384Exchange,
        [u8; CPACE_P384_POINT_BYTES],
        CpaceP384Secret,
    ),
    CpaceP384Error,
> {
    let (state, public_share) = cpace_p384_offer(prs, ci, sid, adb, rng)?;
    let k = Zeroizing::new(scalar_mult_vfy(&state.scalar, peer_share)?);
    let isk = derive_isk(
        sid,
        &k,
        &transcript_ir(peer_share, peer_ad, &public_share, adb),
    );
    Ok((state, public_share, isk))
}

fn seal_with(
    state: &CpaceP384Exchange,
    peer_share: &[u8],
    peer_ad: &[u8],
    transcript: TranscriptFn,
) -> Result<CpaceP384Secret, CpaceP384Error> {
    let k = Zeroizing::new(scalar_mult_vfy(&state.scalar, peer_share)?);
    Ok(derive_isk(
        &state.sid,
        &k,
        &transcript(
            &state.public_share,
            &state.associated_data,
            peer_share,
            peer_ad,
        ),
    ))
}

pub fn cpace_p384_seal(
    state: &CpaceP384Exchange,
    peer_share: &[u8],
    peer_ad: &[u8],
) -> Result<CpaceP384Secret, CpaceP384Error> {
    seal_with(state, peer_share, peer_ad, transcript_ir)
}

pub fn cpace_p384_seal_ordered(
    state: &CpaceP384Exchange,
    peer_share: &[u8],
    peer_ad: &[u8],
) -> Result<CpaceP384Secret, CpaceP384Error> {
    seal_with(state, peer_share, peer_ad, transcript_oc)
}

fn session_id_start() -> Sha384 {
    let mut hasher = Sha384::new();
    hasher.update(b"CPaceSidOutput");
    hasher
}

pub fn cpace_p384_session_id_in_order(
    ya: &[u8],
    ada: &[u8],
    yb: &[u8],
    adb: &[u8],
) -> [u8; CPACE_P384_ISK_BYTES] {
    let mut hasher = session_id_start();
    update_lv_cat(&mut hasher, &[ya, ada, yb, adb]);
    hasher.finalize().into()
}

pub fn cpace_p384_session_id_ordered(
    ya: &[u8],
    ada: &[u8],
    yb: &[u8],
    adb: &[u8],
) -> [u8; CPACE_P384_ISK_BYTES] {
    let (first, second) = ordered_lv_pair(ya, ada, yb, adb);
    let mut hasher = session_id_start();
    hasher.update(b"oc");
    hasher.update(&first);
    hasher.update(&second);
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq_mlkem1024::{EntropySource, PqError};

    struct FixedEntropy([u8; CPACE_P384_SCALAR_BYTES]);

    impl EntropySource for FixedEntropy {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), PqError> {
            dest.copy_from_slice(&self.0);
            Ok(())
        }
    }

    fn hex_to_bytes(hex: &str) -> Vec<u8> {
        let hex = hex
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>();
        assert_eq!(hex.len() % 2, 0);
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    type VectorInputs = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

    fn inputs() -> VectorInputs {
        (
            hex_to_bytes("0b415f696e69746961746f720b425f726573706f6e646572"),
            hex_to_bytes("5b3773aa90e8f23c61563a4b645b276c"),
            hex_to_bytes(
                "ef433dd5ad142c860e7cb6400dd315d388d5ec5420c550e9d6f0907f375d988bc4d704837e43561c497e7dd93edcdb9d",
            ),
            hex_to_bytes(
                "50b0e36b95a2edfaa8342b843dddc90b175330f2399c1b36586dedda3c255975f30be6a750f9404fccc62a6323b5e471",
            ),
            hex_to_bytes(
                "03ad91b03f8312fdd6aa1986dafc684adb2d93a1248e99a22843c502397903b464768f57d2ef19fda00542dc7636031f",
            ),
        )
    }

    fn scalar_from_hex(hex: &str) -> Scalar {
        let bytes: [u8; CPACE_P384_SCALAR_BYTES] = hex_to_bytes(hex).try_into().unwrap();
        Scalar::from_repr(FieldBytes::from(bytes)).unwrap()
    }

    fn shares() -> (Vec<u8>, Vec<u8>) {
        (
            hex_to_bytes(
                "043973faff49d85b1a14f114d0550a8ec0e5defcc7399c2e19003251b1ddb9e786489b66be3cf8601880bd426a8a52f96968229d35032ac9cc3ef6c1fd67ce1f7979bb1be9f4ff63e34fc6df42ebb481989596f63c6bd987fffd2527bdfd6b05d6",
            ),
            hex_to_bytes(
                "04a94b80cc266671a00ef719ee249bda79cbf66788784611e9c188352ac7dbf23f730a4c3ea320e7a27a657ac336e7ee9c9bf49a5dcb715bb9b2ac2e5433bba61b2b186b7d6a539015096f351b36df579469d50a2f7ca1c615bd7e28633e5faefb",
            ),
        )
    }

    #[test]
    fn official_b6_1_generator() {
        let (ci, sid, _, _, _) = inputs();
        let gen_str = generator_string(CPACE_P384_DSI, b"Password", &ci, &sid, HASH_BLOCK_SIZE);
        let expected_string = hex_to_bytes(
            "1e4350616365503338345f584d443a5348412d3338345f535357555f4e555f0850617373776f726457000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000180b415f696e69746961746f720b425f726573706f6e646572105b3773aa90e8f23c61563a4b645b276c",
        );
        assert_eq!(gen_str, expected_string);
        assert_eq!(gen_str.len(), 170);
        let generator = calculate_generator(b"Password", &ci, &sid).unwrap();
        let expected = hex_to_bytes(
            "04d938e00eaa8d44fcac33dd5d10404f0c57e0fb1dfdcca3fae47a6a14bbe52a6ac82a856d9de14e0223a1e1a5bd3fb38be951af748723f8f64835217ad5bc05a4fc0e1d7c17cf14c3bda93d05cef96b86483fc5f51570fc27f0a3c19cd2ece2a2",
        );
        assert_eq!(point_to_bytes(&generator).as_slice(), expected.as_slice());
    }

    #[test]
    fn official_b6_2_message_a() {
        let (ci, sid, ya, _, _) = inputs();
        let (state, share) = cpace_p384_offer(
            b"Password",
            &ci,
            &sid,
            b"ADa",
            &mut FixedEntropy(ya.try_into().unwrap()),
        )
        .unwrap();
        let (expected, _) = shares();
        assert_eq!(share.as_slice(), expected.as_slice());
        assert_eq!(state.associated_data(), b"ADa");
    }

    #[test]
    fn official_b6_3_message_b() {
        let (ci, sid, _, yb, _) = inputs();
        let (ya, _) = shares();
        let (_, share, _) = cpace_p384_answer(
            b"Password",
            &ci,
            &sid,
            b"ADb",
            &ya,
            b"ADa",
            &mut FixedEntropy(yb.try_into().unwrap()),
        )
        .unwrap();
        let (_, expected) = shares();
        assert_eq!(share.as_slice(), expected.as_slice());
    }

    #[test]
    fn official_b6_4_b6_5_secret_and_isk_ir() {
        let (ci, sid, ya, yb, expected_k) = inputs();
        let (share_a, share_b) = shares();
        assert_eq!(scalar_mult_vfy(&scalar_from_hex("ef433dd5ad142c860e7cb6400dd315d388d5ec5420c550e9d6f0907f375d988bc4d704837e43561c497e7dd93edcdb9d"), &share_b).unwrap().as_slice(), expected_k.as_slice());
        let expected_isk = hex_to_bytes(
            "407d3e94916138a8a0cd3b6b64cdbd9a665fd83e706508649bc43b047b73cf27017d2cc74533f18a5075a6748de5a026",
        );
        let (state_a, _) = cpace_p384_offer(
            b"Password",
            &ci,
            &sid,
            b"ADa",
            &mut FixedEntropy(ya.try_into().unwrap()),
        )
        .unwrap();
        let (_, _, isk_b) = cpace_p384_answer(
            b"Password",
            &ci,
            &sid,
            b"ADb",
            &share_a,
            b"ADa",
            &mut FixedEntropy(yb.try_into().unwrap()),
        )
        .unwrap();
        let isk_a = cpace_p384_seal(&state_a, &share_b, b"ADb").unwrap();
        assert_eq!(isk_a.as_bytes().as_slice(), expected_isk.as_slice());
        assert!(isk_a.constant_time_eq(&isk_b));
    }

    #[test]
    fn official_b6_6_isk_oc() {
        let (ci, sid, ya, yb, _) = inputs();
        let (share_a, share_b) = shares();
        let expected = hex_to_bytes(
            "b2c28ddad4a77680469bd090bad8098d1c22e7050553acdacd13614deed72bb7821c50ddc4b30b4b54151e07077d1985",
        );
        let (state_a, _) = cpace_p384_offer(
            b"Password",
            &ci,
            &sid,
            b"ADa",
            &mut FixedEntropy(ya.try_into().unwrap()),
        )
        .unwrap();
        let (state_b, _, _) = cpace_p384_answer(
            b"Password",
            &ci,
            &sid,
            b"ADb",
            &share_a,
            b"ADa",
            &mut FixedEntropy(yb.try_into().unwrap()),
        )
        .unwrap();
        let isk_a = cpace_p384_seal_ordered(&state_a, &share_b, b"ADb").unwrap();
        let isk_b = cpace_p384_seal_ordered(&state_b, &share_a, b"ADa").unwrap();
        assert_eq!(isk_a.as_bytes().as_slice(), expected.as_slice());
        assert!(isk_a.constant_time_eq(&isk_b));
    }

    #[test]
    fn official_b6_7_session_ids() {
        let (share_a, share_b) = shares();
        let expected_ir = hex_to_bytes(
            "ad0247e90c1124ce6da6f62d55daf30fada0b08160164bb93ccd5a2df9750b91a4517184872e2bcfb4fff83bbad02371",
        );
        let expected_oc = hex_to_bytes(
            "4c7b6523ae4c7a5df9d709b59dd1b033152040715391c7ed7c60a12cc3f40e251fbda5b78c63bc465dac5ca6046f3fc0",
        );
        assert_eq!(
            cpace_p384_session_id_in_order(&share_a, b"ADa", &share_b, b"ADb").as_slice(),
            expected_ir.as_slice()
        );
        assert_eq!(
            cpace_p384_session_id_ordered(&share_a, b"ADa", &share_b, b"ADb").as_slice(),
            expected_oc.as_slice()
        );
    }

    #[test]
    fn official_b6_10_b6_11_scalar_multiplication_and_rejection() {
        let s = scalar_from_hex(
            "6e8a99a5cdd408eae98e1b8aed286e7b12adbbdac7f2c628d9060ce92ae0d90bd57a564fd3500fbcce3425dc94ba0ade",
        );
        let x = hex_to_bytes(
            "045b4cd53c4506cc04ba4c44f2762d5d32c3e55df25b8baa5571b1657ad9576efea8259f0684de065a470585b4be876748c7797054f3defef21b77f83d53bac57c89d52aa4d6dd5872bd281989b138359698009f8ac1f301538badcce9d9f4036e",
        );
        let point = CpaceP384Element::from_bytes(&x).unwrap();
        let full = scalar_mult(&s, point.as_projective()).unwrap();
        let expected_full = hex_to_bytes(
            "0465c28db05fd9f9a93651c5cc31eae49c4e5246b46489b8f61058733173a033cda76c3e3ea5352b804e67fdbe2e334be8245dad5c8c993e63bacf0456478f29b71b6c859f13676f84ff150d2741f028f560584a0bdba19a63df62c08949c2fd6d",
        );
        assert_eq!(point_to_bytes(&full).as_slice(), expected_full.as_slice());
        assert_eq!(
            scalar_mult_vfy(&s, &x).unwrap().as_slice(),
            &expected_full.as_slice()[1..49]
        );
        let invalid_point = hex_to_bytes(
            "045b4cd53c4506cc04ba4c44f2762d5d32c3e55df25b8baa5571b1657ad9576efea8259f0684de065a470585b4be876748c7797054f3defef21b77f83d53bac57c89d52aa4d6dd5872bd281989b138359698009f8ac1f301538badcce9d9f40302",
        );
        assert!(scalar_mult_vfy(&s, &invalid_point).is_err());
        assert!(scalar_mult_vfy(&s, &[0]).is_err());
    }

    #[test]
    fn leb128_length_prefixes_handle_multi_byte_lengths() {
        let p127 = [0x11u8; 127];
        let p128 = [0x22u8; 128];
        let p300 = [0x33u8; 300];
        let parts: [&[u8]; 5] = [b"", b"a", &p127, &p128, &p300];
        let joined = lv_cat(&parts);
        assert_eq!(&joined[..5], &[0x00, 0x01, b'a', 0x7f, 0x11]);
        assert_eq!(&joined[131..136], &[0x80, 0x01, 0x22, 0x22, 0x22]);
        assert_eq!(&joined[261..266], &[0xac, 0x02, 0x33, 0x33, 0x33]);
        assert_eq!(joined.len(), 563);

        let mut incremental = Sha384::new();
        update_lv_cat(&mut incremental, &parts);
        let mut whole = Sha384::new();
        whole.update(&joined);
        assert_eq!(incremental.finalize(), whole.finalize());
    }
}
