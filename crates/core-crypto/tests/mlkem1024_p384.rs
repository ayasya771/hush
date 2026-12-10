use core_crypto::mlkem1024_p384::{
    CT_BYTES, EK_BYTES, ENCAPS_RANDOMNESS_BYTES, HybridKemError, LABEL, MlKem1024P384Ciphertext,
    MlKem1024P384DecapsKey, MlKem1024P384EncapsKey, P384_ELEMENT_BYTES, SEED_BYTES, SS_BYTES,
    mlkem1024_p384_decaps, mlkem1024_p384_derive_key_pair, mlkem1024_p384_encaps,
    mlkem1024_p384_encaps_derand, mlkem1024_p384_keygen,
};
use core_crypto::pq_mlkem1024::{shake256_fill, 
    CT_BYTES as MLKEM_CT_BYTES, EK_BYTES as MLKEM_EK_BYTES, EntropySource, OsEntropy, PqError,
};
use libcrux_ml_kem::mlkem768 as lc768;
use ml_kem::{Decapsulate, KeyExport, ml_kem_1024 as rc};

const P384_ORDER: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973";

struct Vector {
    seed: u8,
    randomness: u8,
    decapsulation_key_pq: &'static str,
    decapsulation_key_t: &'static str,
    encapsulation_key_prefix: &'static str,
    ciphertext_prefix: &'static str,
    shared_secret: &'static str,
}

const MLKEM768_P256_VECTORS: [Vector; 3] = [
    Vector {
        seed: 0x00,
        randomness: 0x64,
        decapsulation_key_pq: "f5977c8283546a63723bc31d2619124f11db4658643336741df81757d5ad3062221e124311ec7f7181568de7938df805d894f5fded465001a04e260a49482cf5",
        decapsulation_key_t: "e00b3f9d338de90488973787b0916a4a9ae8bebf4e2bc07a7bc18f1a62215182",
        encapsulation_key_prefix: "3d209f716752f6408e7f89bceef97ac3",
        ciphertext_prefix: "d81018a94f8078e02105beaa814e0033",
        shared_secret: "9bd018e869bb01b63fb8f5da374a73d347ea14cb2bc570b13d0908e2288ec456",
    },
    Vector {
        seed: 0x01,
        randomness: 0x65,
        decapsulation_key_pq: "dbf77c8d79c80ad6b0763d42a3fe53f0f1dc030220c2e3fedc2aa903abfcad08330db4ba490ccee095988d9355e816055cf986e280532d47cc19f2240cc23419",
        decapsulation_key_t: "a20315485f73a3c17e18a3f155ac33e9a980896b2f17dc7f96a9495d95840560",
        encapsulation_key_prefix: "ec7b50cddc8360f98b189bac73d395ef",
        ciphertext_prefix: "600ecf4026683898d0e339eeea9ebd43",
        shared_secret: "d33a83edb4fb5a7508686ba4ddff001c17ba8890e9e3be067d50c959b512f9be",
    },
    Vector {
        seed: 0x02,
        randomness: 0x66,
        decapsulation_key_pq: "971619c09e6627cea855bbf7817dd36cdbf7d2de912d66aa2d94dd0da30c9ac1200fe81d6ea2b42928de29420fb451103347536bb655a2bab5fbaba8a6786fe9",
        decapsulation_key_t: "96141896442e2dca19ab5f49cc2450f804fa3eb9497f879679274166881596f0",
        encapsulation_key_prefix: "08118d8819772292c976ec971ee30391",
        ciphertext_prefix: "413c55d5710bae6376761dada807daff",
        shared_secret: "d17a7ca859a18cfbb5fc7bcba2ec54aa0e9ac44959023199fff5b60db9f24401",
    },
];

struct Prng(u64);

impl Prng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }

    fn array<const L: usize>(&mut self) -> [u8; L] {
        let mut out = [0u8; L];
        for byte in out.iter_mut() {
            *byte = self.next() as u8;
        }
        out
    }
}

struct FixedEntropy(Vec<u8>);

impl EntropySource for FixedEntropy {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), PqError> {
        if self.0.len() < dest.len() {
            return Err(PqError::EntropyFailure);
        }
        let rest = self.0.split_off(dest.len());
        dest.copy_from_slice(&self.0);
        self.0 = rest;
        Ok(())
    }
}

struct Group {
    seed_bytes: usize,
    scalar_bytes: usize,
    accept: fn(&[u8]) -> bool,
    public: fn(&[u8]) -> Vec<u8>,
    shared: fn(&[u8], &[u8]) -> Option<Vec<u8>>,
}

type CiphertextAndSecret = (Vec<u8>, Vec<u8>);

struct Pq {
    ek_bytes: usize,
    ct_bytes: usize,
    public: fn(&[u8; 64]) -> Vec<u8>,
    encaps: fn(&[u8], &[u8; 32]) -> CiphertextAndSecret,
    decaps: fn(&[u8; 64], &[u8]) -> Vec<u8>,
}

struct Reference {
    label: &'static [u8],
    pq: Pq,
    group: Group,
}

struct KeyPair {
    ek: Vec<u8>,
    seed_pq: [u8; 64],
    dk_t: Vec<u8>,
}

impl Reference {
    fn key_pair(&self, seed: &[u8]) -> Option<KeyPair> {
        let full = prg(seed, 64 + self.group.seed_bytes);
        let mut seed_pq = [0u8; 64];
        seed_pq.copy_from_slice(&full[..64]);
        let dk_t = self.random_scalar(&full[64..])?;
        let mut ek = (self.pq.public)(&seed_pq);
        ek.extend_from_slice(&(self.group.public)(&dk_t));
        Some(KeyPair { ek, seed_pq, dk_t })
    }

    fn random_scalar(&self, seed: &[u8]) -> Option<Vec<u8>> {
        seed.chunks_exact(self.group.scalar_bytes)
            .find(|chunk| (self.group.accept)(chunk))
            .map(<[u8]>::to_vec)
    }

    fn encaps(&self, ek: &[u8], randomness: &[u8]) -> Option<(Vec<u8>, [u8; 32])> {
        let (ek_pq, ek_t) = ek.split_at(self.pq.ek_bytes);
        let mut m = [0u8; 32];
        m.copy_from_slice(&randomness[..32]);
        let (mut ct, ss_pq) = (self.pq.encaps)(ek_pq, &m);
        let sk_e = self.random_scalar(&randomness[randomness.len() - self.group.seed_bytes..])?;
        let ct_t = (self.group.public)(&sk_e);
        let ss_t = (self.group.shared)(ek_t, &sk_e)?;
        let ss = kdf(&[&ss_pq, &ss_t, &ct_t, ek_t, self.label]);
        ct.extend_from_slice(&ct_t);
        Some((ct, ss))
    }

    fn decaps(&self, pair: &KeyPair, ct: &[u8]) -> Option<[u8; 32]> {
        let (ct_pq, ct_t) = ct.split_at(self.pq.ct_bytes);
        let ss_pq = (self.pq.decaps)(&pair.seed_pq, ct_pq);
        let ss_t = (self.group.shared)(ct_t, &pair.dk_t)?;
        Some(kdf(&[
            &ss_pq,
            &ss_t,
            ct_t,
            &pair.ek[self.pq.ek_bytes..],
            self.label,
        ]))
    }
}

fn prg(seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    libcrux_sha3::shake256_ema(&mut out, seed);
    out
}

fn kdf(parts: &[&[u8]]) -> [u8; 32] {
    libcrux_sha3::sha256(&parts.concat())
}

fn p256_scalar(bytes: &[u8]) -> Option<p256::Scalar> {
    use p256::elliptic_curve::Field;
    let repr = p256::FieldBytes::try_from(bytes).ok()?;
    let scalar = Option::<p256::Scalar>::from(
        <p256::Scalar as p256::elliptic_curve::ff::PrimeField>::from_repr(repr),
    )?;
    (!bool::from(scalar.is_zero())).then_some(scalar)
}

fn p256_accept(bytes: &[u8]) -> bool {
    p256_scalar(bytes).is_some()
}

fn p256_public(scalar: &[u8]) -> Vec<u8> {
    use p256::elliptic_curve::sec1::ToSec1Point;
    let point = (p256::ProjectivePoint::GENERATOR * p256_scalar(scalar).unwrap()).to_affine();
    point.to_uncompressed_point().to_vec()
}

fn p256_shared(element: &[u8], scalar: &[u8]) -> Option<Vec<u8>> {
    use p256::elliptic_curve::point::AffineCoordinates;
    if element.len() != 65 || element[0] != 0x04 {
        return None;
    }
    let point = p256::PublicKey::from_sec1_bytes(element).ok()?;
    let product = (point.to_projective() * p256_scalar(scalar)?).to_affine();
    Some(product.x().to_vec())
}

fn p384_scalar(bytes: &[u8]) -> Option<p384::Scalar> {
    let repr = p384::FieldBytes::try_from(bytes).ok()?;
    let scalar = Option::<p384::Scalar>::from(
        <p384::Scalar as p384::elliptic_curve::ff::PrimeField>::from_repr(repr),
    )?;
    (!bool::from(scalar.is_zero())).then_some(scalar)
}

fn p384_accept(bytes: &[u8]) -> bool {
    p384_scalar(bytes).is_some()
}

fn p384_public(scalar: &[u8]) -> Vec<u8> {
    use p384::elliptic_curve::sec1::ToSec1Point;
    let point = (p384::ProjectivePoint::GENERATOR * p384_scalar(scalar).unwrap()).to_affine();
    point.to_uncompressed_point().to_vec()
}

fn p384_shared(element: &[u8], scalar: &[u8]) -> Option<Vec<u8>> {
    use p384::elliptic_curve::point::AffineCoordinates;
    if element.len() != 97 || element[0] != 0x04 {
        return None;
    }
    let point = p384::PublicKey::from_sec1_bytes(element).ok()?;
    let product = (point.to_projective() * p384_scalar(scalar)?).to_affine();
    Some(product.x().to_vec())
}

fn mlkem768_public(seed: &[u8; 64]) -> Vec<u8> {
    lc768::generate_key_pair(*seed)
        .public_key()
        .as_slice()
        .to_vec()
}

fn mlkem768_encaps(ek: &[u8], m: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let public = lc768::MlKem768PublicKey::try_from(ek).unwrap();
    let (ct, ss) = lc768::encapsulate(&public, *m);
    (ct.as_slice().to_vec(), ss.to_vec())
}

fn mlkem768_decaps(seed: &[u8; 64], ct: &[u8]) -> Vec<u8> {
    let pair = lc768::generate_key_pair(*seed);
    let ct = lc768::MlKem768Ciphertext::try_from(ct).unwrap();
    lc768::decapsulate(pair.private_key(), &ct).to_vec()
}

fn mlkem1024_key(seed: &[u8; 64]) -> rc::DecapsulationKey {
    rc::DecapsulationKey::from_seed(ml_kem::Seed::try_from(&seed[..]).unwrap())
}

fn mlkem1024_public(seed: &[u8; 64]) -> Vec<u8> {
    mlkem1024_key(seed).encapsulation_key().to_bytes().to_vec()
}

fn mlkem1024_encaps(ek: &[u8], m: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let key = rc::EncapsulationKey::new(&ml_kem::array::Array::try_from(ek).unwrap()).unwrap();
    let (ct, ss) = key.encapsulate_deterministic(&ml_kem::B32::try_from(&m[..]).unwrap());
    (ct.to_vec(), ss.to_vec())
}

fn mlkem1024_decaps(seed: &[u8; 64], ct: &[u8]) -> Vec<u8> {
    let ct = rc::Ciphertext::try_from(ct).unwrap();
    mlkem1024_key(seed).decapsulate(&ct).to_vec()
}

fn mlkem768_p256() -> Reference {
    Reference {
        label: b"MLKEM768-P256",
        pq: Pq {
            ek_bytes: 1184,
            ct_bytes: 1088,
            public: mlkem768_public,
            encaps: mlkem768_encaps,
            decaps: mlkem768_decaps,
        },
        group: Group {
            seed_bytes: 128,
            scalar_bytes: 32,
            accept: p256_accept,
            public: p256_public,
            shared: p256_shared,
        },
    }
}

fn mlkem1024_p384() -> Reference {
    Reference {
        label: LABEL,
        pq: Pq {
            ek_bytes: MLKEM_EK_BYTES,
            ct_bytes: MLKEM_CT_BYTES,
            public: mlkem1024_public,
            encaps: mlkem1024_encaps,
            decaps: mlkem1024_decaps,
        },
        group: Group {
            seed_bytes: 48,
            scalar_bytes: 48,
            accept: p384_accept,
            public: p384_public,
            shared: p384_shared,
        },
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn derive(seed: &[u8; SEED_BYTES]) -> (MlKem1024P384EncapsKey, MlKem1024P384DecapsKey) {
    mlkem1024_p384_derive_key_pair(seed).expect("seed expands to a valid P-384 scalar")
}

fn with_point(base: &[u8], offset: usize, point: &[u8]) -> Vec<u8> {
    let mut raw = base.to_vec();
    raw[offset..offset + P384_ELEMENT_BYTES].copy_from_slice(point);
    raw
}

fn malformed_points(valid: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut cases = Vec::new();
    for tag in [0x00u8, 0x01, 0x02, 0x03, 0x05, 0x06, 0x07, 0xff] {
        let mut point = valid.to_vec();
        point[0] = tag;
        cases.push((format!("tag {tag:#04x}"), point));
    }
    cases.push(("all zero".to_string(), vec![0u8; P384_ELEMENT_BYTES]));
    let mut origin = vec![0u8; P384_ELEMENT_BYTES];
    origin[0] = 0x04;
    cases.push(("(0, 0)".to_string(), origin));
    let mut wide = vec![0xffu8; P384_ELEMENT_BYTES];
    wide[0] = 0x04;
    cases.push(("coordinates of all ones".to_string(), wide));
    for bit in [0usize, 7, 200, 383, 384, 500, 767] {
        let mut point = valid.to_vec();
        point[1 + bit / 8] ^= 1 << (bit % 8);
        cases.push((format!("bit {bit} of x or y flipped"), point));
    }
    let mut x_plus_p = valid.to_vec();
    let p = unhex(
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
    );
    let mut carry = 0u16;
    for i in (0..48).rev() {
        let sum = x_plus_p[1 + i] as u16 + p[i] as u16 + carry;
        x_plus_p[1 + i] = sum as u8;
        carry = sum >> 8;
    }
    if carry == 0 {
        cases.push(("x + p".to_string(), x_plus_p));
    }
    cases
}

#[test]
fn official_mlkem768_p256_vectors_pin_the_cg_construction() {
    let reference = mlkem768_p256();
    for vector in &MLKEM768_P256_VECTORS {
        let seed = [vector.seed; 32];
        let randomness = [vector.randomness; 32 + 128];
        let pair = reference.key_pair(&seed).unwrap();
        assert_eq!(
            hex(&pair.seed_pq),
            vector.decapsulation_key_pq,
            "seed {:#04x}",
            vector.seed
        );
        assert_eq!(
            hex(&pair.dk_t),
            vector.decapsulation_key_t,
            "seed {:#04x}",
            vector.seed
        );
        assert_eq!(
            hex(&pair.ek[..16]),
            vector.encapsulation_key_prefix,
            "seed {:#04x}",
            vector.seed
        );
        let (ct, ss) = reference.encaps(&pair.ek, &randomness).unwrap();
        assert_eq!(
            hex(&ct[..16]),
            vector.ciphertext_prefix,
            "seed {:#04x}",
            vector.seed
        );
        assert_eq!(hex(&ss), vector.shared_secret, "seed {:#04x}", vector.seed);
        assert_eq!(
            reference.decaps(&pair, &ct),
            Some(ss),
            "seed {:#04x}",
            vector.seed
        );
    }
}

#[test]
fn sizes_and_label_match_the_draft() {
    assert_eq!(SEED_BYTES, 32);
    assert_eq!(EK_BYTES, 1665);
    assert_eq!(CT_BYTES, 1665);
    assert_eq!(SS_BYTES, 32);
    assert_eq!(ENCAPS_RANDOMNESS_BYTES, 80);
    assert_eq!(hex(LABEL), "4d4c4b454d313032342d50333834");
}

#[test]
fn draft_style_seeds_agree_with_the_independent_reference() {
    let reference = mlkem1024_p384();
    for i in 0u8..10 {
        let seed = [i; SEED_BYTES];
        let randomness = [0x64 + i; ENCAPS_RANDOMNESS_BYTES];
        let pair = reference.key_pair(&seed).unwrap();
        let (ek, dk) = derive(&seed);
        assert_eq!(&ek.as_bytes()[..], &pair.ek[..], "seed {i}");
        assert_eq!(dk.as_seed(), &seed);
        let (ct, ss) = mlkem1024_p384_encaps_derand(&ek, &randomness).unwrap();
        let (reference_ct, reference_ss) = reference.encaps(&pair.ek, &randomness).unwrap();
        assert_eq!(&ct.as_bytes()[..], &reference_ct[..], "seed {i}");
        assert_eq!(ss.as_bytes(), &reference_ss, "seed {i}");
        assert_eq!(
            mlkem1024_p384_decaps(&dk, &ct).unwrap().as_bytes(),
            &reference_ss
        );
        println!(
            "[MLKEM1024-P384] seed {:02x}..: ek {}..{} ct {}..{} ss {}",
            i,
            hex(&ek.as_bytes()[..8]),
            hex(&ek.as_bytes()[EK_BYTES - 8..]),
            hex(&ct.as_bytes()[..8]),
            hex(&ct.as_bytes()[CT_BYTES - 8..]),
            hex(ss.as_bytes())
        );
    }
}

#[test]
fn random_seeds_agree_with_the_independent_reference() {
    let reference = mlkem1024_p384();
    let mut prng = Prng::new(0x4d4c_4b45_4d31_3032);
    let rounds = if cfg!(debug_assertions) { 20 } else { 200 };
    for round in 0..rounds {
        let seed = prng.array::<SEED_BYTES>();
        let randomness = prng.array::<ENCAPS_RANDOMNESS_BYTES>();
        let pair = reference.key_pair(&seed).unwrap();
        let (ek, dk) = derive(&seed);
        assert_eq!(&ek.as_bytes()[..], &pair.ek[..], "round {round}");
        assert_eq!(
            dk.encapsulation_key().as_bytes(),
            ek.as_bytes(),
            "round {round}"
        );
        let parsed = MlKem1024P384EncapsKey::from_bytes(ek.as_bytes()).unwrap();
        assert!(parsed == ek, "round {round}");
        let (ct, ss) = mlkem1024_p384_encaps_derand(&parsed, &randomness).unwrap();
        let (reference_ct, reference_ss) = reference.encaps(&pair.ek, &randomness).unwrap();
        assert_eq!(&ct.as_bytes()[..], &reference_ct[..], "round {round}");
        assert_eq!(ss.as_bytes(), &reference_ss, "round {round}");
        let opened = mlkem1024_p384_decaps(&dk, &ct).unwrap();
        assert!(opened.constant_time_eq(&ss), "round {round}");

        let mut tampered = *ct.as_bytes();
        tampered[prng.below(MLKEM_CT_BYTES)] ^= 1 << prng.below(8);
        let tampered = MlKem1024P384Ciphertext::from_bytes(&tampered).unwrap();
        let rejected = mlkem1024_p384_decaps(&dk, &tampered).unwrap();
        assert!(!rejected.constant_time_eq(&ss), "round {round}");
        assert_eq!(
            rejected.as_bytes(),
            &reference.decaps(&pair, tampered.as_bytes()).unwrap(),
            "round {round}"
        );

        let foreign_point = p384_public(&prng.array::<48>());
        let swapped = with_point(ct.as_bytes(), MLKEM_CT_BYTES, &foreign_point);
        let swapped = MlKem1024P384Ciphertext::from_bytes(&swapped).unwrap();
        let other = mlkem1024_p384_decaps(&dk, &swapped).unwrap();
        assert!(!other.constant_time_eq(&ss), "round {round}");
        assert_eq!(
            other.as_bytes(),
            &reference.decaps(&pair, swapped.as_bytes()).unwrap(),
            "round {round}"
        );
    }
}

#[test]
fn generated_keys_round_trip_through_their_seed() {
    let mut rng = OsEntropy;
    for _ in 0..4 {
        let (ek, dk) = mlkem1024_p384_keygen(&mut rng).unwrap();
        let again = MlKem1024P384DecapsKey::from_seed(dk.as_seed()).unwrap();
        assert_eq!(again.encapsulation_key().as_bytes(), ek.as_bytes());
        let (ct, ss) = mlkem1024_p384_encaps(&ek, &mut rng).unwrap();
        assert!(
            mlkem1024_p384_decaps(&again, &ct)
                .unwrap()
                .constant_time_eq(&ss)
        );
    }
    let mut seeded = FixedEntropy([0x2a; SEED_BYTES + ENCAPS_RANDOMNESS_BYTES].to_vec());
    let (ek, dk) = mlkem1024_p384_keygen(&mut seeded).unwrap();
    assert_eq!(dk.as_seed(), &[0x2a; SEED_BYTES]);
    let (ct, ss) = mlkem1024_p384_encaps(&ek, &mut seeded).unwrap();
    let (expected_ct, expected_ss) =
        mlkem1024_p384_encaps_derand(&ek, &[0x2a; ENCAPS_RANDOMNESS_BYTES]).unwrap();
    assert!(ct == expected_ct);
    assert!(ss.constant_time_eq(&expected_ss));
    assert_eq!(
        mlkem1024_p384_encaps(&ek, &mut seeded).err(),
        Some(HybridKemError::EntropyFailure)
    );
    assert_eq!(
        mlkem1024_p384_keygen(&mut FixedEntropy(Vec::new())).err(),
        Some(HybridKemError::EntropyFailure)
    );
}

#[test]
fn wrong_lengths_are_rejected() {
    let (ek, _) = derive(&[7; SEED_BYTES]);
    let mut long = ek.as_bytes().to_vec();
    long.push(0);
    for len in [
        0usize,
        1,
        97,
        MLKEM_EK_BYTES,
        EK_BYTES - 1,
        EK_BYTES + 1,
        2 * EK_BYTES,
    ] {
        assert_eq!(
            MlKem1024P384EncapsKey::from_bytes(&long[..len.min(long.len())]).err(),
            if len.min(long.len()) == EK_BYTES {
                None
            } else {
                Some(HybridKemError::InvalidLength)
            },
            "ek length {len}"
        );
        assert_eq!(
            MlKem1024P384Ciphertext::from_bytes(&vec![0x04; len]).err(),
            Some(HybridKemError::InvalidLength),
            "ct length {len}"
        );
    }
}

#[test]
fn malformed_encapsulation_keys_are_rejected() {
    let (ek, _) = derive(&[9; SEED_BYTES]);
    let valid_point = ek.as_bytes()[MLKEM_EK_BYTES..].to_vec();
    for (name, point) in malformed_points(&valid_point) {
        let raw = with_point(ek.as_bytes(), MLKEM_EK_BYTES, &point);
        assert_eq!(
            MlKem1024P384EncapsKey::from_bytes(&raw).err(),
            Some(HybridKemError::InvalidEncapsulationKey),
            "{name}"
        );
    }
    let mut overflow = *ek.as_bytes();
    overflow[0] = 0xff;
    overflow[1] |= 0x0f;
    assert_eq!(
        MlKem1024P384EncapsKey::from_bytes(&overflow).err(),
        Some(HybridKemError::InvalidEncapsulationKey)
    );
}

#[test]
fn malformed_ciphertext_points_are_rejected_like_the_reference() {
    let reference = mlkem1024_p384();
    let seed = [11; SEED_BYTES];
    let pair = reference.key_pair(&seed).unwrap();
    let (ek, dk) = derive(&seed);
    let (ct, _) = mlkem1024_p384_encaps_derand(&ek, &[0x5a; ENCAPS_RANDOMNESS_BYTES]).unwrap();
    let valid_point = ct.as_bytes()[MLKEM_CT_BYTES..].to_vec();
    for (name, point) in malformed_points(&valid_point) {
        let raw = with_point(ct.as_bytes(), MLKEM_CT_BYTES, &point);
        let parsed = MlKem1024P384Ciphertext::from_bytes(&raw).unwrap();
        assert_eq!(
            mlkem1024_p384_decaps(&dk, &parsed).err(),
            Some(HybridKemError::InvalidCiphertext),
            "{name}"
        );
        assert_eq!(reference.decaps(&pair, &raw), None, "{name}");
    }
}

#[test]
fn ephemeral_scalar_rejection_sampling_boundaries() {
    let (ek, dk) = derive(&[13; SEED_BYTES]);
    let order = unhex(P384_ORDER);
    let mut below_order = order.clone();
    below_order[47] -= 1;
    let mut one = vec![0u8; 48];
    one[47] = 1;
    let cases: [(&str, Vec<u8>, bool); 5] = [
        ("zero", vec![0u8; 48], false),
        ("order", order.clone(), false),
        ("all ones", vec![0xffu8; 48], false),
        ("order minus one", below_order, true),
        ("one", one, true),
    ];
    for (name, scalar, accepted) in cases {
        let mut randomness = [0x33u8; ENCAPS_RANDOMNESS_BYTES];
        randomness[32..].copy_from_slice(&scalar);
        let result = mlkem1024_p384_encaps_derand(&ek, &randomness);
        if accepted {
            let (ct, ss) = result.unwrap();
            assert_eq!(
                &ct.as_bytes()[MLKEM_CT_BYTES..],
                &p384_public(&scalar)[..],
                "{name}"
            );
            assert!(
                mlkem1024_p384_decaps(&dk, &ct)
                    .unwrap()
                    .constant_time_eq(&ss),
                "{name}"
            );
        } else {
            assert_eq!(result.err(), Some(HybridKemError::ScalarRejected), "{name}");
        }
    }
}


#[test]
fn official_draft_appendix_b3_mlkem1024_p384_vectors_match_every_byte() {
    const EXPECTED_SHARED_SECRETS: [&str; 10] = [
        "8c028c6ea72a1c59408e2b15dd8fed8008517e861cd2329b159bda1919ea656c",
        "b258b8edf4851b7c1a86cc820743811c52d4bff678e8b94cf6bb5f3714b7dbd6",
        "64a60015ced50f3972d4bb5cfb566f2a800056693945b309abd0ddeee3c1062a",
        "fc5e3871973b49b494090579634603099faf8f0bb022c4daba472cb771f1bac7",
        "c3f7adc77f966a24f642197c478583b6eb8c2fe3fab1980925b628b9ed5ffeef",
        "a75ad7dfa8fdd4756fe5c0bdcf287e258562c5b3b394bfd949231966dcac02df",
        "8f81b7d72b0c023dbe66df377cfaed177c7516a06650aafec6046410dd0da9b0",
        "0e5a2eb3ae0f3af82978e6a71b5e2a0830850af49d877a0deec5144061ce44f0",
        "3fa279b00ab2798d2d70a2578ea2c76539cbea4bd86d1aa09e92bf0cc40e6626",
        "3722070676e89cc0c97613a0207dbd89222219920caf5e9a8c6aa9d1e1a42bd5",
    ];

    let draft_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/ietf-drafts/draft-irtf-cfrg-concrete-hybrid-kems-04.txt");
    let raw = std::fs::read_to_string(&draft_path).expect("draft B.3 file");

    let mut in_b3 = false;
    let mut records: Vec<std::collections::BTreeMap<String, String>> = Vec::new();
    let mut current: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    let mut active_key: Option<String> = None;

    for line in raw.lines() {
        let t = line.trim();
        if !in_b3 {
            if t == "B.3.  MLKEM1024-P384" {
                in_b3 = true;
            }
            continue;
        }
        if t == "Acknowledgments" || t.starts_with("B.4.") {
            break;
        }
        if t.is_empty()
            || t.starts_with('\x0c')
            || t.starts_with("Connolly")
            || t.starts_with("Internet-Draft")
            || t.contains("[Page ")
        {
            continue;
        }
        if let Some((k, v)) = t.split_once(" = ") {
            let key = k.trim().to_string();
            if key == "seed" && current.contains_key("seed") {
                records.push(std::mem::take(&mut current));
            }
            current.insert(key.clone(), v.trim().to_string());
            active_key = Some(key);
        } else if t.bytes().all(|b| b.is_ascii_hexdigit())
            && let Some(ref key) = active_key
            && let Some(entry) = current.get_mut(key)
        {
            entry.push_str(t);
        }
    }
    if current.contains_key("seed") {
        records.push(current);
    }

    assert_eq!(records.len(), EXPECTED_SHARED_SECRETS.len());

    for (idx, rec) in records.iter().enumerate() {
        let seed_vec = unhex(&rec["seed"]);
        let rand_vec = unhex(&rec["randomness"]);
        let dk_vec = unhex(&rec["decapsulation_key"]);
        let dk_pq_vec = unhex(&rec["decapsulation_key_pq"]);
        let dk_t_vec = unhex(&rec["decapsulation_key_t"]);
        let ek_vec = unhex(&rec["encapsulation_key"]);
        let ct_vec = unhex(&rec["ciphertext"]);
        let ss_vec = unhex(&rec["shared_secret"]);

        assert_eq!(rec["shared_secret"], EXPECTED_SHARED_SECRETS[idx], "vector {idx}");
        let seed: [u8; SEED_BYTES] = seed_vec.try_into().expect("seed len");
        let randomness: [u8; ENCAPS_RANDOMNESS_BYTES] = rand_vec.try_into().expect("rand len");

        let mut expanded = [0u8; 64 + 48];
        shake256_fill(&[&seed], &mut expanded);
        assert_eq!(&expanded[..64], dk_pq_vec.as_slice(), "vector {idx} dk_pq");
        assert_eq!(&expanded[64..], dk_t_vec.as_slice(), "vector {idx} dk_t");

        let (ek, dk) = mlkem1024_p384_derive_key_pair(&seed).expect("derive");
        assert_eq!(dk.as_seed().as_slice(), dk_vec.as_slice(), "vector {idx} dk");
        assert_eq!(ek.as_bytes().as_slice(), ek_vec.as_slice(), "vector {idx} ek");

        let (ct, ss) = mlkem1024_p384_encaps_derand(&ek, &randomness).expect("encaps");
        assert_eq!(ct.as_bytes().as_slice(), ct_vec.as_slice(), "vector {idx} ct");
        assert_eq!(ss.as_bytes().as_slice(), ss_vec.as_slice(), "vector {idx} ss");

        let decapped = mlkem1024_p384_decaps(&dk, &ct).expect("decaps");
        assert_eq!(decapped.as_bytes().as_slice(), ss_vec.as_slice(), "vector {idx} decaps");
    }
}