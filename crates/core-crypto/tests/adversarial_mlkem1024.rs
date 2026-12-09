use core_crypto::pq_mlkem1024::{
    CT_BYTES, DK_BYTES, DK_PKE_BYTES, EK_BYTES, MlKem1024Ciphertext, MlKem1024DecapsKey,
    MlKem1024EncapsKey, PqError, mlkem1024_decaps, mlkem1024_encaps_internal,
    mlkem1024_keygen_internal, sha3_256,
};
use libcrux_ml_kem::mlkem1024 as lc;
#[allow(deprecated)]
use ml_kem::ExpandedKeyEncoding;
use ml_kem::{Decapsulate, KeyExport, ml_kem_1024 as rc};
use wycheproof::mlkem::{TestFlag, TestName, TestSet};

const H_OFFSET: usize = DK_PKE_BYTES + EK_BYTES;
const Z_OFFSET: usize = H_OFFSET + 32;

struct Prng(u64);

impl Prng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }

    fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let word = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
    }

    fn array<const L: usize>(&mut self) -> [u8; L] {
        let mut out = [0u8; L];
        self.fill(&mut out);
        out
    }
}

fn scale(release: usize, debug: usize) -> usize {
    if cfg!(debug_assertions) {
        debug
    } else {
        release
    }
}

fn set_coefficient(raw: &mut [u8], index: usize, value: u16) {
    let offset = (index / 256) * 384 + 3 * ((index % 256) / 2);
    if index.is_multiple_of(2) {
        raw[offset] = (value & 0xFF) as u8;
        raw[offset + 1] = (raw[offset + 1] & 0xF0) | ((value >> 8) as u8 & 0x0F);
    } else {
        raw[offset + 1] = (raw[offset + 1] & 0x0F) | (((value & 0x0F) as u8) << 4);
        raw[offset + 2] = (value >> 4) as u8;
    }
}

fn random_canonical_encapsulation_key(prng: &mut Prng) -> [u8; EK_BYTES] {
    let mut raw = [0u8; EK_BYTES];
    for index in 0..1024 {
        set_coefficient(&mut raw, index, prng.below(3329) as u16);
    }
    prng.fill(&mut raw[DK_PKE_BYTES..]);
    raw
}

fn seed(d: &[u8; 32], z: &[u8; 32]) -> [u8; 64] {
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(d);
    out[32..].copy_from_slice(z);
    out
}

fn rustcrypto_key(d: &[u8; 32], z: &[u8; 32]) -> rc::DecapsulationKey {
    rc::DecapsulationKey::from_seed(ml_kem::Seed::try_from(&seed(d, z)[..]).unwrap())
}

fn libcrux_decaps(dk: &[u8; DK_BYTES], ct: &[u8; CT_BYTES]) -> [u8; 32] {
    let sk = lc::MlKem1024PrivateKey::from(*dk);
    lc::decapsulate(&sk, &lc::MlKem1024Ciphertext::from(*ct))
}

fn rustcrypto_decaps(key: &rc::DecapsulationKey, ct: &[u8; CT_BYTES]) -> [u8; 32] {
    let shared = key.decapsulate(&rc::Ciphertext::try_from(&ct[..]).unwrap());
    let mut out = [0u8; 32];
    out.copy_from_slice(&shared[..]);
    out
}

fn ours_decaps(dk: &MlKem1024DecapsKey, ct: &[u8; CT_BYTES]) -> [u8; 32] {
    *mlkem1024_decaps(dk, &MlKem1024Ciphertext::from_bytes(ct).unwrap()).as_bytes()
}

#[test]
fn buffers_of_every_wrong_length_are_rejected() {
    let mut prng = Prng::new(0x1E57);
    let mut checked = 0usize;
    for len in 0..=DK_BYTES + 64 {
        let mut buf = vec![0u8; len];
        prng.fill(&mut buf);
        if len != EK_BYTES {
            assert_eq!(
                MlKem1024EncapsKey::from_bytes(&buf).err(),
                Some(PqError::InvalidLength),
                "ek length {len}"
            );
            checked += 1;
        }
        if len != DK_BYTES {
            assert_eq!(
                MlKem1024DecapsKey::from_bytes(&buf).err(),
                Some(PqError::InvalidLength),
                "dk length {len}"
            );
            checked += 1;
        }
        if len != CT_BYTES {
            assert_eq!(
                MlKem1024Ciphertext::from_bytes(&buf).err(),
                Some(PqError::InvalidLength),
                "ct length {len}"
            );
            checked += 1;
        }
    }
    assert_eq!(checked, 3 * (DK_BYTES + 65) - 3);
}

#[test]
fn every_non_canonical_coefficient_is_rejected_like_libcrux_and_rustcrypto() {
    let (ek, _) = mlkem1024_keygen_internal(&[0x07; 32], &[0x09; 32]);
    let base = *ek.as_bytes();
    let mut rejected = 0usize;
    for index in 0..1024 {
        for value in [0u16, 1, 1664, 3328, 3329, 3330, 3584, 4095] {
            let mut raw = base;
            set_coefficient(&mut raw, index, value);
            let ours = MlKem1024EncapsKey::from_bytes(&raw);
            let libcrux_ok = lc::validate_public_key(&lc::MlKem1024PublicKey::from(raw));
            let rustcrypto_ok =
                rc::EncapsulationKey::new(&ml_kem::array::Array::try_from(&raw[..]).unwrap())
                    .is_ok();
            if value < 3329 {
                assert!(ours.is_ok(), "coefficient {index} = {value} rejected");
            } else {
                assert_eq!(
                    ours.err(),
                    Some(PqError::InvalidEncapsulationKey),
                    "coefficient {index} = {value} accepted"
                );
                rejected += 1;
            }
            assert_eq!(
                libcrux_ok,
                value < 3329,
                "libcrux, coefficient {index} = {value}"
            );
            assert_eq!(
                rustcrypto_ok,
                value < 3329,
                "RustCrypto, coefficient {index} = {value}"
            );
        }
    }
    assert_eq!(rejected, 4 * 1024);

    let mut raw = base;
    for byte in &mut raw[DK_PKE_BYTES..] {
        *byte ^= 0xFF;
    }
    assert!(MlKem1024EncapsKey::from_bytes(&raw).is_ok());
}

#[test]
fn every_single_bit_flip_of_a_ciphertext_is_implicitly_rejected() {
    let (d, z, m) = ([0x11u8; 32], [0x22u8; 32], [0x33u8; 32]);
    let (ek, dk) = mlkem1024_keygen_internal(&d, &z);
    let rustcrypto = rustcrypto_key(&d, &z);
    let (ct, ss) = mlkem1024_encaps_internal(&ek, &m);
    assert_eq!(ours_decaps(&dk, ct.as_bytes()), *ss.as_bytes());

    let stride = scale(1, 97);
    let mut flipped = 0usize;
    for bit in (0..CT_BYTES * 8).step_by(stride) {
        let mut raw = *ct.as_bytes();
        raw[bit / 8] ^= 1 << (bit % 8);
        let ours = ours_decaps(&dk, &raw);
        assert_ne!(ours, *ss.as_bytes(), "bit {bit} was not rejected");
        assert_eq!(
            ours,
            libcrux_decaps(dk.as_bytes(), &raw),
            "libcrux, bit {bit}"
        );
        assert_eq!(
            ours,
            rustcrypto_decaps(&rustcrypto, &raw),
            "RustCrypto, bit {bit}"
        );
        flipped += 1;
    }
    assert_eq!(flipped, (CT_BYTES * 8).div_ceil(stride));
}

#[test]
fn malformed_decapsulation_keys_follow_fips_203_input_checks() {
    let (d, z) = ([0x44u8; 32], [0x55u8; 32]);
    let (ek, dk) = mlkem1024_keygen_internal(&d, &z);
    let base = *dk.as_bytes();
    let (ct, ss) = mlkem1024_encaps_internal(&ek, &[0x66; 32]);
    let mut rejected = 0usize;

    for bit in 0..256 {
        let mut raw = base;
        raw[H_OFFSET + bit / 8] ^= 1 << (bit % 8);
        assert_eq!(
            MlKem1024DecapsKey::from_bytes(&raw).err(),
            Some(PqError::InvalidDecapsulationKey),
            "hash bit {bit}"
        );
        assert!(!lc::validate_private_key(
            &lc::MlKem1024PrivateKey::from(raw),
            &lc::MlKem1024Ciphertext::from(*ct.as_bytes())
        ));
        rejected += 1;
    }

    for index in DK_PKE_BYTES..H_OFFSET {
        let mut raw = base;
        raw[index] ^= 0x01;
        assert_eq!(
            MlKem1024DecapsKey::from_bytes(&raw).err(),
            Some(PqError::InvalidDecapsulationKey),
            "embedded ek byte {index}"
        );
        rejected += 1;
    }
    assert_eq!(rejected, 256 + EK_BYTES);

    let stride = scale(1, 41);
    let mut tolerated = 0usize;
    for index in (0..DK_PKE_BYTES).chain(Z_OFFSET..DK_BYTES).step_by(stride) {
        let mut raw = base;
        raw[index] ^= 0x5A;
        let key = MlKem1024DecapsKey::from_bytes(&raw).expect("FIPS 203 does not check s or z");
        let ours = ours_decaps(&key, ct.as_bytes());
        assert_eq!(ours, libcrux_decaps(&raw, ct.as_bytes()), "dk byte {index}");
        if index >= Z_OFFSET {
            assert_eq!(
                ours,
                *ss.as_bytes(),
                "z only matters on rejection, byte {index}"
            );
        }
        tolerated += 1;
    }
    assert_eq!(tolerated, (DK_PKE_BYTES + 32).div_ceil(stride));
}

#[test]
fn random_keys_messages_and_ciphertexts_agree_with_libcrux_and_rustcrypto() {
    let mut prng = Prng::new(0xD1FF);
    let rounds = scale(1_000, 12);
    for round in 0..rounds {
        let (d, z, m) = (prng.array::<32>(), prng.array::<32>(), prng.array::<32>());
        let (ek, dk) = mlkem1024_keygen_internal(&d, &z);
        let libcrux = lc::generate_key_pair(seed(&d, &z));
        let rustcrypto = rustcrypto_key(&d, &z);
        assert_eq!(ek.as_bytes(), libcrux.pk(), "libcrux ek, round {round}");
        assert_eq!(dk.as_bytes(), libcrux.sk(), "libcrux dk, round {round}");
        assert_eq!(
            &ek.as_bytes()[..],
            &rustcrypto.encapsulation_key().to_bytes()[..],
            "RustCrypto ek, round {round}"
        );
        #[allow(deprecated)]
        let rustcrypto_dk = rustcrypto.to_expanded_bytes();
        assert_eq!(
            &dk.as_bytes()[..],
            &rustcrypto_dk[..],
            "RustCrypto dk, round {round}"
        );

        let (ct, ss) = mlkem1024_encaps_internal(&ek, &m);
        let (lc_ct, lc_ss) = lc::encapsulate(libcrux.public_key(), m);
        let (rc_ct, rc_ss) = rustcrypto
            .encapsulation_key()
            .encapsulate_deterministic(&ml_kem::B32::try_from(&m[..]).unwrap());
        assert_eq!(ct.as_bytes(), lc_ct.as_slice(), "libcrux ct, round {round}");
        assert_eq!(
            &ct.as_bytes()[..],
            &rc_ct[..],
            "RustCrypto ct, round {round}"
        );
        assert_eq!(ss.as_bytes(), &lc_ss, "libcrux ss, round {round}");
        assert_eq!(
            &ss.as_bytes()[..],
            &rc_ss[..],
            "RustCrypto ss, round {round}"
        );
        assert_eq!(
            ours_decaps(&dk, ct.as_bytes()),
            *ss.as_bytes(),
            "round trip, round {round}"
        );

        let garbage = prng.array::<CT_BYTES>();
        let ours = ours_decaps(&dk, &garbage);
        assert_eq!(
            ours,
            libcrux_decaps(dk.as_bytes(), &garbage),
            "libcrux garbage, round {round}"
        );
        assert_eq!(
            ours,
            rustcrypto_decaps(&rustcrypto, &garbage),
            "RustCrypto garbage, round {round}"
        );

        let foreign = random_canonical_encapsulation_key(&mut prng);
        let foreign_ek = MlKem1024EncapsKey::from_bytes(&foreign).unwrap();
        let (f_ct, f_ss) = mlkem1024_encaps_internal(&foreign_ek, &m);
        let (lf_ct, lf_ss) = lc::encapsulate(&lc::MlKem1024PublicKey::from(foreign), m);
        assert_eq!(
            f_ct.as_bytes(),
            lf_ct.as_slice(),
            "foreign ek ct, round {round}"
        );
        assert_eq!(f_ss.as_bytes(), &lf_ss, "foreign ek ss, round {round}");
    }
}

#[test]
fn random_secret_bytes_decapsulate_exactly_like_libcrux() {
    let mut prng = Prng::new(0x5EC2E7);
    let (ek, dk) = mlkem1024_keygen_internal(&[0x77; 32], &[0x88; 32]);
    let base = *dk.as_bytes();
    let rounds = scale(500, 8);
    for round in 0..rounds {
        let mut raw = base;
        prng.fill(&mut raw[..DK_PKE_BYTES]);
        prng.fill(&mut raw[Z_OFFSET..]);
        let key = MlKem1024DecapsKey::from_bytes(&raw).unwrap();
        let (ct, _) = mlkem1024_encaps_internal(&ek, &prng.array::<32>());
        let garbage = prng.array::<CT_BYTES>();
        for input in [*ct.as_bytes(), garbage] {
            assert_eq!(
                ours_decaps(&key, &input),
                libcrux_decaps(&raw, &input),
                "round {round}"
            );
        }
    }
    let h = sha3_256(&[&base[DK_PKE_BYTES..H_OFFSET]]);
    assert_eq!(h, base[H_OFFSET..Z_OFFSET]);
}

fn wycheproof(name: TestName) -> TestSet {
    TestSet::load(name).unwrap()
}

fn has_flag(flags: &[TestFlag], flag: TestFlag) -> bool {
    flags.contains(&flag)
}

#[test]
fn wycheproof_keygen_from_seed() {
    let mut ran = 0usize;
    for group in &wycheproof(TestName::MlKem1024KeyGenSeed).test_groups {
        for test in &group.tests {
            let seed = test.seed.as_ref().unwrap();
            let d: [u8; 32] = seed[..32].try_into().unwrap();
            let z: [u8; 32] = seed[32..].try_into().unwrap();
            let (ek, dk) = mlkem1024_keygen_internal(&d, &z);
            assert_eq!(
                &ek.as_bytes()[..],
                &test.encaps_key.as_ref().unwrap()[..],
                "tc {}",
                test.tc_id
            );
            assert_eq!(
                &dk.as_bytes()[..],
                &test.decaps_key.as_ref().unwrap()[..],
                "tc {}",
                test.tc_id
            );
            ran += 1;
        }
    }
    println!("[WYCHEPROOF] ML-KEM-1024 keygen from seed: {ran} vectors");
    assert!(ran > 0);
}

#[test]
fn wycheproof_encapsulation_and_key_checks() {
    let (mut valid, mut invalid) = (0usize, 0usize);
    for group in &wycheproof(TestName::MlKem1024Encaps).test_groups {
        for test in &group.tests {
            let ek = test.encaps_key.as_ref().unwrap();
            let parsed = MlKem1024EncapsKey::from_bytes(ek);
            if test.result.must_fail() {
                assert!(parsed.is_err(), "invalid ek accepted, tc {}", test.tc_id);
                if has_flag(&test.flags, TestFlag::ModulusOverflow) {
                    assert_eq!(
                        parsed.err(),
                        Some(PqError::InvalidEncapsulationKey),
                        "tc {}",
                        test.tc_id
                    );
                }
                invalid += 1;
                continue;
            }
            let key =
                parsed.unwrap_or_else(|e| panic!("valid ek rejected ({e}), tc {}", test.tc_id));
            let m: [u8; 32] = test.msg.as_ref().unwrap()[..].try_into().unwrap();
            let (ct, ss) = mlkem1024_encaps_internal(&key, &m);
            assert_eq!(
                &ct.as_bytes()[..],
                &test.ct.as_ref().unwrap()[..],
                "tc {}",
                test.tc_id
            );
            assert_eq!(
                &ss.as_bytes()[..],
                &test.shared_secret.as_ref().unwrap()[..],
                "tc {}",
                test.tc_id
            );
            valid += 1;
        }
    }
    println!(
        "[WYCHEPROOF] ML-KEM-1024 encapsulation: {valid} valid, {invalid} invalid keys rejected"
    );
    assert!(valid > 0 && invalid > 0);
}

#[test]
fn wycheproof_decapsulation_from_seed() {
    let (mut valid, mut invalid) = (0usize, 0usize);
    for group in &wycheproof(TestName::MlKem1024).test_groups {
        for test in &group.tests {
            let seed = test.seed.as_ref().unwrap();
            let ct = MlKem1024Ciphertext::from_bytes(test.ct.as_ref().unwrap());
            if test.result.must_fail() {
                assert!(seed.len() != 64 || ct.is_err(), "tc {}", test.tc_id);
                invalid += 1;
                continue;
            }
            let d: [u8; 32] = seed[..32].try_into().unwrap();
            let z: [u8; 32] = seed[32..].try_into().unwrap();
            let (ek, dk) = mlkem1024_keygen_internal(&d, &z);
            assert_eq!(
                &ek.as_bytes()[..],
                &test.encaps_key.as_ref().unwrap()[..],
                "tc {}",
                test.tc_id
            );
            let ss = mlkem1024_decaps(&dk, &ct.unwrap());
            assert_eq!(
                &ss.as_bytes()[..],
                &test.shared_secret.as_ref().unwrap()[..],
                "tc {}",
                test.tc_id
            );
            valid += 1;
        }
    }
    println!(
        "[WYCHEPROOF] ML-KEM-1024 decapsulation: {valid} valid, {invalid} malformed inputs rejected"
    );
    assert!(valid > 0 && invalid > 0);
}

#[test]
fn wycheproof_decapsulation_key_validation() {
    let (mut valid, mut invalid) = (0usize, 0usize);
    for group in &wycheproof(TestName::MlKem1024SemiExpandedDecaps).test_groups {
        for test in &group.tests {
            let dk = MlKem1024DecapsKey::from_bytes(test.decaps_key.as_ref().unwrap());
            let ct = MlKem1024Ciphertext::from_bytes(test.ct.as_ref().unwrap());
            if test.result.must_fail() {
                if has_flag(&test.flags, TestFlag::InvalidDecapsulationKey) {
                    assert_eq!(
                        dk.as_ref().err(),
                        Some(&PqError::InvalidDecapsulationKey),
                        "tc {}",
                        test.tc_id
                    );
                }
                if has_flag(&test.flags, TestFlag::IncorrectDecapsulationKeyLength) {
                    assert_eq!(
                        dk.as_ref().err(),
                        Some(&PqError::InvalidLength),
                        "tc {}",
                        test.tc_id
                    );
                }
                if has_flag(&test.flags, TestFlag::IncorrectCiphertextLength) {
                    assert_eq!(
                        ct.as_ref().err(),
                        Some(&PqError::InvalidLength),
                        "tc {}",
                        test.tc_id
                    );
                }
                assert!(
                    dk.is_err() || ct.is_err(),
                    "invalid input accepted, tc {}",
                    test.tc_id
                );
                invalid += 1;
                continue;
            }
            let ss = mlkem1024_decaps(&dk.unwrap(), &ct.unwrap());
            assert_eq!(
                &ss.as_bytes()[..],
                &test.shared_secret.as_ref().unwrap()[..],
                "tc {}",
                test.tc_id
            );
            valid += 1;
        }
    }
    println!(
        "[WYCHEPROOF] ML-KEM-1024 decapsulation key checks: {valid} valid, {invalid} invalid rejected"
    );
    assert!(invalid > 0);
}
