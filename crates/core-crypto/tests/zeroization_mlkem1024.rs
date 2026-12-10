use core_crypto::mlkem1024_p384::{
    ENCAPS_RANDOMNESS_BYTES, MlKem1024P384DecapsKey, MlKem1024P384EncapsKey,
    MlKem1024P384SharedSecret, mlkem1024_p384_decaps, mlkem1024_p384_derive_key_pair,
    mlkem1024_p384_encaps_derand,
};
use core_crypto::mlkem1024_p384::{mlkem1024_p384_encaps, mlkem1024_p384_keygen};
use core_crypto::pq_mlkem1024::{
    CT_BYTES, DK_BYTES, DK_PKE_BYTES, EK_BYTES, EntropySource, K, MlKem1024Ciphertext,
    MlKem1024DecapsKey, MlKem1024EncapsKey, N, PqError, mlkem1024_decaps,
    mlkem1024_encaps_internal, mlkem1024_keygen_internal, sha3_256, sha3_512, shake256_fill,
};
use p384::elliptic_curve::bigint::{NonZero, U384};
use p384::elliptic_curve::ff::PrimeField;
use p384::elliptic_curve::point::AffineCoordinates;
use std::collections::{BTreeMap, HashMap};
use std::hint::black_box;
use zeroize::Zeroize;

const AREA_BYTES: usize = 256 * 1024;
const PADDING_BYTES: usize = 32 * 1024;
const SCAN_THREAD_STACK_BYTES: usize = 8 * 1024 * 1024;
const Z_OFFSET: usize = DK_BYTES - 32;

#[derive(Clone, Default)]
struct Secrets {
    short: HashMap<[u8; 16], &'static str>,
    long: HashMap<[u8; 64], &'static str>,
}

impl Secrets {
    fn bytes(&mut self, label: &'static str, data: &[u8]) {
        for window in data.windows(16) {
            self.short
                .insert(window.try_into().expect("16 bytes"), label);
        }
    }

    fn wide_coefficients(&mut self, label: &'static str, poly: &[i16; N]) {
        let bytes: Vec<u8> = poly.iter().flat_map(|c| c.to_le_bytes()).collect();
        for window in bytes.windows(16).step_by(2) {
            self.short
                .insert(window.try_into().expect("16 bytes"), label);
        }
    }

    fn small_coefficients(&mut self, label: &'static str, poly: &[i16; N]) {
        let bytes: Vec<u8> = poly.iter().flat_map(|c| c.to_le_bytes()).collect();
        for window in bytes.windows(64).step_by(2) {
            self.long
                .insert(window.try_into().expect("64 bytes"), label);
        }
    }

    fn find_in(&self, memory: &[u8]) -> BTreeMap<&'static str, usize> {
        let mut found = BTreeMap::new();
        for offset in 0..memory.len() {
            if let Some(window) = memory.get(offset..offset + 16)
                && let Some(label) = self.short.get(window)
            {
                *found.entry(*label).or_insert(0) += 1;
            }
            if let Some(window) = memory.get(offset..offset + 64)
                && let Some(label) = self.long.get(window)
            {
                *found.entry(*label).or_insert(0) += 1;
            }
        }
        found
    }
}

fn prf(seed: &[u8; 32], nonce: u8) -> [u8; 128] {
    let mut out = [0u8; 128];
    shake256_fill(&[seed, &[nonce]], &mut out);
    out
}

fn centered_binomial(bytes: &[u8; 128]) -> [i16; N] {
    let mut poly = [0i16; N];
    for (i, &b) in bytes.iter().enumerate() {
        let bit = |k: u8| ((b >> k) & 1) as i16;
        poly[2 * i] = bit(0) + bit(1) - bit(2) - bit(3);
        poly[2 * i + 1] = bit(4) + bit(5) - bit(6) - bit(7);
    }
    poly
}

fn centered(value: u16) -> i16 {
    let a = value as i32;
    let t = (20_159 * a + (1 << 25)) >> 26;
    (a - t * 3329) as i16
}

fn decoded_secret_polys(dk_pke: &[u8]) -> Vec<[i16; N]> {
    dk_pke
        .as_chunks::<384>()
        .0
        .iter()
        .map(|encoded| {
            let mut poly = [0i16; N];
            for (i, &b) in encoded.as_chunks::<3>().0.iter().enumerate() {
                let (b0, b1, b2) = (b[0] as u16, b[1] as u16, b[2] as u16);
                poly[2 * i] = centered(b0 | ((b1 & 0x0f) << 8));
                poly[2 * i + 1] = centered((b1 >> 4) | (b2 << 4));
            }
            poly
        })
        .collect()
}

fn add_decapsulation_key(secrets: &mut Secrets, dk: &[u8; DK_BYTES]) {
    secrets.bytes("encoded secret key s", &dk[..DK_PKE_BYTES]);
    secrets.bytes("implicit rejection seed z", &dk[Z_OFFSET..]);
    for poly in decoded_secret_polys(&dk[..DK_PKE_BYTES]) {
        secrets.wide_coefficients("decoded secret key s", &poly);
    }
}

fn add_encryption_noise(secrets: &mut Secrets, coins: &[u8; 32]) {
    secrets.bytes("encryption coins r", coins);
    for nonce in 0..(2 * K + 1) as u8 {
        let stream = prf(coins, nonce);
        secrets.bytes("PRF(r) output", &stream);
        secrets.small_coefficients("noise y, e1, e2", &centered_binomial(&stream));
    }
}

fn add_encapsulation(secrets: &mut Secrets, ek: &MlKem1024EncapsKey, m: &[u8; 32]) {
    let kr = sha3_512(&[m, &sha3_256(&[ek.as_bytes()])]);
    let coins: [u8; 32] = kr[32..].try_into().expect("32 bytes");
    secrets.bytes("message m", m);
    secrets.bytes("shared secret K", &kr[..32]);
    add_encryption_noise(secrets, &coins);
}

#[cfg(target_os = "linux")]
struct OwnMemory(std::fs::File);

#[cfg(target_os = "linux")]
impl OwnMemory {
    fn open() -> Option<Self> {
        std::fs::File::open("/proc/self/mem").ok().map(OwnMemory)
    }

    fn read(&self, address: usize, out: &mut [u8]) {
        use std::os::unix::fs::FileExt;
        self.0
            .read_exact_at(out, address as u64)
            .expect("read /proc/self/mem");
    }
}

#[cfg(not(target_os = "linux"))]
struct OwnMemory;

#[cfg(not(target_os = "linux"))]
impl OwnMemory {
    fn open() -> Option<Self> {
        None
    }

    fn read(&self, _: usize, _: &mut [u8]) {}
}

#[inline(never)]
fn scrub_area() -> usize {
    let mut area = [0u8; AREA_BYTES];
    area.zeroize();
    black_box(&area).as_ptr() as usize
}

#[inline(never)]
fn run_on_scrubbed_area(operation: Box<dyn FnOnce()>) -> usize {
    let start = scrub_area();
    operation();
    start
}

#[inline(never)]
fn run_below_padding(operation: Box<dyn FnOnce()>) -> usize {
    let padding = [0u8; PADDING_BYTES];
    black_box(&padding);
    let start = run_on_scrubbed_area(operation);
    black_box(&padding);
    start
}

struct Residue {
    found: BTreeMap<&'static str, usize>,
    stack_bytes_used: usize,
}

fn stack_residue(secrets: Secrets, operation: impl FnOnce() + Send + 'static) -> Option<Residue> {
    let view = std::thread::Builder::new()
        .stack_size(SCAN_THREAD_STACK_BYTES)
        .spawn(move || {
            let memory = OwnMemory::open()?;
            let mut view = vec![0u8; AREA_BYTES];
            let start = run_below_padding(Box::new(operation));
            memory.read(start, &mut view);
            Some(view)
        })
        .expect("spawn scan thread")
        .join()
        .expect("operation under scan")?;
    let untouched = view.iter().position(|&b| b != 0).unwrap_or(AREA_BYTES);
    Some(Residue {
        found: secrets.find_in(&view),
        stack_bytes_used: AREA_BYTES - untouched,
    })
}

fn assert_clean(name: &str, residue: Option<Residue>) {
    let Some(residue) = residue else {
        println!("[ZEROIZE SKIP] {name}: reading process memory needs Linux /proc/self/mem");
        return;
    };
    println!(
        "[ZEROIZE] {name}: deepest stack write {} bytes below the caller, secrets left behind: {:?}",
        residue.stack_bytes_used, residue.found
    );
    assert!(
        residue.found.is_empty(),
        "{name}: secret material left on the stack after return: {:?}",
        residue.found
    );
}

struct Keypair {
    d: Box<[u8; 32]>,
    z: Box<[u8; 32]>,
    m: Box<[u8; 32]>,
    ek: Box<MlKem1024EncapsKey>,
    dk: Box<MlKem1024DecapsKey>,
}

fn keypair() -> Keypair {
    let seed = |label: &str| Box::new(sha3_256(&[b"hush zeroization test ", label.as_bytes()]));
    let (d, z, m) = (seed("d"), seed("z"), seed("m"));
    let (ek, dk) = mlkem1024_keygen_internal(&d, &z);
    Keypair {
        d,
        z,
        m,
        ek: Box::new(ek),
        dk: Box::new(dk),
    }
}

#[test]
fn keygen_leaves_no_secret_on_the_stack() {
    let pair = keypair();
    let sigma: [u8; 32] = sha3_512(&[&pair.d[..], &[K as u8]])[32..]
        .try_into()
        .expect("32 bytes");
    let mut secrets = Secrets::default();
    secrets.bytes("seed d", &pair.d[..]);
    secrets.bytes("noise seed sigma", &sigma);
    add_decapsulation_key(&mut secrets, pair.dk.as_bytes());
    for nonce in 0..(2 * K) as u8 {
        let stream = prf(&sigma, nonce);
        secrets.bytes("PRF(sigma) output", &stream);
        secrets.small_coefficients("noise s, e", &centered_binomial(&stream));
    }
    let expected = Box::new(*pair.ek.as_bytes());
    let (d, z) = (pair.d, pair.z);
    let residue = stack_residue(secrets, move || {
        let pair = mlkem1024_keygen_internal(&d, &z);
        assert!(pair.0.as_bytes() == &*expected);
    });
    assert_clean("keygen", residue);
}

#[test]
fn encaps_leaves_no_secret_on_the_stack() {
    let pair = keypair();
    let mut secrets = Secrets::default();
    add_encapsulation(&mut secrets, &pair.ek, &pair.m);
    let (ek, m) = (pair.ek, pair.m);
    let residue = stack_residue(secrets, move || {
        let output = mlkem1024_encaps_internal(&ek, &m);
        black_box(&output.0);
    });
    assert_clean("encaps", residue);
}

#[test]
fn decaps_of_a_valid_ciphertext_leaves_no_secret_on_the_stack() {
    let pair = keypair();
    let (ct, ss) = mlkem1024_encaps_internal(&pair.ek, &pair.m);
    let expected = Box::new(*ss.as_bytes());
    drop(ss);
    let mut rejection_key = [0u8; 32];
    shake256_fill(&[&pair.z[..], ct.as_bytes()], &mut rejection_key);
    let mut secrets = Secrets::default();
    add_encapsulation(&mut secrets, &pair.ek, &pair.m);
    add_decapsulation_key(&mut secrets, pair.dk.as_bytes());
    secrets.bytes("implicit rejection key J(z, c)", &rejection_key);
    let (dk, ct) = (pair.dk, Box::new(ct));
    let residue = stack_residue(secrets, move || {
        let ss = mlkem1024_decaps(&dk, &ct);
        assert!(ss.as_bytes() == &*expected);
    });
    assert_clean("decaps, valid ciphertext", residue);
}

#[test]
fn decaps_of_a_tampered_ciphertext_leaves_no_secret_on_the_stack() {
    let pair = keypair();
    let (ct, _) = mlkem1024_encaps_internal(&pair.ek, &pair.m);
    let mut raw = *ct.as_bytes();
    raw[CT_BYTES - 1] ^= 0x80;
    let tampered = Box::new(MlKem1024Ciphertext::from_bytes(&raw).expect("ciphertext length"));
    let mut rejection_key = [0u8; 32];
    shake256_fill(&[&pair.z[..], tampered.as_bytes()], &mut rejection_key);
    let expected = Box::new(rejection_key);
    let mut secrets = Secrets::default();
    add_encapsulation(&mut secrets, &pair.ek, &pair.m);
    add_decapsulation_key(&mut secrets, pair.dk.as_bytes());
    secrets.bytes("implicit rejection key J(z, c)", &rejection_key);
    let dk = pair.dk;
    let residue = stack_residue(secrets, move || {
        let ss = mlkem1024_decaps(&dk, &tampered);
        assert!(ss.as_bytes() == &*expected);
    });
    assert_clean("decaps, tampered ciphertext", residue);
}

#[test]
fn decapsulation_key_parsing_leaves_no_secret_on_the_stack() {
    let pair = keypair();
    let raw = pair.dk.as_bytes().to_vec();
    let mut secrets = Secrets::default();
    add_decapsulation_key(&mut secrets, pair.dk.as_bytes());
    let residue = stack_residue(secrets, move || {
        let parsed = MlKem1024DecapsKey::from_bytes(&raw);
        assert!(parsed.is_ok());
    });
    assert_clean("decapsulation key parsing", residue);
}

struct HybridKey {
    seed: Box<[u8; 32]>,
    d: [u8; 32],
    z: [u8; 32],
    scalar: [u8; 48],
    ek: Box<MlKem1024P384EncapsKey>,
}

fn hybrid_key() -> HybridKey {
    let seed = Box::new(sha3_256(&[b"hush zeroization test hybrid seed"]));
    let mut expanded = [0u8; 112];
    shake256_fill(&[&seed[..]], &mut expanded);
    let (ek, _) = mlkem1024_p384_derive_key_pair(&seed).expect("valid seed");
    HybridKey {
        seed,
        d: expanded[..32].try_into().expect("32 bytes"),
        z: expanded[32..64].try_into().expect("32 bytes"),
        scalar: expanded[64..].try_into().expect("48 bytes"),
        ek: Box::new(ek),
    }
}

fn hybrid_randomness() -> Box<[u8; ENCAPS_RANDOMNESS_BYTES]> {
    let mut randomness = Box::new([0u8; ENCAPS_RANDOMNESS_BYTES]);
    shake256_fill(
        &[b"hush zeroization test hybrid randomness"],
        &mut randomness[..],
    );
    randomness
}

const P384_FIELD_MODULUS: &str = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff";
const P384_GROUP_ORDER: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973";

fn montgomery_limbs(value: &[u8], modulus: &str) -> [u8; 48] {
    let modulus = NonZero::new(U384::from_be_hex(modulus)).expect("non-zero modulus");
    U384::rem_wide((U384::ZERO, U384::from_be_slice(value)), &modulus)
        .to_le_bytes()
        .into()
}

fn radix16_digits(scalar: &[u8; 48]) -> [u8; 97] {
    let mut digits = [0i8; 97];
    for (index, byte) in scalar.iter().rev().enumerate() {
        digits[2 * index] = (byte & 0x0f) as i8;
        digits[2 * index + 1] = (byte >> 4) as i8;
    }
    for index in 0..96 {
        let carry = (digits[index] + 8) >> 4;
        digits[index] -= carry << 4;
        digits[index + 1] += carry;
    }
    digits.map(|digit| digit as u8)
}

fn add_p384_value(secrets: &mut Secrets, labels: [&'static str; 2], value: &[u8], modulus: &str) {
    let reversed: Vec<u8> = value.iter().rev().copied().collect();
    secrets.bytes(labels[0], value);
    secrets.bytes(labels[0], &reversed);
    secrets.bytes(labels[1], &montgomery_limbs(value, modulus));
}

fn add_p384_scalar(secrets: &mut Secrets, labels: [&'static str; 3], scalar: &[u8; 48]) {
    add_p384_value(secrets, [labels[0], labels[1]], scalar, P384_GROUP_ORDER);
    secrets.bytes(labels[2], &radix16_digits(scalar));
}

fn p384_shared_point(point: &[u8], scalar: &[u8; 48]) -> p384::AffinePoint {
    let scalar = p384::Scalar::from_repr(p384::FieldBytes::from(*scalar)).expect("valid scalar");
    let point = p384::PublicKey::from_sec1_bytes(point).expect("valid point");
    (point.to_projective() * scalar).to_affine()
}

fn add_p384_shared_point(secrets: &mut Secrets, point: &[u8], scalar: &[u8; 48]) {
    let shared = p384_shared_point(point, scalar);
    add_p384_value(
        secrets,
        ["P-384 shared x", "P-384 shared x, Montgomery limbs"],
        &shared.x(),
        P384_FIELD_MODULUS,
    );
    add_p384_value(
        secrets,
        ["P-384 shared y", "P-384 shared y, Montgomery limbs"],
        &shared.y(),
        P384_FIELD_MODULUS,
    );
}

fn add_hybrid_key(secrets: &mut Secrets, key: &HybridKey) {
    let (_, dk) = mlkem1024_keygen_internal(&key.d, &key.z);
    secrets.bytes("hybrid seed", &key.seed[..]);
    secrets.bytes("ML-KEM seed d", &key.d);
    add_p384_scalar(
        secrets,
        [
            "P-384 static scalar",
            "P-384 static scalar, Montgomery limbs",
            "P-384 static scalar, radix-16 digits",
        ],
        &key.scalar,
    );
    add_decapsulation_key(secrets, dk.as_bytes());
}

fn add_hybrid_encapsulation(
    secrets: &mut Secrets,
    key: &HybridKey,
    randomness: &[u8; ENCAPS_RANDOMNESS_BYTES],
) {
    let pq_ek = MlKem1024EncapsKey::from_bytes(&key.ek.as_bytes()[..EK_BYTES]).expect("valid key");
    let m: [u8; 32] = randomness[..32].try_into().expect("32 bytes");
    let ephemeral: [u8; 48] = randomness[32..].try_into().expect("48 bytes");
    add_encapsulation(secrets, &pq_ek, &m);
    add_p384_scalar(
        secrets,
        [
            "P-384 ephemeral scalar",
            "P-384 ephemeral scalar, Montgomery limbs",
            "P-384 ephemeral scalar, radix-16 digits",
        ],
        &ephemeral,
    );
    add_p384_shared_point(secrets, &key.ek.as_bytes()[EK_BYTES..], &ephemeral);
}

fn assert_control_finds(name: &str, residue: Option<Residue>, labels: &[&str]) {
    let Some(residue) = residue else {
        println!("[ZEROIZE SKIP] {name}: reading process memory needs Linux /proc/self/mem");
        return;
    };
    println!("[ZEROIZE CONTROL] {name} leaves: {:?}", residue.found);
    for label in labels {
        assert!(
            residue.found.contains_key(label),
            "{name}: the search misses {label}: {:?}",
            residue.found
        );
    }
}

#[test]
fn p384_search_patterns_find_an_unwiped_multiplication() {
    let key = hybrid_key();
    let labels = [
        "P-384 static scalar",
        "P-384 static scalar, Montgomery limbs",
        "P-384 static scalar, radix-16 digits",
    ];
    let point = key.ek.as_bytes()[EK_BYTES..].to_vec();
    let mut secrets = Secrets::default();
    add_p384_scalar(&mut secrets, labels, &key.scalar);
    add_p384_shared_point(&mut secrets, &point, &key.scalar);
    let (scalar, public) = (Box::new(key.scalar), Box::new(point.clone()));
    let residue = stack_residue(secrets.clone(), move || {
        let scalar =
            p384::Scalar::from_repr(p384::FieldBytes::from(*scalar)).expect("valid scalar");
        let public = p384::PublicKey::from_sec1_bytes(&public).expect("valid point");
        std::hint::black_box(public.to_projective() * scalar);
    });
    assert_control_finds("unwiped P-384 multiplication", residue, &labels[1..]);
    let (scalar, public) = (Box::new(key.scalar), Box::new(point));
    let residue = stack_residue(secrets, move || {
        std::hint::black_box(p384_shared_point(&public, &scalar));
    });
    assert_control_finds(
        "unwiped P-384 multiplication and affine conversion",
        residue,
        &["P-384 shared x, Montgomery limbs"],
    );
}

#[test]
fn hybrid_keygen_leaves_no_secret_on_the_stack() {
    let key = hybrid_key();
    let sigma: [u8; 32] = sha3_512(&[&key.d[..], &[K as u8]])[32..]
        .try_into()
        .expect("32 bytes");
    let mut secrets = Secrets::default();
    add_hybrid_key(&mut secrets, &key);
    secrets.bytes("noise seed sigma", &sigma);
    for nonce in 0..(2 * K) as u8 {
        let stream = prf(&sigma, nonce);
        secrets.bytes("PRF(sigma) output", &stream);
        secrets.small_coefficients("noise s, e", &centered_binomial(&stream));
    }
    let expected = Box::new(*key.ek.as_bytes());
    let seed = key.seed;
    let residue = stack_residue(secrets, move || {
        let result = mlkem1024_p384_derive_key_pair(&seed);
        assert!(matches!(&result, Ok(pair) if pair.0.as_bytes() == &*expected));
    });
    assert_clean("hybrid keygen", residue);
}

struct Replay(Vec<u8>);

impl EntropySource for Replay {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), PqError> {
        dest.copy_from_slice(&self.0[..dest.len()]);
        Ok(())
    }
}

fn hybrid_keygen_secrets(key: &HybridKey) -> Secrets {
    let mut secrets = Secrets::default();
    add_hybrid_key(&mut secrets, key);
    secrets
}

#[test]
fn hybrid_key_from_seed_leaves_no_secret_on_the_stack() {
    let key = hybrid_key();
    let secrets = hybrid_keygen_secrets(&key);
    let expected = Box::new(*key.ek.as_bytes());
    let seed = key.seed;
    let residue = stack_residue(secrets, move || {
        let result = MlKem1024P384DecapsKey::from_seed(&seed);
        assert!(matches!(&result, Ok(dk) if dk.encapsulation_key().as_bytes() == &*expected));
    });
    assert_clean("hybrid key from seed", residue);
}

#[test]
fn hybrid_keygen_from_entropy_leaves_no_secret_on_the_stack() {
    let key = hybrid_key();
    let secrets = hybrid_keygen_secrets(&key);
    let expected = Box::new(*key.ek.as_bytes());
    let mut entropy = Replay(key.seed.to_vec());
    let residue = stack_residue(secrets, move || {
        let result = mlkem1024_p384_keygen(&mut entropy);
        assert!(matches!(&result, Ok(pair) if pair.0.as_bytes() == &*expected));
    });
    assert_clean("hybrid keygen from entropy", residue);
}

#[test]
fn hybrid_encaps_from_entropy_leaves_no_secret_on_the_stack() {
    let key = hybrid_key();
    let randomness = hybrid_randomness();
    let (_, ss) = mlkem1024_p384_encaps_derand(&key.ek, &randomness).expect("valid scalar");
    let expected = Box::new(*ss.as_bytes());
    drop(ss);
    let mut secrets = Secrets::default();
    add_hybrid_encapsulation(&mut secrets, &key, &randomness);
    secrets.bytes("hybrid shared secret", &expected[..]);
    let mut entropy = Replay(randomness.to_vec());
    let ek = key.ek;
    let residue = stack_residue(secrets, move || {
        let result = mlkem1024_p384_encaps(&ek, &mut entropy);
        assert!(matches!(&result, Ok((_, ss)) if ss.as_bytes() == &*expected));
    });
    assert_clean("hybrid encaps from entropy", residue);
}

#[test]
fn hybrid_encaps_leaves_no_secret_on_the_stack() {
    let key = hybrid_key();
    let randomness = hybrid_randomness();
    let (_, ss) = mlkem1024_p384_encaps_derand(&key.ek, &randomness).expect("valid scalar");
    let expected = Box::new(*ss.as_bytes());
    drop(ss);
    let mut secrets = Secrets::default();
    add_hybrid_encapsulation(&mut secrets, &key, &randomness);
    secrets.bytes("hybrid shared secret", &expected[..]);
    let ek = key.ek;
    let residue = stack_residue(secrets, move || {
        let result = mlkem1024_p384_encaps_derand(&ek, &randomness);
        assert!(matches!(&result, Ok((_, ss)) if ss.as_bytes() == &*expected));
    });
    assert_clean("hybrid encaps", residue);
}

#[test]
fn hybrid_decaps_leaves_no_secret_on_the_stack() {
    let key = hybrid_key();
    let randomness = hybrid_randomness();
    let (_, dk) = mlkem1024_p384_derive_key_pair(&key.seed).expect("valid seed");
    let (ct, ss) = mlkem1024_p384_encaps_derand(&key.ek, &randomness).expect("valid scalar");
    let expected = Box::new(*ss.as_bytes());
    drop(ss);
    let mut rejection_key = [0u8; 32];
    shake256_fill(
        &[&key.z[..], &ct.as_bytes()[..CT_BYTES]],
        &mut rejection_key,
    );
    let mut secrets = Secrets::default();
    add_hybrid_key(&mut secrets, &key);
    add_hybrid_encapsulation(&mut secrets, &key, &randomness);
    secrets.bytes("implicit rejection key J(z, c)", &rejection_key);
    secrets.bytes("hybrid shared secret", &expected[..]);
    let (dk, ct) = (Box::new(dk), Box::new(ct));
    let residue = stack_residue(secrets, move || {
        let result = mlkem1024_p384_decaps(&dk, &ct);
        assert!(matches!(&result, Ok(ss) if ss.as_bytes() == &*expected));
    });
    assert_clean("hybrid decaps", residue);
}

#[test]
fn dropped_keys_and_shared_secrets_are_wiped_from_the_heap() {
    let pair = keypair();
    let (_, ss) = mlkem1024_encaps_internal(&pair.ek, &pair.m);
    let mut secrets = Secrets::default();
    add_decapsulation_key(&mut secrets, pair.dk.as_bytes());
    secrets.bytes("shared secret K", ss.as_bytes());
    let Some(memory) = OwnMemory::open() else {
        println!("[ZEROIZE SKIP] heap: reading process memory needs Linux /proc/self/mem");
        return;
    };
    let mut control_view = vec![0u8; DK_BYTES];
    let mut dk_view = vec![0u8; DK_BYTES];
    let mut ss_view = vec![0u8; 32];

    let control = Box::new(*pair.dk.as_bytes());
    let control_address = control.as_ptr() as usize;
    let dk_address = pair.dk.as_bytes().as_ptr() as usize;
    let boxed_ss = Box::new(ss);
    let ss_address = boxed_ss.as_bytes().as_ptr() as usize;
    drop(control);
    drop(pair.dk);
    drop(boxed_ss);
    memory.read(control_address, &mut control_view);
    memory.read(dk_address, &mut dk_view);
    memory.read(ss_address, &mut ss_view);

    let control_found = secrets.find_in(&control_view);
    let dk_found = secrets.find_in(&dk_view);
    let ss_found = secrets.find_in(&ss_view);
    println!(
        "[ZEROIZE] heap after drop: unwiped control copy {control_found:?}, decapsulation key {dk_found:?}, shared secret {ss_found:?}"
    );
    assert!(
        !control_found.is_empty(),
        "the scan should see the unwiped control copy"
    );
    assert!(
        dk_found.is_empty(),
        "decapsulation key bytes survive its drop: {dk_found:?}"
    );
    assert!(
        ss_found.is_empty(),
        "shared secret bytes survive its drop: {ss_found:?}"
    );
}

#[test]
fn dropped_hybrid_keys_and_shared_secrets_are_wiped_from_the_heap() {
    let key = hybrid_key();
    let (_, dk) = mlkem1024_p384_derive_key_pair(&key.seed).expect("valid seed");
    let (_, ss) =
        mlkem1024_p384_encaps_derand(&key.ek, &hybrid_randomness()).expect("valid scalar");
    let mut secrets = Secrets::default();
    add_hybrid_key(&mut secrets, &key);
    secrets.bytes("hybrid shared secret", ss.as_bytes());
    let Some(memory) = OwnMemory::open() else {
        println!("[ZEROIZE SKIP] hybrid heap: reading process memory needs Linux /proc/self/mem");
        return;
    };

    let control: Vec<u8> = [&key.seed[..], &key.scalar[..]].concat();
    let control_range = (control.as_ptr() as usize, control.len());
    let dk = Box::new(dk);
    let dk_range = (
        &*dk as *const MlKem1024P384DecapsKey as usize,
        size_of::<MlKem1024P384DecapsKey>(),
    );
    let ss = Box::new(ss);
    let ss_range = (
        &*ss as *const MlKem1024P384SharedSecret as usize,
        size_of::<MlKem1024P384SharedSecret>(),
    );
    let mut control_view = vec![0u8; control_range.1];
    let mut dk_view = vec![0u8; dk_range.1];
    let mut ss_view = vec![0u8; ss_range.1];
    memory.read(dk_range.0, &mut dk_view);
    memory.read(ss_range.0, &mut ss_view);
    let dk_before = secrets.find_in(&dk_view);
    let ss_before = secrets.find_in(&ss_view);

    drop(control);
    drop(dk);
    drop(ss);
    memory.read(control_range.0, &mut control_view);
    memory.read(dk_range.0, &mut dk_view);
    memory.read(ss_range.0, &mut ss_view);
    let control_found = secrets.find_in(&control_view);
    let dk_found = secrets.find_in(&dk_view);
    let ss_found = secrets.find_in(&ss_view);
    println!(
        "[ZEROIZE] hybrid heap before drop: decapsulation key {dk_before:?}, shared secret {ss_before:?}; after drop: unwiped control copy {control_found:?}, decapsulation key {dk_found:?}, shared secret {ss_found:?}"
    );
    assert!(
        !dk_before.is_empty() && !ss_before.is_empty(),
        "the scan should see the live key and shared secret"
    );
    assert!(
        !control_found.is_empty(),
        "the scan should see the unwiped control copy"
    );
    assert!(
        dk_found.is_empty(),
        "hybrid decapsulation key bytes survive its drop: {dk_found:?}"
    );
    assert!(
        ss_found.is_empty(),
        "hybrid shared secret bytes survive its drop: {ss_found:?}"
    );
}
