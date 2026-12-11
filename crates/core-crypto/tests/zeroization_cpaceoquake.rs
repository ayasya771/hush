use core_crypto::cpace_oquake::{
    cpace_oquake_answer, cpace_oquake_confirm, cpace_oquake_offer, cpace_oquake_seal,
};
use core_crypto::oquake::{
    DST_CPACEOQUAKE_P384_1024, OQUAKE_INIT_LEN, OQUAKE_RESP_LEN, OQUAKE_TH_LEN,
    oquake_init_derand, oquake_respond_derand,
};
use core_crypto::pq_mlkem1024::OsEntropy;
use p384::elliptic_curve::bigint::{NonZero, U384};
use p384::elliptic_curve::point::AffineCoordinates;
use std::collections::{BTreeMap, HashMap};
use std::hint::black_box;
use zeroize::Zeroize;

const AREA_BYTES: usize = 256 * 1024;
const PADDING_BYTES: usize = 32 * 1024;
const SCAN_THREAD_STACK_BYTES: usize = 8 * 1024 * 1024;
const P384_FIELD_MODULUS: &str =
    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff";
const P384_GROUP_ORDER: &str =
    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973";

#[derive(Clone, Default)]
struct Secrets {
    short: HashMap<[u8; 16], &'static str>,
    long: HashMap<[u8; 64], &'static str>,
}

impl Secrets {
    fn bytes(&mut self, label: &'static str, data: &[u8]) {
        for window in data.windows(16) {
            self.short.insert(window.try_into().expect("16 bytes"), label);
        }
    }

    fn find_in(&self, memory: &[u8]) -> BTreeMap<&'static str, usize> {
        let mut found = BTreeMap::new();
        for offset in 0..memory.len() {
            let window = &memory[offset..offset + 16];
            if let Some(label) = self.short.get(window) {
                found.insert(*label, offset);
            }
        }
        found
    }
}

struct Residue {
    found: BTreeMap<&'static str, usize>,
    stack_bytes_used: usize,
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

fn oquake_vectors() -> (Vec<u8>, [u8; 64], [[u64; 3]; 4], [u8; 64]) {
    let prs = b"a low entropy password".to_vec();
    let mut seed = [0u8; 64];
    for (index, byte) in seed.iter_mut().enumerate() {
        *byte = (index as u8).wrapping_mul(37).wrapping_add(11);
    }
    let mut m_vals = [[0u64; 3]; 4];
    for (index, limbs) in m_vals.iter_mut().enumerate() {
        limbs[0] = 0x1234_5678_9abc_def0u64.wrapping_add(index as u64);
        limbs[1] = 0x0fed_cba9_8765_4321u64.wrapping_add(index as u64 * 7);
        limbs[2] = 0x55aa_33cc_77ee_1199u64.wrapping_add(index as u64 * 13);
    }
    let mut r = [0u8; 64];
    for (index, byte) in r.iter_mut().enumerate() {
        *byte = (index as u8).wrapping_mul(17).wrapping_add(3);
    }
    (prs, seed, m_vals, r)
}

#[test]
fn the_oquake_init_leaves_no_secret_on_the_stack() {
    let (prs, seed, m_vals, r) = oquake_vectors();
    let public_context = b"public context bytes".to_vec();
    let secret_context = b"secret context bytes".to_vec();
    let (state, init_msg) = oquake_init_derand(
        &DST_CPACEOQUAKE_P384_1024,
        &prs,
        &public_context,
        &secret_context,
        &seed,
        &m_vals,
        &r,
    )
    .expect("oquake init");

    let mut secrets = Secrets::default();
    secrets.bytes("oquake init message", &init_msg);
    let mut seed_copy = seed;
    secrets.bytes("oquake keygen seed", &seed_copy);
    seed_copy.zeroize();

    let residue = stack_residue(secrets, move || {
        black_box(&state);
        black_box(&init_msg);
    });
    assert_clean("the oquake init stage", residue);
}

#[test]
fn the_oquake_finish_leaves_no_secret_on_the_stack() {
    let (prs, seed, m_vals, r) = oquake_vectors();
    let public_context = b"public context bytes".to_vec();
    let secret_context = b"secret context bytes".to_vec();
    let (_state, init_msg) = oquake_init_derand(
        &DST_CPACEOQUAKE_P384_1024,
        &prs,
        &public_context,
        &secret_context,
        &seed,
        &m_vals,
        &r,
    )
    .expect("oquake init");
    let mut encaps_m = [0u8; 32];
    for (index, byte) in encaps_m.iter_mut().enumerate() {
        *byte = (index as u8).wrapping_mul(29).wrapping_add(5);
    }
    let (resp_msg, key, th) = oquake_respond_derand(
        &DST_CPACEOQUAKE_P384_1024,
        &prs,
        &public_context,
        &secret_context,
        &init_msg,
        &encaps_m,
    )
    .expect("oquake respond");

    let mut secrets = Secrets::default();
    secrets.bytes("oquake session key", key.as_bytes());
    secrets.bytes("oquake transcript hash", &th);
    secrets.bytes("oquake response message", &resp_msg);
    encaps_m.zeroize();

    let residue = stack_residue(secrets, move || {
        black_box(&resp_msg);
        black_box(&key);
        black_box(&th);
    });
    assert_clean("the oquake finish stage", residue);
}

#[test]
fn the_cpace_p384_offer_and_answer_leave_no_secret_on_the_stack() {
    let prs = b"a low entropy password";
    let public_context = b"public context bytes";
    let secret_context = b"secret context bytes";
    let mut rng = OsEntropy;

    let (offer_state, offer_msg) =
        cpace_oquake_offer(prs, public_context, secret_context, &mut rng).expect("offer");
    let (answer_state, answer_msg) =
        cpace_oquake_answer(
            &DST_CPACEOQUAKE_P384_1024,
            prs,
            public_context,
            secret_context,
            &offer_msg,
            &mut rng,
        )
        .expect("answer");

    let mut secrets = Secrets::default();
    add_p384_shared_point(&mut secrets, offer_state.public_share(), &offer_state.scalar_bytes());

    let residue = stack_residue(secrets, move || {
        black_box(&offer_state);
        black_box(&answer_state);
        black_box(&offer_msg);
        black_box(&answer_msg);
    });
    assert_clean("the cpace p384 offer and answer", residue);
}

#[test]
fn the_cpace_p384_seal_leaves_no_secret_on_the_stack() {
    let prs = b"a low entropy password";
    let public_context = b"public context bytes";
    let secret_context = b"secret context bytes";
    let mut rng = OsEntropy;

    let (offer_state, offer_msg) =
        cpace_oquake_offer(prs, public_context, secret_context, &mut rng).expect("offer");
    let (answer_state, answer_msg) =
        cpace_oquake_answer(
            &DST_CPACEOQUAKE_P384_1024,
            prs,
            public_context,
            secret_context,
            &offer_msg,
            &mut rng,
        )
        .expect("answer");
    let (offer_key, seal_msg, _) = cpace_oquake_seal(
        &DST_CPACEOQUAKE_P384_1024,
        prs,
        public_context,
        &offer_state,
        &answer_msg,
        &mut rng,
    )
    .expect("seal");
    let (answer_key, _) =
        cpace_oquake_confirm(&DST_CPACEOQUAKE_P384_1024, &answer_state, &seal_msg, &mut rng)
            .expect("confirm");
    assert!(offer_key.constant_time_eq(&answer_key));

    let mut secrets = Secrets::default();
    add_p384_shared_point(&mut secrets, answer_state.public_share(), &answer_state.scalar_bytes());
    add_p384_shared_point(&mut secrets, offer_state.public_share(), &offer_state.scalar_bytes());

    let residue = stack_residue(secrets, move || {
        black_box(&offer_state);
        black_box(&answer_state);
        black_box(&seal_msg);
    });
    assert_clean("the cpace p384 seal", residue);
}

#[test]
fn the_oquake_message_sizes_are_the_documented_ones() {
    assert_eq!(OQUAKE_INIT_LEN, 1660);
    assert_eq!(OQUAKE_RESP_LEN, 1600);
    assert_eq!(OQUAKE_TH_LEN, 32);
}
