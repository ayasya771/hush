use core_crypto::pq_mlkem1024::{PqSymmetricRatchet, sha3_512};
use core_crypto::{PIN_ALPHABET, PIN_LEN, PinCode, SessionKey, derive_second_pin};
use sha2::{Digest, Sha384};
use std::collections::{BTreeMap, HashMap};
use std::hint::black_box;
use std::time::Instant;
use zeroize::{Zeroize, Zeroizing};

const RATCHET_LABEL: &[u8] = b"HUSH-PQ-RATCHET-SHA3-512-V1";
const RATCHET_KNOWN_ANSWERS: [([u8; 32], [&str; 5]); 2] = [
    (
        [0x42; 32],
        [
            "69e15461bb4102423616ef91a453bb8fce813e9fd40c67414cad3bdf887f03a9",
            "5ff7ccb9461622a4dc8492451d89324a466ea8ad19c38c98354c5f7714c33a17",
            "c79157e1c9c47233232eda02cecd7f427a569517ebb0ffd44a699cd9dd703502",
            "6a06add259e730c7ad7c83a7200ead77a3aefda1e4f50a92de6ce4291c81dafe",
            "2897c71d9515bf057ee362bb8f04c96eac0ae5a31f89c6dc6a691f20f93936c1",
        ],
    ),
    (
        [0x00; 32],
        [
            "baaa935ae08548d3292c6218ddc0b7df7cb80c009b54304a97071ba07d683372",
            "46a3453b609ae9f9e95113608f190053a4ee9ed41087dd33f0ab83b9f7e4811d",
            "2f28ef29c2a3f1ecc2487848e8a92f60533dbb8d565d05bb0bea545739030fc1",
            "e8f351d5662ab64f0ebd93078afee481f22a3f6f73d863515bf9949c0ccdfd24",
            "32e63348735636bf4da88e9ff8c18cc9e94495c7214a6d487ffbc2cafe42ac40",
        ],
    ),
];
const MUTUAL_PIN_SESSION_KEY: [u8; 32] = [0x17; 32];
const MUTUAL_PIN_FIRST_EPOCHS: [&str; 4] = ["?$?PW3", "b+gv]X", "%sF:Gw", ")]j#rG"];
const MUTUAL_PIN_EPOCH_999: &str = "FkkfGj";
const MUTUAL_PIN_DIGEST: &str = "0ebb6f9b9fc88ee53509422d6e1a783efefdf8a6ab098c64cfa32b27ce4da732221a31fb81d8eb7057c6c7203760e537";

const AREA_BYTES: usize = 256 * 1024;
const PADDING_BYTES: usize = 32 * 1024;
const CUSHION_BYTES: usize = 16 * 1024;
const SCAN_THREAD_STACK_BYTES: usize = 8 * 1024 * 1024;

const T_LIMIT: f64 = 4.5;
const CROPS: usize = 20;
const PARSES_PER_SAMPLE: usize = 32;
const DEFAULT_SAMPLES: usize = 200_000;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn ratchet_epoch_keys_match_the_known_answers() {
    for (seed, expected_keys) in RATCHET_KNOWN_ANSWERS {
        let mut ratchet = PqSymmetricRatchet::new(seed);
        for (epoch, expected) in expected_keys.iter().enumerate() {
            assert_eq!(ratchet.epoch(), epoch as u64);
            let key: Zeroizing<[u8; 32]> = ratchet.advance();
            assert_eq!(
                hex(&key[..]),
                *expected,
                "seed {:02x}, epoch {epoch}",
                seed[0]
            );
        }
        assert_eq!(ratchet.epoch(), expected_keys.len() as u64);
    }
}

#[test]
fn ratchet_epoch_keys_follow_the_sha3_512_chain() {
    let mut chain = [0x5au8; 32];
    let mut ratchet = PqSymmetricRatchet::new(chain);
    for epoch in 0u64..64 {
        let mut digest = sha3_512(&[RATCHET_LABEL, &epoch.to_be_bytes(), &chain]);
        let key = ratchet.advance();
        assert_eq!(&key[..], &digest[32..], "epoch {epoch}");
        chain.copy_from_slice(&digest[..32]);
        digest.zeroize();
    }
}

#[test]
fn mutual_pins_match_the_known_answers() {
    let key = SessionKey::from_bytes(MUTUAL_PIN_SESSION_KEY);
    let mut all = Vec::with_capacity(1000 * PIN_LEN);
    for epoch in 0u64..1000 {
        let pin = derive_second_pin(&key, epoch).expect("12 bytes of HKDF output");
        if let Some(expected) = MUTUAL_PIN_FIRST_EPOCHS.get(epoch as usize) {
            assert_eq!(pin.as_str(), *expected, "epoch {epoch}");
        }
        if epoch == 999 {
            assert_eq!(pin.as_str(), MUTUAL_PIN_EPOCH_999);
        }
        all.extend_from_slice(pin.as_str().as_bytes());
    }
    assert_eq!(hex(&Sha384::digest(&all)), MUTUAL_PIN_DIGEST);
}

#[test]
fn generated_pins_draw_evenly_from_the_whole_alphabet() {
    let mut counts = [0usize; 78];
    let pins = 2000;
    for _ in 0..pins {
        let pin = PinCode::generate().expect("operating system entropy");
        assert_eq!(pin.as_str().len(), PIN_LEN);
        for byte in pin.as_str().bytes() {
            let position = PIN_ALPHABET
                .iter()
                .position(|&candidate| candidate == byte)
                .expect("every character comes from the alphabet");
            counts[position] += 1;
        }
    }
    let expected = (pins * PIN_LEN) as f64 / 78.0;
    let chi_square: f64 = counts
        .iter()
        .map(|&count| (count as f64 - expected).powi(2) / expected)
        .sum();
    println!("[PIN] {pins} generated PINs: chi-square {chi_square:.1} over 77 degrees of freedom");
    assert!(counts.iter().all(|&count| count > 0), "{counts:?}");
    assert!(chi_square < 150.0, "uneven characters: {counts:?}");
}

#[test]
fn parse_accepts_exactly_the_alphabet() {
    for byte in 0u8..128 {
        let raw = String::from_utf8(vec![byte; PIN_LEN]).expect("ASCII");
        assert_eq!(
            PinCode::parse(&raw).is_ok(),
            PIN_ALPHABET.contains(&byte),
            "byte {byte:#04x}"
        );
    }
    let base = b"Ab3!kZ";
    for position in 0..PIN_LEN {
        for byte in 0u8..128 {
            let mut raw = *base;
            raw[position] = byte;
            let raw = String::from_utf8(raw.to_vec()).expect("ASCII");
            assert_eq!(
                PinCode::parse(&raw).is_ok(),
                PIN_ALPHABET.contains(&byte),
                "byte {byte:#04x} at position {position}"
            );
        }
    }
    for raw in [
        "",
        "Ab3!k",
        "Ab3!kZZ",
        "Ab3!\u{e9}",
        "Ab3!k\u{e9}",
        "Ab3!\u{1f600}",
    ] {
        assert!(PinCode::parse(raw).is_err(), "{raw:?}");
    }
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

#[derive(Default)]
struct Secrets(HashMap<[u8; 16], &'static str>);

impl Secrets {
    fn bytes(&mut self, label: &'static str, data: &[u8]) {
        for window in data.windows(16) {
            self.0.insert(window.try_into().expect("16 bytes"), label);
        }
    }

    fn find_in(&self, memory: &[u8]) -> BTreeMap<&'static str, usize> {
        let mut found = BTreeMap::new();
        for window in memory.windows(16) {
            if let Some(label) = self.0.get(window) {
                *found.entry(*label).or_insert(0) += 1;
            }
        }
        found
    }
}

fn stack_residue(
    secrets: &Secrets,
    operation: impl FnOnce() + Send + 'static,
) -> Option<BTreeMap<&'static str, usize>> {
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
    Some(secrets.find_in(&view))
}

fn ratchet_secrets(chain: &[u8; 32]) -> (Secrets, Box<[u8; 32]>) {
    let digest = sha3_512(&[RATCHET_LABEL, &0u64.to_be_bytes(), chain]);
    let mut secrets = Secrets::default();
    secrets.bytes("SHA3-512 output", &digest);
    secrets.bytes("chain key before the step", chain);
    secrets.bytes("next chain key", &digest[..32]);
    secrets.bytes("epoch key", &digest[32..]);
    let mut epoch_key = Box::new([0u8; 32]);
    epoch_key.copy_from_slice(&digest[32..]);
    (secrets, epoch_key)
}

#[inline(never)]
fn run_below_cushion(operation: &mut dyn FnMut()) -> u8 {
    let mut cushion = [0u8; CUSHION_BYTES];
    black_box(&mut cushion);
    operation();
    cushion[CUSHION_BYTES / 2]
}

#[inline(never)]
fn step_now(ratchet: &mut PqSymmetricRatchet, copy: &mut [u8; 32]) {
    let key = ratchet.advance();
    copy.copy_from_slice(&key[..]);
}

#[inline(never)]
fn step_as_before(chain_key: &mut [u8; 32], copy: &mut [u8; 32]) {
    let key = advance_as_before(chain_key, 0);
    copy.copy_from_slice(&key);
}

#[inline(never)]
fn advance_as_before(chain_key: &mut [u8; 32], epoch: u64) -> [u8; 32] {
    let epoch_be = epoch.to_be_bytes();
    let mut digest = sha3_512(&[RATCHET_LABEL, &epoch_be, chain_key]);
    let mut next_chain = [0u8; 32];
    let mut epoch_key = [0u8; 32];
    next_chain.copy_from_slice(&digest[0..32]);
    epoch_key.copy_from_slice(&digest[32..64]);
    chain_key.zeroize();
    *chain_key = next_chain;
    digest.zeroize();
    epoch_key
}

#[test]
fn ratchet_advance_leaves_no_secret_on_the_stack() {
    let chain = [0x6du8; 32];
    let (secrets, expected) = ratchet_secrets(&chain);
    let ratchet = Box::new(PqSymmetricRatchet::new(chain));
    let residue = stack_residue(&secrets, move || {
        let mut ratchet = ratchet;
        let mut copy = Box::new([0u8; 32]);
        black_box(run_below_cushion(&mut || step_now(&mut ratchet, &mut copy)));
        assert_eq!(&copy[..], &expected[..]);
    });
    let Some(found) = residue else {
        println!("[ZEROIZE SKIP] ratchet: reading process memory needs Linux /proc/self/mem");
        return;
    };
    println!("[ZEROIZE] ratchet advance: secrets left behind: {found:?}");
    assert!(
        found.is_empty(),
        "ratchet secrets left on the stack: {found:?}"
    );
}

#[test]
fn ratchet_scan_sees_what_the_old_advance_left_behind() {
    let chain = [0x6du8; 32];
    let (secrets, expected) = ratchet_secrets(&chain);
    let chain_key = Box::new(chain);
    let residue = stack_residue(&secrets, move || {
        let mut chain_key = chain_key;
        let mut copy = Box::new([0u8; 32]);
        black_box(run_below_cushion(&mut || {
            step_as_before(&mut chain_key, &mut copy)
        }));
        assert_eq!(&copy[..], &expected[..]);
    });
    let Some(found) = residue else {
        println!(
            "[ZEROIZE SKIP] ratchet control: reading process memory needs Linux /proc/self/mem"
        );
        return;
    };
    println!("[ZEROIZE CONTROL] the old advance leaves: {found:?}");
    assert!(
        !found.is_empty(),
        "the scan should see the old advance's leftovers"
    );
}

struct Welch {
    n: [f64; 2],
    mean: [f64; 2],
    m2: [f64; 2],
}

impl Welch {
    fn new() -> Self {
        Welch {
            n: [0.0; 2],
            mean: [0.0; 2],
            m2: [0.0; 2],
        }
    }

    fn push(&mut self, x: f64, class: usize) {
        self.n[class] += 1.0;
        let delta = x - self.mean[class];
        self.mean[class] += delta / self.n[class];
        self.m2[class] += delta * (x - self.mean[class]);
    }

    fn t(&self) -> f64 {
        if self.n[0] < 1000.0 || self.n[1] < 1000.0 {
            return 0.0;
        }
        let variance = |class: usize| self.m2[class] / (self.n[class] - 1.0);
        let error = (variance(0) / self.n[0] + variance(1) / self.n[1]).sqrt();
        if error > 0.0 {
            (self.mean[0] - self.mean[1]) / error
        } else {
            0.0
        }
    }
}

struct SplitMix(u64);

impl SplitMix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

fn sample_count() -> usize {
    std::env::var("HUSH_DUDECT_MEASUREMENTS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(DEFAULT_SAMPLES)
}

fn max_t_between_alphabet_ends(check: impl Fn(&str) -> bool) -> f64 {
    let early = &PIN_ALPHABET[..6];
    let late = &PIN_ALPHABET[72..];
    let mut prng = SplitMix(Instant::now().elapsed().as_nanos() as u64 ^ 0x6875_7368);
    let samples = sample_count();
    let mut times = Vec::with_capacity(samples);
    let mut classes = Vec::with_capacity(samples);
    for _ in 0..samples {
        let class = (prng.next() >> 63) as usize;
        let source = if class == 0 { early } else { late };
        let pin: String = (0..PIN_LEN)
            .map(|_| source[(prng.next() % 6) as usize] as char)
            .collect();
        let start = Instant::now();
        for _ in 0..PARSES_PER_SAMPLE {
            black_box(check(black_box(&pin)));
        }
        times.push(start.elapsed().as_nanos() as f64);
        classes.push(class);
    }
    let mut sorted = times.clone();
    sorted.sort_by(f64::total_cmp);
    let mut tests: Vec<(Option<f64>, Welch)> = vec![(None, Welch::new())];
    for crop in 1..=CROPS {
        let fraction = 1.0 - 0.5f64.powf(10.0 * crop as f64 / CROPS as f64);
        let limit = sorted[((fraction * samples as f64) as usize).min(samples - 1)];
        tests.push((Some(limit), Welch::new()));
    }
    for (&time, &class) in times.iter().zip(&classes) {
        for (limit, test) in tests.iter_mut() {
            if limit.is_none_or(|limit| time < limit) {
                test.push(time, class);
            }
        }
    }
    tests
        .iter()
        .map(|(_, test)| test.t().abs())
        .fold(0.0, f64::max)
}

fn parse_as_before(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    bytes.len() == PIN_LEN && bytes.iter().all(|byte| PIN_ALPHABET.contains(byte))
}

#[test]
fn parse_time_is_independent_of_alphabet_position() {
    if cfg!(debug_assertions) {
        println!("[DUDECT SKIP] PIN parsing: timing needs a release build (cargo test --release)");
        return;
    }
    let control = max_t_between_alphabet_ends(parse_as_before);
    let fixed = max_t_between_alphabet_ends(|raw| PinCode::parse(raw).is_ok());
    println!(
        "[DUDECT] PIN parsing, first 6 vs last 6 alphabet characters, {} samples of {PARSES_PER_SAMPLE} parses: old check max |t| = {control:.2}, new parse max |t| = {fixed:.2}",
        sample_count()
    );
    assert!(
        control > T_LIMIT,
        "the harness should see the old early-exit check (|t| = {control:.2}); this machine is too noisy"
    );
    assert!(
        fixed <= T_LIMIT,
        "PinCode::parse time depends on the characters: |t| = {fixed:.2}"
    );
}
