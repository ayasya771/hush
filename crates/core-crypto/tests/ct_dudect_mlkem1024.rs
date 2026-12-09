use core_crypto::mlkem1024_p384::{
    ENCAPS_RANDOMNESS_BYTES, MlKem1024P384Ciphertext, MlKem1024P384DecapsKey,
    MlKem1024P384EncapsKey, SEED_BYTES, mlkem1024_p384_decaps, mlkem1024_p384_derive_key_pair,
    mlkem1024_p384_encaps_derand,
};
use core_crypto::pq_mlkem1024::{
    CT_BYTES, DK_PKE_BYTES, DU, DV, EntropySource, K, MlKem1024Ciphertext, MlKem1024DecapsKey,
    MlKem1024EncapsKey, MlKem1024SharedSecret, N, OsEntropy, mlkem1024_decaps,
    mlkem1024_encaps_internal, mlkem1024_keygen_internal, shake256_fill,
};
use p384::elliptic_curve::ff::PrimeField;
use p384::elliptic_curve::point::AffineCoordinates;
use p384::{AffinePoint, FieldBytes, ProjectivePoint, Scalar};
use std::hint::black_box;
use std::sync::{Mutex, MutexGuard};
use std::time::Instant;

static SERIAL: Mutex<()> = Mutex::new(());

const T_LIMIT: f64 = 4.5;
const CROPS: usize = 100;
const BATCH: usize = 1000;
const WARMUP_PER_BATCH: usize = 10;
const MIN_PER_CLASS: f64 = 1000.0;
const DEFAULT_MEASUREMENTS: usize = 20_000;
const U_BYTES: usize = 32 * DU * K;
const V_BOUNDARY_LOW: u16 = 8;
const V_BOUNDARY_HIGH: u16 = 24;

struct Prng(u64);

impl Prng {
    fn from_os() -> Self {
        let mut seed = [0u8; 8];
        OsEntropy
            .fill_bytes(&mut seed)
            .expect("operating system entropy");
        Prng(u64::from_le_bytes(seed))
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next_u64() % bound as u64) as usize
    }

    fn class(&mut self) -> usize {
        (self.next_u64() >> 63) as usize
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

#[derive(Clone, Copy, Default)]
struct Welch {
    n: [f64; 2],
    mean: [f64; 2],
    m2: [f64; 2],
}

impl Welch {
    fn push(&mut self, x: f64, class: usize) {
        self.n[class] += 1.0;
        let delta = x - self.mean[class];
        self.mean[class] += delta / self.n[class];
        self.m2[class] += delta * (x - self.mean[class]);
    }

    fn smaller_class(&self) -> f64 {
        self.n[0].min(self.n[1])
    }

    fn standard_error(&self) -> f64 {
        let variance = |class: usize| self.m2[class] / (self.n[class] - 1.0);
        (variance(0) / self.n[0] + variance(1) / self.n[1]).sqrt()
    }

    fn t(&self) -> f64 {
        let gap = self.mean[0] - self.mean[1];
        match self.standard_error() {
            error if error > 0.0 => gap / error,
            _ if gap == 0.0 => 0.0,
            _ => f64::INFINITY,
        }
    }
}

struct Outcome {
    max_t: f64,
    statistic: usize,
    measured: usize,
    mean_ns: f64,
    detectable_gap_ns: f64,
}

struct Samples {
    times: Vec<f64>,
    classes: Vec<usize>,
    thresholds: Vec<f64>,
}

impl Samples {
    fn statistics(&self, shift: f64) -> Vec<Welch> {
        let mut tests = vec![Welch::default(); CROPS + 2];
        let shifted = |time: f64, class: usize| if class == 1 { time + shift } else { time };
        for (&time, &class) in self.times.iter().zip(&self.classes) {
            let x = shifted(time, class);
            tests[0].push(x, class);
            for (test, &limit) in tests[1..=CROPS].iter_mut().zip(&self.thresholds) {
                if x < limit {
                    test.push(x, class);
                }
            }
        }
        let centers = tests[0].mean;
        for (&time, &class) in self.times.iter().zip(&self.classes) {
            let centered = shifted(time, class) - centers[class];
            tests[CROPS + 1].push(centered * centered, class);
        }
        tests
    }

    fn max_t(&self, shift: f64) -> (usize, f64) {
        self.statistics(shift)
            .iter()
            .enumerate()
            .filter(|(_, test)| test.smaller_class() >= MIN_PER_CLASS)
            .map(|(index, test)| (index, test.t().abs()))
            .fold(
                (0, 0.0),
                |best, next| if next.1 > best.1 { next } else { best },
            )
    }

    fn smallest_failing_gap(&self, direction: f64) -> f64 {
        let fails = |gap: f64| self.max_t(direction * gap).1 > T_LIMIT;
        let mut high = 16.0;
        while !fails(high) {
            high *= 2.0;
        }
        let mut low = 0.0;
        for _ in 0..20 {
            let middle = (low + high) / 2.0;
            if fails(middle) {
                high = middle;
            } else {
                low = middle;
            }
        }
        high
    }
}

fn measurement_budget() -> usize {
    std::env::var("HUSH_DUDECT_MEASUREMENTS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(DEFAULT_MEASUREMENTS)
}

fn prepare_batch<I>(
    prng: &mut Prng,
    prepare: &mut impl FnMut(usize, &mut Prng) -> I,
) -> (Vec<usize>, Vec<I>) {
    let classes: Vec<usize> = (0..BATCH).map(|_| prng.class()).collect();
    let inputs = classes.iter().map(|&class| prepare(class, prng)).collect();
    (classes, inputs)
}

fn time_batch<I, O>(inputs: &[I], run: &impl Fn(&I) -> O) -> Vec<f64> {
    let mut times = Vec::with_capacity(inputs.len());
    for input in inputs {
        let start = Instant::now();
        let output = black_box(run(black_box(input)));
        let elapsed = start.elapsed();
        drop(output);
        times.push(elapsed.as_nanos() as f64);
    }
    times
}

fn crop_thresholds(pilot: &[f64]) -> Vec<f64> {
    let mut sorted = pilot.to_vec();
    sorted.sort_by(f64::total_cmp);
    (0..CROPS)
        .map(|crop| {
            let fraction = 1.0 - 0.5f64.powf(10.0 * (crop + 1) as f64 / CROPS as f64);
            let rank = (fraction * sorted.len() as f64) as usize;
            sorted[rank.min(sorted.len() - 1)]
        })
        .collect()
}

fn statistic_name(index: usize) -> String {
    match index {
        0 => "uncropped".to_string(),
        index if index <= CROPS => format!("crop {index} of {CROPS}"),
        _ => "second order".to_string(),
    }
}

fn dudect<I, O>(mut prepare: impl FnMut(usize, &mut Prng) -> I, run: impl Fn(&I) -> O) -> Outcome {
    let budget = measurement_budget();
    let mut prng = Prng::from_os();

    let (_, pilot_inputs) = prepare_batch(&mut prng, &mut prepare);
    let pilot = time_batch(&pilot_inputs, &run);
    drop(pilot_inputs);
    let mut samples = Samples {
        times: Vec::with_capacity(budget + BATCH),
        classes: Vec::with_capacity(budget + BATCH),
        thresholds: crop_thresholds(&pilot[WARMUP_PER_BATCH..]),
    };

    while samples.times.len() < budget {
        let (classes, inputs) = prepare_batch(&mut prng, &mut prepare);
        let times = time_batch(&inputs, &run);
        drop(inputs);
        samples.times.extend_from_slice(&times[WARMUP_PER_BATCH..]);
        samples
            .classes
            .extend_from_slice(&classes[WARMUP_PER_BATCH..]);
    }

    let (statistic, max_t) = samples.max_t(0.0);
    let detectable_gap_ns = if max_t > T_LIMIT {
        0.0
    } else {
        samples
            .smallest_failing_gap(1.0)
            .max(samples.smallest_failing_gap(-1.0))
    };
    Outcome {
        max_t,
        statistic,
        measured: samples.times.len(),
        mean_ns: samples.times.iter().sum::<f64>() / samples.times.len() as f64,
        detectable_gap_ns,
    }
}

fn report(name: &str, outcome: &Outcome) {
    let sensitivity = if outcome.max_t > T_LIMIT {
        String::new()
    } else {
        format!(
            ", any constant gap over {:.0} ns between the classes would fail",
            outcome.detectable_gap_ns
        )
    };
    println!(
        "[DUDECT] {name}: max |t| = {:.2} ({}), {} measurements, mean {:.1} us{sensitivity}",
        outcome.max_t,
        statistic_name(outcome.statistic),
        outcome.measured,
        outcome.mean_ns / 1000.0,
    );
}

fn gate(name: &str, outcome: Outcome) {
    report(name, &outcome);
    assert!(
        outcome.max_t <= T_LIMIT,
        "{name}: timing leak, |t| = {:.2} > {T_LIMIT} ({})",
        outcome.max_t,
        statistic_name(outcome.statistic),
    );
}

fn release_only(name: &str) -> Option<MutexGuard<'static, ()>> {
    if cfg!(debug_assertions) {
        println!("[DUDECT SKIP] {name}: timing needs a release build (cargo test --release)");
        return None;
    }
    Some(
        SERIAL
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()),
    )
}

struct Fixture {
    ek: MlKem1024EncapsKey,
    dk: MlKem1024DecapsKey,
    z: [u8; 32],
}

fn fixture() -> Fixture {
    let mut setup = Prng::from_os();
    let d = setup.array::<32>();
    let z = setup.array::<32>();
    let (ek, dk) = mlkem1024_keygen_internal(&d, &z);
    Fixture { ek, dk, z }
}

fn fresh_ciphertext(ek: &MlKem1024EncapsKey, prng: &mut Prng) -> MlKem1024Ciphertext {
    mlkem1024_encaps_internal(ek, &prng.array::<32>()).0
}

fn random_ciphertext(prng: &mut Prng) -> MlKem1024Ciphertext {
    MlKem1024Ciphertext::from_bytes(&prng.array::<CT_BYTES>()).expect("ciphertext length")
}

fn flip_random_bit(ct: &MlKem1024Ciphertext, prng: &mut Prng) -> MlKem1024Ciphertext {
    let mut raw = *ct.as_bytes();
    let bit = prng.below(CT_BYTES * 8);
    raw[bit / 8] ^= 1 << (bit % 8);
    MlKem1024Ciphertext::from_bytes(&raw).expect("ciphertext length")
}

fn rounding_boundary_ciphertext(prng: &mut Prng) -> MlKem1024Ciphertext {
    let mut raw = [0u8; CT_BYTES];
    for coefficient in 0..N {
        let value = if prng.class() == 0 {
            V_BOUNDARY_LOW
        } else {
            V_BOUNDARY_HIGH
        };
        for bit in 0..DV {
            let position = U_BYTES * 8 + coefficient * DV + bit;
            raw[position / 8] |= (((value >> bit) & 1) as u8) << (position % 8);
        }
    }
    MlKem1024Ciphertext::from_bytes(&raw).expect("ciphertext length")
}

fn with_secret_bytes(dk: &MlKem1024DecapsKey, secret: &[u8; DK_PKE_BYTES]) -> MlKem1024DecapsKey {
    let mut raw = *dk.as_bytes();
    raw[..DK_PKE_BYTES].copy_from_slice(secret);
    MlKem1024DecapsKey::from_bytes(&raw).expect("hash of ek is unchanged")
}

fn decaps_pair(input: &(MlKem1024DecapsKey, MlKem1024Ciphertext)) -> MlKem1024SharedSecret {
    mlkem1024_decaps(&input.0, &input.1)
}

#[test]
fn decaps_time_is_independent_of_ciphertext_validity() {
    let name = "decaps, valid vs single-bit-tampered ciphertexts";
    let Some(_serial) = release_only(name) else {
        return;
    };
    let f = fixture();
    let outcome = dudect(
        |class, prng| {
            let valid = fresh_ciphertext(&f.ek, prng);
            if class == 0 {
                valid
            } else {
                flip_random_bit(&valid, prng)
            }
        },
        |ct| mlkem1024_decaps(&f.dk, ct),
    );
    gate(name, outcome);
}

#[test]
fn decaps_time_is_independent_of_the_ciphertext() {
    let name = "decaps, one fixed vs fresh random valid ciphertexts";
    let Some(_serial) = release_only(name) else {
        return;
    };
    let f = fixture();
    let fixed = fresh_ciphertext(&f.ek, &mut Prng::from_os());
    let outcome = dudect(
        |class, prng| {
            if class == 0 {
                fixed.clone()
            } else {
                fresh_ciphertext(&f.ek, prng)
            }
        },
        |ct| mlkem1024_decaps(&f.dk, ct),
    );
    gate(name, outcome);
}

#[test]
fn decaps_time_is_independent_of_message_hamming_weight() {
    let name = "decaps, messages of Hamming weight 1 vs 255";
    let Some(_serial) = release_only(name) else {
        return;
    };
    let f = fixture();
    let outcome = dudect(
        |class, prng| {
            let mut m = if class == 0 { [0x00; 32] } else { [0xff; 32] };
            let bit = prng.below(256);
            m[bit / 8] ^= 1 << (bit % 8);
            mlkem1024_encaps_internal(&f.ek, &m).0
        },
        |ct| mlkem1024_decaps(&f.dk, ct),
    );
    gate(name, outcome);
}

#[test]
fn decaps_time_is_independent_of_secret_key_hamming_weight() {
    let name = "decaps, all-zero vs all-one secret key bytes";
    let Some(_serial) = release_only(name) else {
        return;
    };
    let f = fixture();
    let zero = with_secret_bytes(&f.dk, &[0x00; DK_PKE_BYTES]);
    let dense = with_secret_bytes(&f.dk, &[0xff; DK_PKE_BYTES]);
    let outcome = dudect(
        |class, prng| {
            let source = if class == 0 { &zero } else { &dense };
            let dk = MlKem1024DecapsKey::from_bytes(source.as_bytes()).expect("valid key");
            (dk, random_ciphertext(prng))
        },
        decaps_pair,
    );
    gate(name, outcome);
}

#[test]
fn decaps_time_is_independent_of_the_secret_key() {
    let name = "decaps, one fixed vs fresh random secret keys";
    let Some(_serial) = release_only(name) else {
        return;
    };
    let f = fixture();
    let outcome = dudect(
        |class, prng| {
            let dk = if class == 0 {
                MlKem1024DecapsKey::from_bytes(f.dk.as_bytes()).expect("valid key")
            } else {
                with_secret_bytes(&f.dk, &prng.array::<DK_PKE_BYTES>())
            };
            (dk, random_ciphertext(prng))
        },
        decaps_pair,
    );
    gate(name, outcome);
}

#[test]
fn decaps_time_is_independent_of_rounding_boundaries() {
    let name = "decaps, ciphertexts on the 1-bit rounding boundaries vs random ciphertexts";
    let Some(_serial) = release_only(name) else {
        return;
    };
    let f = fixture();
    let outcome = dudect(
        |class, prng| {
            if class == 0 {
                rounding_boundary_ciphertext(prng)
            } else {
                random_ciphertext(prng)
            }
        },
        |ct| mlkem1024_decaps(&f.dk, ct),
    );
    gate(name, outcome);
}

#[test]
fn decaps_time_is_independent_of_extreme_ciphertexts() {
    let name = "decaps, all-0x00 or all-0xff ciphertexts vs random ciphertexts";
    let Some(_serial) = release_only(name) else {
        return;
    };
    let f = fixture();
    let outcome = dudect(
        |class, prng| {
            if class == 1 {
                return random_ciphertext(prng);
            }
            let fill = if prng.class() == 0 { 0x00 } else { 0xff };
            MlKem1024Ciphertext::from_bytes(&[fill; CT_BYTES]).expect("ciphertext length")
        },
        |ct| mlkem1024_decaps(&f.dk, ct),
    );
    gate(name, outcome);
}

#[test]
fn encaps_time_is_independent_of_the_message() {
    let name = "encaps, one fixed vs fresh random messages";
    let Some(_serial) = release_only(name) else {
        return;
    };
    let f = fixture();
    let fixed = Prng::from_os().array::<32>();
    let outcome = dudect(
        |class, prng| {
            if class == 0 {
                fixed
            } else {
                prng.array::<32>()
            }
        },
        |m| mlkem1024_encaps_internal(&f.ek, m),
    );
    gate(name, outcome);
}

struct HybridFixture {
    ek: MlKem1024P384EncapsKey,
    dk: MlKem1024P384DecapsKey,
}

fn hybrid_fixture() -> HybridFixture {
    let seed = Prng::from_os().array::<SEED_BYTES>();
    let (ek, dk) = mlkem1024_p384_derive_key_pair(&seed).expect("valid seed");
    HybridFixture { ek, dk }
}

fn hybrid_ciphertext(ek: &MlKem1024P384EncapsKey, prng: &mut Prng) -> MlKem1024P384Ciphertext {
    mlkem1024_p384_encaps_derand(ek, &prng.array::<ENCAPS_RANDOMNESS_BYTES>())
        .expect("valid ephemeral scalar")
        .0
}

fn flip_random_ml_kem_bit(
    ct: &MlKem1024P384Ciphertext,
    prng: &mut Prng,
) -> MlKem1024P384Ciphertext {
    let mut raw = *ct.as_bytes();
    let bit = prng.below(CT_BYTES * 8);
    raw[bit / 8] ^= 1 << (bit % 8);
    MlKem1024P384Ciphertext::from_bytes(&raw).expect("ciphertext length")
}

#[test]
fn hybrid_decaps_time_is_independent_of_ciphertext_validity() {
    let name = "MLKEM1024-P384 decaps, valid vs ML-KEM-tampered ciphertexts";
    let Some(_serial) = release_only(name) else {
        return;
    };
    let f = hybrid_fixture();
    let outcome = dudect(
        |class, prng| {
            let valid = hybrid_ciphertext(&f.ek, prng);
            if class == 0 {
                valid
            } else {
                flip_random_ml_kem_bit(&valid, prng)
            }
        },
        |ct| mlkem1024_p384_decaps(&f.dk, ct),
    );
    gate(name, outcome);
}

#[test]
fn hybrid_decaps_time_is_independent_of_the_ciphertext() {
    let name = "MLKEM1024-P384 decaps, one fixed vs fresh random valid ciphertexts";
    let Some(_serial) = release_only(name) else {
        return;
    };
    let f = hybrid_fixture();
    let fixed = hybrid_ciphertext(&f.ek, &mut Prng::from_os());
    let outcome = dudect(
        |class, prng| {
            if class == 0 {
                fixed.clone()
            } else {
                hybrid_ciphertext(&f.ek, prng)
            }
        },
        |ct| mlkem1024_p384_decaps(&f.dk, ct),
    );
    gate(name, outcome);
}

#[test]
fn hybrid_encaps_time_is_independent_of_the_randomness() {
    let name = "MLKEM1024-P384 encaps, one fixed vs fresh random coins";
    let Some(_serial) = release_only(name) else {
        return;
    };
    let f = hybrid_fixture();
    let fixed = Prng::from_os().array::<ENCAPS_RANDOMNESS_BYTES>();
    let outcome = dudect(
        |class, prng| {
            if class == 0 {
                fixed
            } else {
                prng.array::<ENCAPS_RANDOMNESS_BYTES>()
            }
        },
        |coins| mlkem1024_p384_encaps_derand(&f.ek, coins),
    );
    gate(name, outcome);
}

fn p384_scalar(bytes: &[u8; 48]) -> Scalar {
    Option::from(Scalar::from_repr(FieldBytes::from(*bytes))).expect("scalar below the group order")
}

#[test]
fn p384_shared_secret_time_is_independent_of_the_scalar() {
    let name = "P-384 x(k * P) as the hybrid computes it, one fixed vs fresh random scalars";
    let Some(_serial) = release_only(name) else {
        return;
    };
    let mut setup = Prng::from_os();
    let point: AffinePoint =
        (ProjectivePoint::GENERATOR * p384_scalar(&setup.array::<48>())).to_affine();
    let fixed = setup.array::<48>();
    let outcome = dudect(
        |class, prng| {
            if class == 0 {
                fixed
            } else {
                prng.array::<48>()
            }
        },
        |bytes| {
            (ProjectivePoint::from(point) * p384_scalar(bytes))
                .to_affine()
                .x()
        },
    );
    gate(name, outcome);
}

fn median_ns(mut run: impl FnMut()) -> f64 {
    let mut times: Vec<f64> = (0..1001)
        .map(|_| {
            let start = Instant::now();
            run();
            start.elapsed().as_nanos() as f64
        })
        .collect();
    times.sort_by(f64::total_cmp);
    times[times.len() / 2]
}

fn recompute_rejection_key(z: &[u8; 32], ct: &MlKem1024Ciphertext) -> [u8; 32] {
    let mut rejection_key = [0u8; 32];
    shake256_fill(&[z, ct.as_bytes()], &mut rejection_key);
    rejection_key
}

#[test]
fn harness_detects_a_planted_rejection_leak() {
    let name = "control, decaps that recomputes J(z, c) only after a rejection";
    let Some(_serial) = release_only(name) else {
        return;
    };
    let f = fixture();
    let probe = random_ciphertext(&mut Prng::from_os());
    let planted_ns = median_ns(|| {
        black_box(recompute_rejection_key(black_box(&f.z), black_box(&probe)));
    });
    let outcome = dudect(
        |class, prng| {
            let valid = fresh_ciphertext(&f.ek, prng);
            let ct = if class == 0 {
                valid
            } else {
                flip_random_bit(&valid, prng)
            };
            let rejection_key = recompute_rejection_key(&f.z, &ct);
            (ct, rejection_key)
        },
        |(ct, rejection_key)| {
            let ss = mlkem1024_decaps(&f.dk, ct);
            if ss.as_bytes() == rejection_key {
                black_box(recompute_rejection_key(&f.z, ct));
            }
            ss
        },
    );
    report(name, &outcome);
    println!(
        "[DUDECT] control: planted leak is {:.0} ns per rejected call",
        planted_ns
    );
    assert!(
        outcome.max_t > T_LIMIT,
        "{name}: the planted {planted_ns:.0} ns leak went undetected (|t| = {:.2}), so this machine is too noisy for the timing gate",
        outcome.max_t,
    );
}
