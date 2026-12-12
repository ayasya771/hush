use core_crypto::cpace_oquake::{
    cpace_oquake_answer, cpace_oquake_confirm, cpace_oquake_offer, cpace_oquake_seal,
};
use core_crypto::oquake::{DST_CPACEOQUAKE_P384_1024, oquake_init_derand, oquake_respond_derand};
use core_crypto::pq_mlkem1024::{EntropySource, OsEntropy};
use p384::elliptic_curve::ff::PrimeField;
use p384::elliptic_curve::point::AffineCoordinates;
use p384::{FieldBytes, Scalar};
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
const PRS: &[u8] = b"a low entropy password";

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
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1fce_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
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
        (self.mean[0] - self.mean[1]).abs() / self.standard_error().max(f64::MIN_POSITIVE)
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
        .map(|index| sorted[index * sorted.len() / CROPS])
        .collect()
}

fn statistic_name(index: usize) -> String {
    if index == 0 {
        "fixed crop".to_string()
    } else {
        format!("crop {}", index - 1)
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

struct Pair {
    offer_msg: Vec<u8>,
    seal_msg: Vec<u8>,
    offer_scalar: [u8; 48],
    offer_share: [u8; 97],
}

fn kemeleon_m(prng: &mut Prng) -> [[u64; 3]; 4] {
    let mut out = [[0u64; 3]; 4];
    for (index, limbs) in out.iter_mut().enumerate() {
        limbs[0] = prng.next_u64();
        limbs[1] = prng.next_u64();
        limbs[2] = prng.next_u64().wrapping_add(index as u64);
    }
    out
}

fn build_pair(prng: &mut Prng, class: usize) -> Pair {
    let mut rng = OsEntropy;
    let public_context = b"hush v3 public context";
    let secret_context = b"hush v3 secret context";

    let (offer_state, offer_msg) =
        cpace_oquake_offer(PRS, public_context, secret_context, &mut rng).expect("offer");
    let (_answer_state, answer_msg) = cpace_oquake_answer(
        &DST_CPACEOQUAKE_P384_1024,
        PRS,
        public_context,
        secret_context,
        &offer_msg,
        &mut rng,
    )
    .expect("answer");
    let (_, seal_msg, _) = cpace_oquake_seal(
        &DST_CPACEOQUAKE_P384_1024,
        PRS,
        public_context,
        &offer_state,
        &answer_msg,
        &mut rng,
    )
    .expect("seal");

    let mut seed = prng.array::<64>();
    let m_vals = kemeleon_m(prng);
    let mut r = prng.array::<64>();
    let (_state, init_msg) = oquake_init_derand(
        &DST_CPACEOQUAKE_P384_1024,
        PRS,
        public_context,
        secret_context,
        &seed,
        &m_vals,
        &r,
    )
    .expect("oquake init");
    let mut encaps_m = prng.array::<32>();
    let (_resp_msg, _key, _th) = oquake_respond_derand(
        &DST_CPACEOQUAKE_P384_1024,
        PRS,
        public_context,
        secret_context,
        &init_msg,
        &encaps_m,
    )
    .expect("oquake respond");
    black_box(class);
    seed.fill(0);
    r.fill(0);
    encaps_m.fill(0);

    Pair {
        offer_msg,
        seal_msg,
        offer_scalar: offer_state.scalar_bytes(),
        offer_share: *offer_state.public_share(),
    }
}

#[test]
fn the_cpace_p384_shared_point_time_is_independent_of_the_scalar() {
    let Some(_guard) = release_only("the cpace p384 shared point") else {
        return;
    };
    let outcome = dudect(
        |class, prng| build_pair(prng, class),
        |pair| {
            let scalar = Scalar::from_repr(FieldBytes::from(pair.offer_scalar)).expect("scalar");
            let point = p384::PublicKey::from_sec1_bytes(&pair.offer_share).expect("point");
            let shared = (point.to_projective() * scalar).to_affine();
            black_box(shared.x())
        },
    );
    gate("the cpace p384 shared point", outcome);
}

#[test]
fn the_cpace_p384_answer_time_is_independent_of_the_offer_scalar() {
    let Some(_guard) = release_only("the cpace p384 answer") else {
        return;
    };
    let outcome = dudect(
        |class, prng| build_pair(prng, class),
        |pair| {
            let mut rng = OsEntropy;
            let answer = cpace_oquake_answer(
                &DST_CPACEOQUAKE_P384_1024,
                PRS,
                b"hush v3 public context",
                b"hush v3 secret context",
                &pair.offer_msg,
                &mut rng,
            );
            black_box(answer.is_ok())
        },
    );
    gate("the cpace p384 answer", outcome);
}

#[test]
fn the_cpace_oquake_confirm_time_is_independent_of_the_seal_message() {
    let Some(_guard) = release_only("the cpace oquake confirm") else {
        return;
    };
    let outcome = dudect(
        |class, prng| build_pair(prng, class),
        |pair| {
            let mut rng = OsEntropy;
            let public_context = b"hush v3 public context";
            let secret_context = b"hush v3 secret context";
            let (answer_state, _) = cpace_oquake_answer(
                &DST_CPACEOQUAKE_P384_1024,
                PRS,
                public_context,
                secret_context,
                &pair.offer_msg,
                &mut rng,
            )
            .expect("answer");
            let confirm = cpace_oquake_confirm(
                &DST_CPACEOQUAKE_P384_1024,
                &answer_state,
                &pair.seal_msg,
                &mut rng,
            );
            black_box(confirm.is_ok())
        },
    );
    gate("the cpace oquake confirm", outcome);
}
