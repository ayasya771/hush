use crate::{VOICE_FRAME_SAMPLES, frame_rms_f32};
use std::collections::{HashMap, VecDeque};
use std::f32::consts::PI;

const FRAME: usize = VOICE_FRAME_SAMPLES;
const SMALLEST_MARGIN: usize = FRAME;
const LARGEST_MARGIN: usize = FRAME * 6;
const LONGEST_QUEUE: usize = FRAME * 10;
const SPLICE: usize = 480;
const FADE_IN: usize = 240;
const SHORTEST_CUT: usize = 120;
const LONGEST_CUT: usize = 720;
const CORRELATION_STEP: usize = 8;
const CHECK_EVERY_PULLS: u32 = 15;
const RELAX_EVERY_PULLS: u32 = 500;
const PULLS_BETWEEN_CUTS: u32 = 2;
const MOST_CONCEALED_FRAMES: u8 = 3;
const AUDIBLE_RMS: f32 = 0.0035;

struct Voice {
    samples: VecDeque<f32>,
    margin: usize,
    floor: usize,
    gathering: bool,
    gathered_pulls: usize,
    arrived_together: usize,
    lowest_recent: usize,
    recent_pulls: u32,
    lowest_calm: usize,
    calm_pulls: u32,
    surplus: usize,
    pulls_since_cut: u32,
    audible: bool,
    concealed: u8,
    last_sample: f32,
}

impl Voice {
    fn new(floor: usize) -> Self {
        Self {
            samples: VecDeque::with_capacity(LONGEST_QUEUE + FRAME),
            margin: floor,
            floor,
            gathering: true,
            gathered_pulls: 0,
            arrived_together: 0,
            lowest_recent: usize::MAX,
            recent_pulls: 0,
            lowest_calm: usize::MAX,
            calm_pulls: 0,
            surplus: 0,
            pulls_since_cut: 0,
            audible: false,
            concealed: 0,
            last_sample: 0.0,
        }
    }

    fn append(&mut self, frame: &[f32; FRAME]) {
        self.samples.extend(frame);
        self.arrived_together += FRAME;
        if self.samples.len() > LONGEST_QUEUE {
            let excess = self.samples.len() - (self.margin + FRAME).min(LONGEST_QUEUE);
            self.splice_out(excess);
        }
    }

    fn splice_out(&mut self, cut: usize) {
        if self.samples.len() < cut + SPLICE {
            return;
        }
        let samples = self.samples.make_contiguous();
        let mut joined = [0.0f32; SPLICE];
        for (i, out) in joined.iter_mut().enumerate() {
            let fade = 0.5 - 0.5 * (PI * (i as f32 + 0.5) / SPLICE as f32).cos();
            *out = samples[i] * (1.0 - fade) + samples[i + cut] * fade;
        }
        self.samples.drain(..cut);
        for (slot, value) in self.samples.iter_mut().zip(joined) {
            *slot = value;
        }
    }

    fn best_cut(&mut self, longest: usize) -> Option<usize> {
        if longest < SHORTEST_CUT || self.samples.len() < longest + SPLICE {
            return None;
        }
        let samples = self.samples.make_contiguous();
        let mut best = (longest, f32::MIN);
        for cut in (SHORTEST_CUT..=longest).step_by(CORRELATION_STEP) {
            let (mut same, mut energy) = (0.0f32, 1e-6f32);
            for i in (0..SPLICE).step_by(CORRELATION_STEP) {
                same += samples[i] * samples[i + cut];
                energy += samples[i + cut] * samples[i + cut];
            }
            let score = same / energy.sqrt() + cut as f32 * 1e-6;
            if score > best.1 {
                best = (cut, score);
            }
        }
        Some(best.0)
    }

    fn catch_up(&mut self) {
        self.pulls_since_cut = self.pulls_since_cut.saturating_add(1);
        let spare = self.samples.len().saturating_sub(self.margin + FRAME);
        let longest = self.surplus.min(spare).min(LONGEST_CUT);
        if longest < SHORTEST_CUT || self.pulls_since_cut < PULLS_BETWEEN_CUTS {
            return;
        }
        if let Some(cut) = self.best_cut(longest) {
            self.splice_out(cut);
            self.surplus -= cut;
            self.pulls_since_cut = 0;
        }
    }

    fn start_over(&mut self) {
        self.gathering = true;
        self.gathered_pulls = 0;
        self.lowest_recent = usize::MAX;
        self.recent_pulls = 0;
        self.lowest_calm = usize::MAX;
        self.calm_pulls = 0;
        self.surplus = 0;
    }

    fn watch_depth(&mut self) {
        let left = self.samples.len();
        self.lowest_recent = self.lowest_recent.min(left);
        self.recent_pulls += 1;
        if self.recent_pulls >= CHECK_EVERY_PULLS {
            self.surplus = self.lowest_recent.saturating_sub(self.margin);
            self.lowest_recent = usize::MAX;
            self.recent_pulls = 0;
        }
        self.lowest_calm = self.lowest_calm.min(left);
        self.calm_pulls += 1;
        if self.calm_pulls >= RELAX_EVERY_PULLS {
            let used = self.margin.saturating_sub(self.lowest_calm);
            self.margin = self.margin.min(used + used / 4 + FRAME / 2).max(self.floor);
            self.lowest_calm = usize::MAX;
            self.calm_pulls = 0;
        }
    }

    fn fade_out(&mut self) -> [f32; FRAME] {
        let mut frame = [0.0f32; FRAME];
        let left = self.samples.len();
        for (slot, value) in frame.iter_mut().zip(self.samples.drain(..)) {
            *slot = value;
        }
        if left > 0 {
            self.last_sample = frame[left - 1];
        }
        let mut level = self.last_sample;
        for slot in &mut frame[left..] {
            level *= 0.985;
            *slot = level;
        }
        self.last_sample = 0.0;
        frame
    }

    fn next_frame(&mut self) -> Option<[f32; FRAME]> {
        let bundle = std::mem::take(&mut self.arrived_together).max(FRAME);
        if self.gathering {
            if self.samples.is_empty() {
                return None;
            }
            let enough = self.samples.len() >= self.margin + bundle
                || self.gathered_pulls * FRAME >= self.margin;
            if !enough {
                self.gathered_pulls += 1;
                return None;
            }
            self.gathering = false;
            for (i, sample) in self.samples.iter_mut().take(FADE_IN).enumerate() {
                *sample *= i as f32 / FADE_IN as f32;
            }
        }
        if self.samples.len() < FRAME {
            if self.audible {
                self.margin = (self.margin + FRAME).min(LARGEST_MARGIN);
            }
            self.start_over();
            return Some(self.fade_out());
        }
        self.catch_up();
        let mut frame = [0.0f32; FRAME];
        for (slot, value) in frame.iter_mut().zip(self.samples.drain(..FRAME)) {
            *slot = value;
        }
        self.last_sample = frame[FRAME - 1];
        self.watch_depth();
        Some(frame)
    }
}

pub struct VoicePlayout {
    voices: HashMap<(u16, u8), Voice>,
    floors: HashMap<u16, usize>,
    concealed_total: u64,
}

impl Default for VoicePlayout {
    fn default() -> Self {
        Self::new()
    }
}

impl VoicePlayout {
    pub fn new() -> Self {
        Self {
            voices: HashMap::new(),
            floors: HashMap::new(),
            concealed_total: 0,
        }
    }

    pub fn expect_wait(&mut self, peer_id: u16, wait_ms: u16) {
        let floor = usize::from(wait_ms.min(100)) * FRAME / 20;
        let floor = floor.max(SMALLEST_MARGIN);
        self.floors.insert(peer_id, floor);
        for (_, voice) in self.voices.iter_mut().filter(|((id, _), _)| *id == peer_id) {
            voice.floor = floor;
            voice.margin = voice.margin.max(floor);
        }
    }

    pub fn push(&mut self, source: (u16, u8), frame: &[f32; FRAME]) {
        let floor = *self.floors.get(&source.0).unwrap_or(&SMALLEST_MARGIN);
        let voice = self
            .voices
            .entry(source)
            .or_insert_with(|| Voice::new(floor));
        voice.audible = frame_rms_f32(frame) > AUDIBLE_RMS;
        voice.concealed = 0;
        voice.append(frame);
    }

    pub fn push_concealment(&mut self, source: (u16, u8), frame: &[f32; FRAME]) {
        if let Some(voice) = self.voices.get_mut(&source) {
            voice.concealed += 1;
            voice.append(frame);
            self.concealed_total += 1;
        }
    }

    pub fn is_silent(&self, source: (u16, u8)) -> bool {
        self.voices
            .get(&source)
            .is_none_or(|voice| voice.gathering && voice.samples.is_empty())
    }

    pub fn concealed_frames(&self, source: (u16, u8)) -> u32 {
        self.voices
            .get(&source)
            .map_or(0, |voice| u32::from(voice.concealed))
    }

    pub fn concealed_total(&self) -> u64 {
        self.concealed_total
    }

    pub fn runs_dry(&self, source: (u16, u8)) -> bool {
        self.voices
            .get(&source)
            .is_some_and(|voice| !voice.gathering && voice.samples.len() < FRAME)
    }

    pub fn may_conceal(&self, source: (u16, u8)) -> bool {
        self.voices
            .get(&source)
            .is_some_and(|voice| voice.audible && voice.concealed < MOST_CONCEALED_FRAMES)
    }

    pub fn delay_ms(&self, source: (u16, u8)) -> u32 {
        self.voices
            .get(&source)
            .map_or(0, |voice| (voice.samples.len() * 20 / FRAME) as u32)
    }

    pub fn next_frame(&mut self) -> [f32; FRAME] {
        let mut mixed = [0.0f32; FRAME];
        for frame in self.voices.values_mut().filter_map(Voice::next_frame) {
            for (dst, s) in mixed.iter_mut().zip(frame) {
                *dst += s;
            }
        }
        mixed.map(|s| s.clamp(-0.98, 0.98))
    }

    /// Spatializes active speakers across the stereo field using constant-power panning.
    pub fn next_stereo_frame(&mut self) -> ([f32; FRAME], [f32; FRAME]) {
        let mut peers: Vec<u16> = self.voices.keys().map(|&(id, _)| id).collect();
        peers.sort_unstable();
        peers.dedup();
        let count = peers.len();
        let (mut left, mut right) = ([0.0f32; FRAME], [0.0f32; FRAME]);
        for ((peer_id, _), voice) in &mut self.voices {
            let Some(frame) = voice.next_frame() else {
                continue;
            };
            let (gl, gr) = if count <= 1 {
                (1.0f32, 1.0f32)
            } else {
                let idx = peers.iter().position(|p| p == peer_id).unwrap_or(0);
                let pan = -0.55 + 1.10 * (idx as f32 / (count - 1) as f32);
                (
                    ((1.0 - pan) * 0.5).sqrt() * 1.15,
                    ((1.0 + pan) * 0.5).sqrt() * 1.15,
                )
            };
            for i in 0..FRAME {
                left[i] += frame[i] * gl;
                right[i] += frame[i] * gr;
            }
        }
        (
            left.map(|s| s.clamp(-0.98, 0.98)),
            right.map(|s| s.clamp(-0.98, 0.98)),
        )
    }

    pub fn remove_peer(&mut self, peer_id: u16) {
        self.voices.retain(|&(id, _), _| id != peer_id);
        self.floors.remove(&peer_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALICE: (u16, u8) = (1, 0);

    struct Tone {
        phase: f32,
        step: f32,
    }

    impl Tone {
        fn new(hz: f32) -> Self {
            Self {
                phase: 0.0,
                step: 2.0 * PI * hz / 48_000.0,
            }
        }

        fn frame(&mut self) -> [f32; FRAME] {
            let mut out = [0.0f32; FRAME];
            for slot in &mut out {
                *slot = 0.3 * self.phase.sin();
                self.phase = (self.phase + self.step) % (2.0 * PI);
            }
            out
        }
    }

    fn quiet(frame: &[f32; FRAME]) -> bool {
        frame_rms_f32(frame) < 0.05
    }

    fn largest_jump(heard: &[f32]) -> f32 {
        heard
            .windows(2)
            .map(|pair| (pair[1] - pair[0]).abs())
            .fold(0.0, f32::max)
    }

    #[test]
    fn a_steady_voice_plays_without_holes_and_with_little_delay() {
        let mut playout = VoicePlayout::new();
        let mut tone = Tone::new(220.0);
        let mut heard = Vec::new();
        for step in 0..1_000 {
            playout.push(ALICE, &tone.frame());
            let frame = playout.next_frame();
            assert!(step < 2 || !quiet(&frame), "hole at step {step}");
            assert!(playout.delay_ms(ALICE) <= 20);
            if step >= 2 {
                heard.extend(frame);
            }
        }
        assert!(largest_jump(&heard) < 0.012, "{}", largest_jump(&heard));
    }

    #[test]
    fn everyone_who_talks_at_once_is_heard() {
        let mut playout = VoicePlayout::new();
        let mut last = [0.0f32; FRAME];
        for _ in 0..10 {
            playout.push((1, 0), &[0.125; FRAME]);
            playout.push((2, 0), &[0.25; FRAME]);
            playout.push((2, 6), &[0.5; FRAME]);
            last = playout.next_frame();
        }
        assert!(last.iter().all(|s| (s - 0.875).abs() < 1e-4));
        for _ in 0..10 {
            playout.push((1, 0), &[0.75; FRAME]);
            playout.push((2, 0), &[0.75; FRAME]);
            last = playout.next_frame();
        }
        assert!(last.iter().all(|s| (s - 0.98).abs() < 1e-4));
    }

    #[test]
    fn frames_that_arrive_together_play_one_after_another() {
        let mut playout = VoicePlayout::new();
        for level in [0.125, 0.25, 0.5] {
            playout.push(ALICE, &[level; FRAME]);
        }
        assert_eq!(playout.next_frame(), [0.0; FRAME]);
        for level in [0.125, 0.25, 0.5] {
            assert_eq!(playout.next_frame()[FADE_IN..], [level; FRAME][FADE_IN..]);
        }
    }

    #[test]
    fn a_late_burst_is_caught_up_while_the_person_keeps_talking() {
        let mut playout = VoicePlayout::new();
        let mut tone = Tone::new(180.0);
        for _ in 0..50 {
            playout.push(ALICE, &tone.frame());
            playout.next_frame();
        }
        for _ in 0..7 {
            playout.next_frame();
        }
        for _ in 0..7 {
            playout.push(ALICE, &tone.frame());
        }
        assert!(playout.delay_ms(ALICE) >= 120);
        let mut heard = Vec::new();
        for _ in 0..100 {
            playout.push(ALICE, &tone.frame());
            heard.extend(playout.next_frame());
        }
        assert!(
            playout.delay_ms(ALICE) <= 60,
            "{} ms left",
            playout.delay_ms(ALICE)
        );
        assert!(largest_jump(&heard) < 0.03, "{}", largest_jump(&heard));
        let frames = heard.as_chunks::<FRAME>().0;
        assert!(frames.iter().skip(2).all(|f| !quiet(f)));
    }

    #[test]
    fn someone_may_stop_talking_while_a_late_burst_is_caught_up() {
        for stall in 1..=8 {
            for talks_on in 0..48 {
                let mut playout = VoicePlayout::new();
                let mut tone = Tone::new(180.0);
                for _ in 0..30 {
                    playout.push(ALICE, &tone.frame());
                    playout.next_frame();
                }
                for _ in 0..stall {
                    playout.next_frame();
                }
                for _ in 0..stall {
                    playout.push(ALICE, &tone.frame());
                }
                for _ in 0..talks_on {
                    playout.push(ALICE, &tone.frame());
                    playout.next_frame();
                }
                for _ in 0..20 {
                    playout.next_frame();
                }
                assert_eq!(playout.delay_ms(ALICE), 0, "{stall} {talks_on}");
            }
        }
    }

    #[test]
    fn bundles_of_frames_play_without_holes() {
        for bundle in 2..=4 {
            let mut playout = VoicePlayout::new();
            let mut tone = Tone::new(200.0);
            for step in 0..600 {
                if step % bundle == 0 {
                    for _ in 0..bundle {
                        playout.push(ALICE, &tone.frame());
                    }
                }
                let frame = playout.next_frame();
                assert!(step < 3 || !quiet(&frame), "bundle {bundle}, step {step}");
            }
            assert!(playout.delay_ms(ALICE) <= 20 * bundle);
        }
    }

    #[test]
    fn a_shaky_connection_gets_more_room_and_a_calm_one_gives_it_back() {
        let mut playout = VoicePlayout::new();
        let mut tone = Tone::new(200.0);
        let mut holes = [0u32; 2];
        let late_by = [0usize, 1, 0, 3, 0, 0, 2, 0, 1, 3];
        let mut on_the_way = vec![0usize; 2_000];
        for step in 0..1_200 {
            on_the_way[step + late_by[step % late_by.len()]] += 1;
        }
        for (step, &arriving) in on_the_way.iter().enumerate().take(1_200) {
            for _ in 0..arriving {
                playout.push(ALICE, &tone.frame());
            }
            if quiet(&playout.next_frame()) && step > 5 {
                holes[usize::from(step >= 300)] += 1;
            }
        }
        assert!(holes[0] <= 6, "{holes:?}");
        assert!(holes[1] <= 2, "{holes:?}");
        for _ in 0..1_600 {
            playout.push(ALICE, &tone.frame());
            playout.next_frame();
        }
        assert!(
            playout.delay_ms(ALICE) <= 30,
            "{} ms left",
            playout.delay_ms(ALICE)
        );
    }

    #[test]
    fn the_queue_never_grows_past_its_limit() {
        let mut playout = VoicePlayout::new();
        let mut tone = Tone::new(150.0);
        for _ in 0..60 {
            playout.push(ALICE, &tone.frame());
            assert!(playout.delay_ms(ALICE) <= 200);
        }
        playout.remove_peer(1);
        assert_eq!(playout.delay_ms(ALICE), 0);
        assert_eq!(playout.next_frame(), [0.0; FRAME]);
    }

    #[test]
    fn a_missing_piece_is_bridged_only_for_a_moment() {
        let mut playout = VoicePlayout::new();
        let mut tone = Tone::new(200.0);
        for _ in 0..20 {
            playout.push(ALICE, &tone.frame());
            playout.next_frame();
        }
        let mut bridged = 0;
        for _ in 0..12 {
            if playout.runs_dry(ALICE) && playout.may_conceal(ALICE) {
                playout.push_concealment(ALICE, &tone.frame());
                bridged += 1;
            }
            playout.next_frame();
        }
        assert_eq!(bridged, 3);
        assert!(quiet(&playout.next_frame()));
    }

    #[test]
    fn spatial_stereo_pans_multiple_speakers_while_keeping_solo_centered() {
        let mut playout = VoicePlayout::new();
        let mut t1 = Tone::new(220.0);
        let mut t2 = Tone::new(330.0);
        for _ in 0..4 {
            playout.push((1, 0), &t1.frame());
        }
        let (sl, sr) = playout.next_stereo_frame();
        assert_eq!(sl, sr);

        for _ in 0..4 {
            playout.push((2, 0), &t2.frame());
        }
        let (ml, mr) = playout.next_stereo_frame();
        assert_ne!(ml, mr);
    }
}
