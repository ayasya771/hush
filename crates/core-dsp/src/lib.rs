use nnnoiseless::DenoiseState;
use ringbuf::HeapRb;
use ringbuf::traits::{Consumer, Producer, Split};
use std::f64::consts::{FRAC_1_SQRT_2, PI};
use thiserror::Error;

pub const SAMPLE_RATE_HZ: u32 = 48_000;
pub const FRAME_10MS_SAMPLES: usize = 480;
pub const FRAME_20MS_SAMPLES: usize = 960;

const HUM_PROBE_WINDOW: usize = 9_600;
const LOOKAHEAD_SAMPLES: usize = 144;

#[derive(Debug, Error)]
pub enum DspError {
    #[error("invalid yuv dimensions")]
    InvalidYuvDimensions,
    #[error("invalid audio frame length")]
    InvalidAudioFrame,
    #[error("audio processing error")]
    AudioProcessingFailed,
}

pub fn create_audio_ring(
    frames_20ms: usize,
) -> (
    impl Producer<Item = f32> + Send,
    impl Consumer<Item = f32> + Send,
) {
    let rb = HeapRb::<f32>::new(frames_20ms.max(4) * FRAME_20MS_SAMPLES);
    rb.split()
}

#[derive(Clone, Copy)]
struct Biquad64 {
    b0: f64,
    b1: f64,
    b2: f64,
    a1: f64,
    a2: f64,
    z1: f64,
    z2: f64,
}

impl Biquad64 {
    fn highpass(fs: f64, fc: f64, q: f64) -> Self {
        let w0 = 2.0 * PI * fc / fs;
        let cos_w = w0.cos();
        let sin_w = w0.sin();
        let alpha = sin_w / (2.0 * q);
        let a0 = 1.0 + alpha;
        Self {
            b0: ((1.0 + cos_w) * 0.5) / a0,
            b1: -(1.0 + cos_w) / a0,
            b2: ((1.0 + cos_w) * 0.5) / a0,
            a1: (-2.0 * cos_w) / a0,
            a2: (1.0 - alpha) / a0,
            z1: 0.0,
            z2: 0.0,
        }
    }

    fn notch(fs: f64, fc: f64, q: f64) -> Self {
        let w0 = 2.0 * PI * fc / fs;
        let cos_w = w0.cos();
        let sin_w = w0.sin();
        let alpha = sin_w / (2.0 * q);
        let a0 = 1.0 + alpha;
        Self {
            b0: 1.0 / a0,
            b1: (-2.0 * cos_w) / a0,
            b2: 1.0 / a0,
            a1: (-2.0 * cos_w) / a0,
            a2: (1.0 - alpha) / a0,
            z1: 0.0,
            z2: 0.0,
        }
    }

    fn peaking(fs: f64, fc: f64, q: f64, gain_db: f64) -> Self {
        let a = 10.0_f64.powf(gain_db / 40.0);
        let w0 = 2.0 * PI * fc / fs;
        let cos_w = w0.cos();
        let sin_w = w0.sin();
        let alpha = sin_w / (2.0 * q);
        let a0 = 1.0 + alpha / a;
        Self {
            b0: (1.0 + alpha * a) / a0,
            b1: (-2.0 * cos_w) / a0,
            b2: (1.0 - alpha * a) / a0,
            a1: (-2.0 * cos_w) / a0,
            a2: (1.0 - alpha / a) / a0,
            z1: 0.0,
            z2: 0.0,
        }
    }

    #[inline]
    fn process(&mut self, x: f64) -> f64 {
        let y = self.b0 * x + self.z1;
        self.z1 = self.b1 * x - self.a1 * y + self.z2;
        self.z2 = self.b2 * x - self.a2 * y;
        y
    }
}

#[derive(Clone, Copy)]
struct GoertzelProbe64 {
    coeff: f64,
    s1: f64,
    s2: f64,
}

impl GoertzelProbe64 {
    fn new(fs: f64, target_hz: f64) -> Self {
        let w = 2.0 * PI * target_hz / fs;
        Self {
            coeff: 2.0 * w.cos(),
            s1: 0.0,
            s2: 0.0,
        }
    }

    #[inline]
    fn push(&mut self, x: f64) {
        let s0 = x + self.coeff * self.s1 - self.s2;
        self.s2 = self.s1;
        self.s1 = s0;
    }

    fn power_and_reset(&mut self) -> f64 {
        let p = self.s1 * self.s1 + self.s2 * self.s2 - self.coeff * self.s1 * self.s2;
        self.s1 = 0.0;
        self.s2 = 0.0;
        p.max(0.0)
    }
}

struct AdaptiveHumCanceller {
    probe_50: GoertzelProbe64,
    probe_60: GoertzelProbe64,
    probe_ref: GoertzelProbe64,
    probe_count: usize,
    bank_50: [Biquad64; 3],
    bank_60: [Biquad64; 3],
    active_hz: u8,
    wet_mix: f64,
}

impl AdaptiveHumCanceller {
    fn new(fs: f64) -> Self {
        Self {
            probe_50: GoertzelProbe64::new(fs, 50.0),
            probe_60: GoertzelProbe64::new(fs, 60.0),
            probe_ref: GoertzelProbe64::new(fs, 75.0),
            probe_count: 0,
            bank_50: [
                Biquad64::notch(fs, 50.0, 20.0),
                Biquad64::notch(fs, 100.0, 22.0),
                Biquad64::notch(fs, 150.0, 24.0),
            ],
            bank_60: [
                Biquad64::notch(fs, 60.0, 20.0),
                Biquad64::notch(fs, 120.0, 22.0),
                Biquad64::notch(fs, 180.0, 24.0),
            ],
            active_hz: 0,
            wet_mix: 0.0,
        }
    }

    #[inline]
    fn observe_raw(&mut self, x: f64) {
        self.probe_50.push(x);
        self.probe_60.push(x);
        self.probe_ref.push(x);
        self.probe_count += 1;

        if self.probe_count >= HUM_PROBE_WINDOW {
            self.probe_count = 0;
            let p50 = self.probe_50.power_and_reset();
            let p60 = self.probe_60.power_and_reset();
            let pref = self.probe_ref.power_and_reset().max(1e-9);

            if p50 > p60 * 1.6 && p50 > pref * 6.0 {
                self.active_hz = 50;
            } else if p60 > p50 * 1.6 && p60 > pref * 6.0 {
                self.active_hz = 60;
            } else if p50 < pref * 3.0 && p60 < pref * 3.0 {
                self.active_hz = 0;
            }
        }
    }

    #[inline]
    fn filter_sample(&mut self, x: f64) -> f64 {
        let mut y50 = x;
        for f in &mut self.bank_50 {
            y50 = f.process(y50);
        }
        let mut y60 = x;
        for f in &mut self.bank_60 {
            y60 = f.process(y60);
        }

        let target = if self.active_hz != 0 { 1.0 } else { 0.0 };
        self.wet_mix += (target - self.wet_mix) * 0.002;

        let notched = match self.active_hz {
            50 => y50,
            60 => y60,
            _ => x,
        };
        x + (notched - x) * self.wet_mix
    }
}

struct ImpulseDeclicker {
    env: f32,
    prev: f32,
}

impl ImpulseDeclicker {
    fn new() -> Self {
        Self {
            env: 0.0,
            prev: 0.0,
        }
    }

    #[inline]
    fn process(&mut self, x: f32) -> f32 {
        let abs_x = x.abs();
        let alpha = if abs_x > self.env { 0.02 } else { 0.0012 };
        self.env += (abs_x - self.env) * alpha;

        let delta = (x - self.prev).abs();
        let out = if self.env < 0.035 && delta > 0.16 {
            let ceiling = (self.env * 4.0).max(0.045);
            let excess = abs_x - ceiling;
            if excess > 0.0 {
                x.signum() * (ceiling + excess * 0.20)
            } else {
                x
            }
        } else {
            x
        };
        self.prev = out;
        out
    }
}

#[inline]
fn soft_limit(x: f32) -> f32 {
    let ax = x.abs();
    if ax <= 0.88 {
        x
    } else {
        let over = ax - 0.88;
        x.signum() * (0.88 + 0.10 * (over / (over + 0.10)))
    }
}

pub struct VoiceEnhancer {
    hpf: Biquad64,
    hum: AdaptiveHumCanceller,
    declicker: ImpulseDeclicker,
    presence: Biquad64,
    rnnoise: Box<DenoiseState<'static>>,
    lookahead: [f32; LOOKAHEAD_SAMPLES],
    la_pos: usize,
    thermal: ThermalTier,
    far_end_rms: f32,
    input_gain: f32,
    noise_floor: f32,
    speech_gain: f32,
    comp_env: f32,
    duck_gain: f32,
    vad_smooth: f32,
    last_vad: f32,
    speech_active_20ms: bool,
    gate_gain: f32,
    hold_frames: u8,
}

impl Default for VoiceEnhancer {
    fn default() -> Self {
        Self::new()
    }
}

impl VoiceEnhancer {
    pub fn new() -> Self {
        let fs = SAMPLE_RATE_HZ as f64;
        Self {
            hpf: Biquad64::highpass(fs, 80.0, FRAC_1_SQRT_2),
            hum: AdaptiveHumCanceller::new(fs),
            declicker: ImpulseDeclicker::new(),
            presence: Biquad64::peaking(fs, 3_000.0, 1.1, 1.8),
            rnnoise: DenoiseState::new(),
            lookahead: [0.0; LOOKAHEAD_SAMPLES],
            la_pos: 0,
            thermal: ThermalTier::Nominal,
            far_end_rms: 0.0,
            input_gain: 2.2,
            noise_floor: 0.0006,
            speech_gain: 1.5,
            comp_env: 0.0,
            duck_gain: 1.0,
            vad_smooth: 0.0,
            last_vad: 0.0,
            speech_active_20ms: false,
            gate_gain: 0.0,
            hold_frames: 0,
        }
    }

    pub fn set_thermal_tier(&mut self, tier: ThermalTier) {
        self.thermal = tier;
    }

    pub fn feed_render_20ms(&mut self, playback_20ms: &[f32; FRAME_20MS_SAMPLES]) {
        let sum_sq: f32 = playback_20ms.iter().map(|&s| s * s).sum();
        let rms = (sum_sq / FRAME_20MS_SAMPLES as f32).sqrt();
        self.feed_far_end_rms(rms);
    }

    pub fn feed_far_end_rms(&mut self, rms: f32) {
        let clamped = rms.clamp(0.0, 1.0);
        if clamped > self.far_end_rms {
            self.far_end_rms = clamped;
        }
    }

    pub fn last_vad_prob(&self) -> f32 {
        self.last_vad
    }

    pub fn is_speech_active(&self) -> bool {
        self.speech_active_20ms
    }

    pub fn process_20ms(&mut self, input: &[f32; FRAME_20MS_SAMPLES]) -> [f32; FRAME_20MS_SAMPLES] {
        let mut output = [0.0f32; FRAME_20MS_SAMPLES];
        let mut chunk_a = [0.0f32; FRAME_10MS_SAMPLES];
        let mut chunk_b = [0.0f32; FRAME_10MS_SAMPLES];

        let active_a = self.process_10ms(&input[..FRAME_10MS_SAMPLES], &mut chunk_a);
        let active_b = self.process_10ms(&input[FRAME_10MS_SAMPLES..], &mut chunk_b);
        self.speech_active_20ms = active_a || active_b;

        output[..FRAME_10MS_SAMPLES].copy_from_slice(&chunk_a);
        output[FRAME_10MS_SAMPLES..].copy_from_slice(&chunk_b);
        output
    }

    fn process_10ms(&mut self, raw: &[f32], out: &mut [f32; FRAME_10MS_SAMPLES]) -> bool {
        self.far_end_rms *= 0.92;

        let mut pre = [0.0f32; FRAME_10MS_SAMPLES];
        let mut pre_sq = 0.0f32;
        for (i, &sample) in raw.iter().take(FRAME_10MS_SAMPLES).enumerate() {
            let s = if sample.is_finite() {
                (sample as f64).clamp(-1.0, 1.0)
            } else {
                0.0
            };
            self.hum.observe_raw(s);
            let hp = self.hpf.process(s);
            let dehum = (self.hum.filter_sample(hp) as f32).clamp(-1.0, 1.0);
            let clean = self.declicker.process(dehum).clamp(-1.0, 1.0);
            pre[i] = clean;
            pre_sq += clean * clean;
        }
        let pre_rms = (pre_sq / FRAME_10MS_SAMPLES as f32).sqrt();
        if pre_rms > 0.14 {
            let safe_gain = (0.14 / pre_rms).clamp(1.0, 4.8);
            self.input_gain = self.input_gain.min(safe_gain);
        }

        let mut stage_out = [0.0f32; FRAME_10MS_SAMPLES];
        let used_gain = self.input_gain;
        let vad = if self.thermal != ThermalTier::CriticalThermal {
            let scale = 32_768.0 * used_gain;
            let inv_scale = 1.0 / scale;
            let mut nn_in = [0.0f32; FRAME_10MS_SAMPLES];
            let mut nn_out = [0.0f32; FRAME_10MS_SAMPLES];
            for (dst, &src) in nn_in.iter_mut().zip(pre.iter()) {
                *dst = (src * scale).clamp(-32_767.0, 32_767.0);
            }
            let prob = self.rnnoise.process_frame(&mut nn_out, &nn_in);
            let dry_mix = if prob > 0.78 && pre_rms > (self.noise_floor * 5.0).max(0.008) {
                0.10
            } else {
                0.0
            };
            let wet_mix = 1.0 - dry_mix;
            for i in 0..FRAME_10MS_SAMPLES {
                let denoised = (nn_out[i] * inv_scale).clamp(-1.0, 1.0);
                stage_out[i] = denoised * wet_mix + pre[i] * dry_mix;
            }
            prob
        } else {
            stage_out.copy_from_slice(&pre);
            let energy: f32 =
                stage_out.iter().map(|&v| v * v).sum::<f32>() / FRAME_10MS_SAMPLES as f32;
            (energy.sqrt() * 28.0).clamp(0.0, 1.0)
        };

        let frame_rms =
            (stage_out.iter().map(|&v| v * v).sum::<f32>() / FRAME_10MS_SAMPLES as f32).sqrt();

        if vad < 0.45 {
            let alpha = if frame_rms < self.noise_floor {
                0.14
            } else {
                0.05
            };
            self.noise_floor =
                (self.noise_floor * (1.0 - alpha) + frame_rms * alpha).clamp(0.0002, 0.05);
        }

        if vad > 0.50 && pre_rms > 0.001 {
            let target_in = (0.08 / pre_rms).clamp(1.0, 4.8);
            self.input_gain = self.input_gain * 0.95 + target_in * 0.05;
        }

        if vad > 0.48 && frame_rms > 0.0015 {
            let desired = (0.14 / frame_rms).clamp(0.9, 3.8);
            self.speech_gain = self.speech_gain * 0.92 + desired * 0.08;
        }

        self.last_vad = vad;
        self.vad_smooth = if vad > self.vad_smooth {
            self.vad_smooth * 0.40 + vad * 0.60
        } else {
            self.vad_smooth * 0.60 + vad * 0.40
        };

        let far_end_active = self.far_end_rms > 0.045;
        let open_vad = if far_end_active { 0.54 } else { 0.42 };
        let keep_vad = if far_end_active { 0.34 } else { 0.24 };
        let snr_open = (self.noise_floor * 2.5).max(0.0012);
        let snr_strong = (self.noise_floor * 4.0).max(0.0030);
        let snr_keep = (self.noise_floor * 1.6).max(0.0007);

        let triggered = (self.vad_smooth >= open_vad && frame_rms >= snr_open)
            || (!far_end_active && self.vad_smooth >= 0.24 && frame_rms >= snr_strong);
        let sustained = self.hold_frames > 0
            && ((self.vad_smooth >= keep_vad && frame_rms >= snr_keep) || self.vad_smooth >= 0.52);

        if triggered || sustained {
            self.hold_frames = 18;
        } else if self.hold_frames > 0 {
            self.hold_frames -= 1;
        }

        let target_gate = if self.hold_frames > 0 { 1.0 } else { 0.0 };
        let target_duck = if far_end_active && self.vad_smooth < 0.62 {
            0.22
        } else {
            1.0
        };

        for (i, &fresh) in stage_out.iter().enumerate() {
            let delayed = self.lookahead[self.la_pos];
            self.lookahead[self.la_pos] = fresh;
            self.la_pos += 1;
            if self.la_pos >= LOOKAHEAD_SAMPLES {
                self.la_pos = 0;
            }

            let g_coeff = if target_gate > self.gate_gain {
                0.04
            } else {
                0.0012
            };
            self.gate_gain += (target_gate - self.gate_gain) * g_coeff;
            if self.gate_gain < 1e-4 && target_gate == 0.0 {
                self.gate_gain = 0.0;
            }

            let d_coeff = if target_duck < self.duck_gain {
                0.012
            } else {
                0.004
            };
            self.duck_gain += (target_duck - self.duck_gain) * d_coeff;

            let shaped = self.presence.process(delayed as f64) as f32;
            let levelled = shaped * self.speech_gain;
            let abs_l = levelled.abs();
            let c_coeff = if abs_l > self.comp_env { 0.01 } else { 0.0006 };
            self.comp_env += (abs_l - self.comp_env) * c_coeff;
            let comp_gain = if self.comp_env > 0.22 {
                (0.22 + (self.comp_env - 0.22) * 0.50) / self.comp_env
            } else {
                1.0
            };

            out[i] = soft_limit(levelled * comp_gain * self.gate_gain * self.duck_gain);
        }

        self.hold_frames > 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThermalTier {
    Nominal,
    WarmOrLowBattery,
    CriticalThermal,
}

impl ThermalTier {
    pub fn from_telemetry(headroom_ratio: f32, battery_pct: u8) -> Self {
        if headroom_ratio >= 0.90 {
            Self::CriticalThermal
        } else if headroom_ratio >= 0.72 || battery_pct < 20 {
            Self::WarmOrLowBattery
        } else {
            Self::Nominal
        }
    }

    pub fn max_fps(self) -> u8 {
        match self {
            Self::Nominal => 24,
            Self::WarmOrLowBattery => 24,
            Self::CriticalThermal => 15,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AudioCodecProfile {
    pub bitrate_bps: u32,
    pub frames_per_packet: u8,
    pub frame_ms: u8,
    pub inband_fec: bool,
    pub dtx: bool,
    pub red_frames: u8,
    pub label: &'static str,
}

impl AudioCodecProfile {
    pub fn select(available_kbps: u32, loss_bps: u16) -> Self {
        if available_kbps < 40 {
            Self {
                bitrate_bps: 6_000,
                frames_per_packet: 4,
                frame_ms: 80,
                inband_fec: true,
                dtx: true,
                red_frames: if loss_bps >= 500 { 1 } else { 0 },
                label: "2G GPRS",
            }
        } else if available_kbps < 95 {
            Self {
                bitrate_bps: 9_500,
                frames_per_packet: 3,
                frame_ms: 60,
                inband_fec: true,
                dtx: true,
                red_frames: if loss_bps >= 500 {
                    3
                } else if loss_bps >= 150 {
                    2
                } else {
                    0
                },
                label: "2G EDGE",
            }
        } else if available_kbps < 180 {
            Self {
                bitrate_bps: 14_000,
                frames_per_packet: 2,
                frame_ms: 40,
                inband_fec: true,
                dtx: true,
                red_frames: if loss_bps >= 500 {
                    2
                } else if loss_bps >= 200 {
                    1
                } else {
                    0
                },
                label: "Weak 3G",
            }
        } else if available_kbps < 420 {
            Self {
                bitrate_bps: 20_000,
                frames_per_packet: 2,
                frame_ms: 40,
                inband_fec: true,
                dtx: true,
                red_frames: if loss_bps >= 400 { 1 } else { 0 },
                label: "3G",
            }
        } else {
            Self {
                bitrate_bps: 32_000,
                frames_per_packet: 1,
                frame_ms: 20,
                inband_fec: true,
                dtx: false,
                red_frames: if loss_bps >= 500 { 1 } else { 0 },
                label: "HD",
            }
        }
    }
}

#[derive(Clone)]
pub struct YuvI420Frame {
    pub width: usize,
    pub height: usize,
    pub y: Vec<u8>,
    pub u: Vec<u8>,
    pub v: Vec<u8>,
}

impl YuvI420Frame {
    pub fn validate(&self) -> Result<(), DspError> {
        if self.width < 2
            || self.height < 2
            || !self.width.is_multiple_of(2)
            || !self.height.is_multiple_of(2)
        {
            return Err(DspError::InvalidYuvDimensions);
        }
        let y_len = self.width * self.height;
        let uv_len = y_len / 4;
        if self.y.len() != y_len || self.u.len() != uv_len || self.v.len() != uv_len {
            return Err(DspError::InvalidYuvDimensions);
        }
        Ok(())
    }
}

pub struct LocalCameraEnhancer {
    prev_y: Vec<u8>,
    sharp_buf: Vec<u8>,
    prev_dims: (usize, usize),
    smoothed_gamma: f32,
    smoothed_black: f32,
    smoothed_u_bias: f32,
    smoothed_v_bias: f32,
    y_lut: [u8; 256],
    u_lut: [u8; 256],
    v_lut: [u8; 256],
}

impl Default for LocalCameraEnhancer {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalCameraEnhancer {
    pub fn new() -> Self {
        let mut y_lut = [0u8; 256];
        let mut u_lut = [0u8; 256];
        let mut v_lut = [0u8; 256];
        for i in 0..256 {
            y_lut[i] = i as u8;
            u_lut[i] = i as u8;
            v_lut[i] = i as u8;
        }
        Self {
            prev_y: Vec::new(),
            sharp_buf: Vec::new(),
            prev_dims: (0, 0),
            smoothed_gamma: 1.0,
            smoothed_black: 16.0,
            smoothed_u_bias: 0.0,
            smoothed_v_bias: 0.0,
            y_lut,
            u_lut,
            v_lut,
        }
    }

    pub fn process_in_place(
        &mut self,
        frame: &mut YuvI420Frame,
        _sensor_iso: u32,
        thermal: ThermalTier,
    ) -> Result<(), DspError> {
        frame.validate()?;

        let mut hist = [0u32; 16];
        let mut y_sum: u64 = 0;
        let mut y_count: u32 = 0;
        for &px in frame.y.iter().step_by(8) {
            hist[(px >> 4) as usize] += 1;
            y_sum += px as u64;
            y_count += 1;
        }
        let mean_y = (y_sum as f32 / y_count.max(1) as f32).max(20.0);

        let p05_target = (y_count / 20).max(1);
        let mut acc = 0u32;
        let mut p05_bin = 1usize;
        for (bin, &cnt) in hist.iter().enumerate() {
            acc += cnt;
            if acc >= p05_target {
                p05_bin = bin;
                break;
            }
        }
        let detected_black = (p05_bin as f32 * 16.0).clamp(16.0, 38.0);
        let target_black = if mean_y > 60.0 {
            16.0 + (detected_black - 16.0) * 0.45
        } else {
            16.0
        };
        self.smoothed_black = self.smoothed_black * 0.92 + target_black * 0.08;

        let target_gamma = if mean_y < 116.0 {
            (mean_y / 116.0).powf(0.55).clamp(0.70, 1.0)
        } else {
            (mean_y / 116.0).powf(0.25).clamp(1.0, 1.12)
        };
        self.smoothed_gamma = self.smoothed_gamma * 0.92 + target_gamma * 0.08;

        let inv_span = 1.0 / (235.0 - self.smoothed_black).max(160.0);
        for i in 0..256 {
            let norm = ((i as f32 - self.smoothed_black) * inv_span).clamp(0.0, 1.0);
            let gamma_lifted = norm.powf(self.smoothed_gamma);
            let s_curve = (gamma_lifted
                + 0.22 * gamma_lifted * (1.0 - gamma_lifted) * (gamma_lifted - 0.5))
                .clamp(0.0, 1.0);
            let mapped = 16.0 + s_curve * 219.0;
            let final_y = if i > 200 {
                let t = ((i - 200) as f32 / 35.0).clamp(0.0, 1.0);
                mapped * (1.0 - t) + (i as f32) * t
            } else {
                mapped
            };
            self.y_lut[i] = final_y.clamp(16.0, 235.0) as u8;
        }

        let mut u_sum: i64 = 0;
        let mut v_sum: i64 = 0;
        let mut uv_count: i64 = 0;
        for (&u, &v) in frame.u.iter().zip(frame.v.iter()).step_by(4) {
            u_sum += u as i64;
            v_sum += v as i64;
            uv_count += 1;
        }
        let mean_u = u_sum as f32 / uv_count.max(1) as f32;
        let mean_v = v_sum as f32 / uv_count.max(1) as f32;
        let target_u_bias = ((128.0 - mean_u) * 0.45).clamp(-10.0, 10.0);
        let target_v_bias = ((128.0 - mean_v) * 0.45).clamp(-10.0, 10.0);
        self.smoothed_u_bias = self.smoothed_u_bias * 0.94 + target_u_bias * 0.06;
        self.smoothed_v_bias = self.smoothed_v_bias * 0.94 + target_v_bias * 0.06;

        let vibrancy = 1.06f32;
        for i in 0..256 {
            let shifted_u = (i as f32 + self.smoothed_u_bias - 128.0) * vibrancy + 128.0;
            let shifted_v = (i as f32 + self.smoothed_v_bias - 128.0) * vibrancy + 128.0;
            self.u_lut[i] = shifted_u.clamp(16.0, 240.0) as u8;
            self.v_lut[i] = shifted_v.clamp(16.0, 240.0) as u8;
        }

        for u in &mut frame.u {
            *u = self.u_lut[*u as usize];
        }
        for v in &mut frame.v {
            *v = self.v_lut[*v as usize];
        }

        let dims = (frame.width, frame.height);
        let low_light = mean_y < 78.0;
        let run_temporal = thermal != ThermalTier::CriticalThermal
            && low_light
            && self.prev_dims == dims
            && self.prev_y.len() == frame.y.len();

        if run_temporal {
            for (curr, prev) in frame.y.iter_mut().zip(self.prev_y.iter_mut()) {
                let lifted = self.y_lut[*curr as usize];
                let diff = (lifted as i32 - *prev as i32).abs();
                let out = if diff <= 6 {
                    ((lifted as u16 + *prev as u16 + 1) >> 1) as u8
                } else {
                    lifted
                };
                *curr = out;
                *prev = out;
            }
        } else {
            for px in &mut frame.y {
                *px = self.y_lut[*px as usize];
            }
            if low_light {
                self.prev_dims = dims;
                self.prev_y.clear();
                self.prev_y.extend_from_slice(&frame.y);
            } else {
                self.prev_y.clear();
            }
        }

        if thermal == ThermalTier::Nominal && frame.width >= 4 && frame.height >= 4 {
            let w = frame.width;
            let h = frame.height;
            self.sharp_buf.resize(frame.y.len(), 0);
            self.sharp_buf.copy_from_slice(&frame.y);
            for row in 1..(h - 1) {
                let row_off = row * w;
                for col in 1..(w - 1) {
                    let idx = row_off + col;
                    let c = self.sharp_buf[idx] as i32;
                    let avg = (self.sharp_buf[idx - 1] as i32
                        + self.sharp_buf[idx + 1] as i32
                        + self.sharp_buf[idx - w] as i32
                        + self.sharp_buf[idx + w] as i32)
                        >> 2;
                    let detail = (c - avg).clamp(-16, 16);
                    if detail.abs() >= 4 {
                        frame.y[idx] = (c + (detail >> 2)).clamp(16, 235) as u8;
                    }
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rms(samples: &[f32]) -> f32 {
        let sum: f32 = samples.iter().map(|&s| s * s).sum();
        (sum / samples.len().max(1) as f32).sqrt()
    }

    #[test]
    fn hybrid_engine_suppresses_broadband_and_mains_hum_to_clean_silence() {
        let mut enhancer = VoiceEnhancer::new();
        let mut seed: u32 = 0x1234_5678;
        let mut in_rms_tail = 0.0f32;
        let mut out_rms_tail = 0.0f32;
        let mut sample_idx = 0usize;

        for frame_idx in 0..55 {
            let mut frame = [0.0f32; FRAME_20MS_SAMPLES];
            for slot in &mut frame {
                seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                let white = ((seed >> 8) as f32 / 8_388_608.0) - 1.0;
                let t = sample_idx as f64 / SAMPLE_RATE_HZ as f64;
                let hum = (0.08 * (2.0 * PI * 50.0 * t).sin() + 0.04 * (2.0 * PI * 100.0 * t).sin())
                    as f32;
                *slot = (white * 0.08 + hum).clamp(-1.0, 1.0);
                sample_idx += 1;
            }
            let cleaned = enhancer.process_20ms(&frame);
            assert!(cleaned.iter().all(|v| v.is_finite() && v.abs() <= 1.0));
            if frame_idx >= 45 {
                in_rms_tail += rms(&frame);
                out_rms_tail += rms(&cleaned);
            }
        }

        assert!(
            out_rms_tail < in_rms_tail * 0.05,
            "out={out_rms_tail:.6} in={in_rms_tail:.6} vad={:.3}",
            enhancer.last_vad_prob()
        );
        assert!(!enhancer.is_speech_active());
    }

    #[test]
    fn quiet_laptop_mic_speech_passes_cleanly_and_activates_indicator() {
        let mut enhancer = VoiceEnhancer::new();
        let mut sample_idx = 0usize;
        let mut speech_rms_tail = 0.0f32;
        let mut active_count = 0usize;

        for frame_idx in 0..35 {
            let mut frame = [0.0f32; FRAME_20MS_SAMPLES];
            for slot in &mut frame {
                let t = sample_idx as f64 / SAMPLE_RATE_HZ as f64;
                let voice = 0.008 * (2.0 * PI * 185.0 * t).sin()
                    + 0.006 * (2.0 * PI * 370.0 * t).sin()
                    + 0.004 * (2.0 * PI * 555.0 * t).sin()
                    + 0.003 * (2.0 * PI * 925.0 * t).sin();
                *slot = voice as f32;
                sample_idx += 1;
            }
            let cleaned = enhancer.process_20ms(&frame);
            assert!(cleaned.iter().all(|v| v.is_finite() && v.abs() <= 1.0));
            if frame_idx >= 15 {
                speech_rms_tail += rms(&cleaned);
                if enhancer.is_speech_active() {
                    active_count += 1;
                }
            }
        }

        assert!(active_count >= 15);
        assert!(speech_rms_tail / 20.0 > 0.015);
    }

    #[test]
    fn critical_thermal_fallback_detects_normal_voice_and_stays_bounded() {
        let mut enhancer = VoiceEnhancer::new();
        enhancer.set_thermal_tier(ThermalTier::CriticalThermal);
        let mut frame = [0.0f32; FRAME_20MS_SAMPLES];
        for (i, slot) in frame.iter_mut().enumerate() {
            let t = i as f64 / SAMPLE_RATE_HZ as f64;
            *slot = (0.025 * (2.0 * PI * 220.0 * t).sin()) as f32;
        }
        let cleaned = enhancer.process_20ms(&frame);
        assert!(cleaned.iter().all(|v| v.is_finite() && v.abs() <= 1.0));
        assert!(enhancer.is_speech_active());
    }

    #[test]
    fn video_enhancer_lifts_low_light_and_neutralizes_color_cast() {
        let mut enhancer = LocalCameraEnhancer::new();
        let w = 64usize;
        let h = 36usize;
        let mut frame = YuvI420Frame {
            width: w,
            height: h,
            y: vec![56u8; w * h],
            u: vec![112u8; (w * h) / 4],
            v: vec![146u8; (w * h) / 4],
        };
        for _ in 0..25 {
            frame.y.fill(56);
            frame.u.fill(112);
            frame.v.fill(146);
            enhancer
                .process_in_place(&mut frame, 100, ThermalTier::Nominal)
                .unwrap();
        }
        assert!(frame.y[0] > 70);
        assert!(frame.u[0] > 112);
        assert!(frame.v[0] < 146);
        assert!(frame.y.iter().all(|&p| (16..=235).contains(&p)));
        assert!(frame.u.iter().all(|&p| (16..=240).contains(&p)));
        assert!(frame.v.iter().all(|&p| (16..=240).contains(&p)));
    }
}
