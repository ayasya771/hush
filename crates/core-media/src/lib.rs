use core_dsp::{
    AudioCodecProfile, FRAME_20MS_SAMPLES, LocalCameraEnhancer, SAMPLE_RATE_HZ, ThermalTier,
    VoiceEnhancer, YuvI420Frame,
};
use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use cpal::{SampleFormat, Stream, StreamConfig};
use ringbuf::HeapRb;
use ringbuf::traits::{Consumer, Observer, Producer, Split};
use rusty_h264::{Decoder as H264Decoder, Encoder as H264Encoder, EncoderConfig, Preset, YuvFrame};
use rusty_opus::{Application, OpusDecoder, OpusEncoder, SignalType};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use thiserror::Error;
use xcap::{Monitor, Window};

pub const VOICE_FRAME_SAMPLES: usize = FRAME_20MS_SAMPLES;
pub const MAX_UDP_CHUNK_PAYLOAD: usize = 1_320;
pub const VIDEO_CHUNK_HEADER_LEN: usize = 8;
pub const VOICE_BUNDLE_TIER: u8 = 10;

#[derive(Debug, Error)]
pub enum MediaError {
    #[error("opus codec error")]
    OpusFailure,
    #[error("h264 codec error")]
    H264Failure,
    #[error("invalid video chunk")]
    InvalidVideoChunk,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScreenSourceKind {
    Monitor,
    Window,
}

#[derive(Debug, Clone)]
pub struct ScreenSourceInfo {
    pub id: u32,
    pub kind: ScreenSourceKind,
    pub label: String,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureTarget {
    Monitor(u32),
    Window(u32),
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut out: String = s.chars().take(max_chars).collect();
    if s.chars().count() > max_chars {
        out.push_str("...");
    }
    out
}

pub fn list_screen_sources() -> Vec<ScreenSourceInfo> {
    let mut sources = Vec::new();

    if let Ok(mut monitors) = Monitor::all() {
        monitors.sort_by_key(|m| !m.is_primary().unwrap_or(false));
        for (idx, m) in monitors.into_iter().enumerate() {
            let Ok(id) = m.id() else { continue };
            let w = m.width().unwrap_or(0);
            let h = m.height().unwrap_or(0);
            let primary = m.is_primary().unwrap_or(false);
            let label = format!("Screen {}", idx + 1);
            let detail = if primary {
                format!("{w}x{h} · Primary")
            } else {
                format!("{w}x{h}")
            };
            sources.push(ScreenSourceInfo {
                id,
                kind: ScreenSourceKind::Monitor,
                label,
                detail,
            });
        }
    }

    if let Ok(windows) = Window::all() {
        let mut seen_ids = HashSet::new();
        for w in windows {
            if w.is_minimized().unwrap_or(false) {
                continue;
            }
            let Ok(id) = w.id() else { continue };
            if !seen_ids.insert(id) {
                continue;
            }
            let width = w.width().unwrap_or(0);
            let height = w.height().unwrap_or(0);
            if width < 120 || height < 80 {
                continue;
            }
            let title = w.title().unwrap_or_default().trim().to_string();
            if title.is_empty()
                || title == "Call"
                || title == "Program Manager"
                || title == "Default IME"
                || title == "MSCTFIME UI"
                || title == "Windows Input Experience"
            {
                continue;
            }
            let app = w.app_name().unwrap_or_default().trim().to_string();
            let detail = if app.is_empty() || app.eq_ignore_ascii_case(&title) {
                format!("{width}x{height}")
            } else {
                format!("{} · {width}x{height}", truncate_chars(&app, 24))
            };
            sources.push(ScreenSourceInfo {
                id,
                kind: ScreenSourceKind::Window,
                label: truncate_chars(&title, 44),
                detail,
            });
        }
    }

    sources
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VideoProfile {
    pub tier: u8,
    pub width: usize,
    pub height: usize,
    pub fps: u8,
    pub bitrate_bps: u32,
    pub fast_preset: bool,
}

impl VideoProfile {
    pub fn high_1to1() -> Self {
        Self {
            tier: 3,
            width: 640,
            height: 360,
            fps: 30,
            bitrate_bps: 680_000,
            fast_preset: true,
        }
    }

    pub fn medium_group() -> Self {
        Self {
            tier: 2,
            width: 480,
            height: 272,
            fps: 20,
            bitrate_bps: 380_000,
            fast_preset: true,
        }
    }

    pub fn low_restricted() -> Self {
        Self {
            tier: 1,
            width: 320,
            height: 176,
            fps: 15,
            bitrate_bps: 150_000,
            fast_preset: true,
        }
    }

    pub fn screen_high() -> Self {
        Self {
            tier: 5,
            width: 1280,
            height: 720,
            fps: 12,
            bitrate_bps: 2_400_000,
            fast_preset: false,
        }
    }

    pub fn screen_compact() -> Self {
        Self {
            tier: 4,
            width: 960,
            height: 544,
            fps: 10,
            bitrate_bps: 1_400_000,
            fast_preset: false,
        }
    }

    pub fn select(participant_count: usize, available_kbps: u32, ema_encode_ms: f32) -> Self {
        if available_kbps < 200 || ema_encode_ms > 42.0 || participant_count >= 6 {
            Self::low_restricted()
        } else if participant_count >= 3 || available_kbps < 480 || ema_encode_ms > 28.0 {
            Self::medium_group()
        } else {
            Self::high_1to1()
        }
    }

    pub fn select_with_hysteresis(
        current: Self,
        participant_count: usize,
        available_kbps: u32,
        ema_encode_ms: f32,
    ) -> Self {
        match current.tier {
            1 => {
                if participant_count < 6 && available_kbps >= 260 && ema_encode_ms < 22.0 {
                    if participant_count < 3 && available_kbps >= 560 && ema_encode_ms < 16.0 {
                        Self::high_1to1()
                    } else {
                        Self::medium_group()
                    }
                } else {
                    Self::low_restricted()
                }
            }
            2 => {
                if available_kbps < 200 || ema_encode_ms > 42.0 || participant_count >= 6 {
                    Self::low_restricted()
                } else if participant_count < 3 && available_kbps >= 560 && ema_encode_ms < 18.0 {
                    Self::high_1to1()
                } else {
                    Self::medium_group()
                }
            }
            _ => {
                if available_kbps < 200 || ema_encode_ms > 42.0 || participant_count >= 6 {
                    Self::low_restricted()
                } else if participant_count >= 3 || available_kbps < 450 || ema_encode_ms > 30.0 {
                    Self::medium_group()
                } else {
                    Self::high_1to1()
                }
            }
        }
    }

    pub fn select_screen(
        participant_count: usize,
        available_kbps: u32,
        ema_encode_ms: f32,
    ) -> Self {
        if participant_count >= 5 || available_kbps < 900 || ema_encode_ms > 55.0 {
            Self::screen_compact()
        } else {
            Self::screen_high()
        }
    }
}

pub struct DecodedRgbaFrame {
    pub width: usize,
    pub height: usize,
    pub rgba: Vec<u8>,
}

pub struct EncodedVideoPacket {
    pub tier: u8,
    pub chunks: Vec<Vec<u8>>,
}

pub struct OpusVoiceEncoder {
    enc: OpusEncoder,
    dsp: VoiceEnhancer,
}

impl OpusVoiceEncoder {
    pub fn new(bitrate_bps: i32) -> Result<Self, MediaError> {
        let mut enc = OpusEncoder::new(SAMPLE_RATE_HZ as i32, 1, Application::Voip)
            .map_err(|_| MediaError::OpusFailure)?;
        enc.bitrate_bps = bitrate_bps;
        enc.use_inband_fec = true;
        enc.use_dtx = false;
        enc.packet_loss_perc = 10;
        enc.signal_type = Some(SignalType::Voice);
        Ok(Self {
            enc,
            dsp: VoiceEnhancer::new(),
        })
    }

    pub fn set_bitrate(&mut self, bitrate_bps: i32) {
        self.enc.bitrate_bps = bitrate_bps.clamp(6_000, 40_000);
    }

    pub fn apply_profile(&mut self, profile: AudioCodecProfile) {
        self.enc.bitrate_bps = (profile.bitrate_bps as i32).clamp(6_000, 40_000);
        self.enc.use_inband_fec = profile.inband_fec;
        self.enc.packet_loss_perc = if profile.red_frames > 0 { 25 } else { 10 };
    }

    pub fn set_thermal_tier(&mut self, tier: ThermalTier) {
        self.dsp.set_thermal_tier(tier);
    }

    pub fn feed_render_20ms(&mut self, playback_20ms: &[f32; VOICE_FRAME_SAMPLES]) {
        self.dsp.feed_render_20ms(playback_20ms);
    }

    pub fn feed_far_end_rms(&mut self, rms: f32) {
        self.dsp.feed_far_end_rms(rms);
    }

    pub fn last_vad_prob(&self) -> f32 {
        self.dsp.last_vad_prob()
    }

    pub fn process_and_encode(
        &mut self,
        raw_20ms: &[f32; VOICE_FRAME_SAMPLES],
    ) -> Result<(Vec<u8>, f32, bool), MediaError> {
        let clean = self.dsp.process_20ms(raw_20ms);
        let rms = frame_rms_f32(&clean);
        let speaking = self.dsp.is_speech_active();
        let mut packet = [0u8; 512];
        let len = self
            .enc
            .encode(&clean, VOICE_FRAME_SAMPLES, &mut packet)
            .map_err(|_| MediaError::OpusFailure)?;
        Ok((packet[..len].to_vec(), rms, speaking))
    }
}

pub struct OpusMediaEncoder {
    enc: OpusEncoder,
}

impl OpusMediaEncoder {
    pub fn new(bitrate_bps: i32) -> Result<Self, MediaError> {
        let mut enc = OpusEncoder::new(SAMPLE_RATE_HZ as i32, 1, Application::Audio)
            .map_err(|_| MediaError::OpusFailure)?;
        enc.bitrate_bps = bitrate_bps.clamp(24_000, 64_000);
        enc.use_inband_fec = true;
        enc.use_dtx = false;
        enc.packet_loss_perc = 8;
        enc.signal_type = None;
        Ok(Self { enc })
    }

    pub fn encode_20ms(&mut self, pcm: &[f32; VOICE_FRAME_SAMPLES]) -> Result<Vec<u8>, MediaError> {
        let mut packet = [0u8; 640];
        let len = self
            .enc
            .encode(pcm, VOICE_FRAME_SAMPLES, &mut packet)
            .map_err(|_| MediaError::OpusFailure)?;
        Ok(packet[..len].to_vec())
    }
}

pub struct OpusVoiceDecoder {
    dec: OpusDecoder,
    last_pcm: [f32; VOICE_FRAME_SAMPLES],
}

impl OpusVoiceDecoder {
    pub fn new() -> Result<Self, MediaError> {
        let dec =
            OpusDecoder::new(SAMPLE_RATE_HZ as i32, 1).map_err(|_| MediaError::OpusFailure)?;
        Ok(Self {
            dec,
            last_pcm: [0.0f32; VOICE_FRAME_SAMPLES],
        })
    }

    pub fn decode_20ms(&mut self, packet: &[u8]) -> Result<[f32; VOICE_FRAME_SAMPLES], MediaError> {
        let mut out = [0.0f32; VOICE_FRAME_SAMPLES];
        let _ = self
            .dec
            .decode(packet, VOICE_FRAME_SAMPLES, &mut out)
            .map_err(|_| MediaError::OpusFailure)?;
        self.last_pcm = out;
        Ok(out)
    }

    pub fn decode_plc_20ms(&mut self) -> [f32; VOICE_FRAME_SAMPLES] {
        let mut out = [0.0f32; VOICE_FRAME_SAMPLES];
        if self.dec.decode(&[], VOICE_FRAME_SAMPLES, &mut out).is_ok() {
            self.last_pcm = out;
            return out;
        }
        for (i, slot) in out.iter_mut().enumerate() {
            let decay = 0.55 * (1.0 - (i as f32 / VOICE_FRAME_SAMPLES as f32) * 0.5);
            *slot = self.last_pcm[i] * decay;
        }
        self.last_pcm = out;
        out
    }
}

pub struct VoicePacketBundler {
    profile: AudioCodecProfile,
    next_frame_idx: u32,
    pending: Vec<(u32, Vec<u8>)>,
    history: VecDeque<(u32, Vec<u8>)>,
    silent_frames: u32,
    dtx_tick: u32,
}

impl Default for VoicePacketBundler {
    fn default() -> Self {
        Self::new()
    }
}

impl VoicePacketBundler {
    pub fn new() -> Self {
        Self {
            profile: AudioCodecProfile::select(1_000, 0),
            next_frame_idx: 1,
            pending: Vec::with_capacity(3),
            history: VecDeque::with_capacity(6),
            silent_frames: 0,
            dtx_tick: 0,
        }
    }

    pub fn set_profile(&mut self, profile: AudioCodecProfile) {
        self.profile = profile;
    }

    pub fn profile(&self) -> AudioCodecProfile {
        self.profile
    }

    pub fn push_encoded_20ms(&mut self, encoded: Vec<u8>, speaking: bool) -> Option<Vec<u8>> {
        let idx = self.next_frame_idx;
        self.next_frame_idx = self.next_frame_idx.wrapping_add(1);

        if speaking {
            self.silent_frames = 0;
            self.dtx_tick = 0;
        } else {
            self.silent_frames = self.silent_frames.saturating_add(1);
        }

        if self.profile.dtx && !speaking && self.silent_frames > 15 {
            if !self.pending.is_empty() {
                return Some(self.flush_pending());
            }
            self.dtx_tick = self.dtx_tick.wrapping_add(1);
            if self.dtx_tick == 1 || self.dtx_tick >= 30 {
                self.dtx_tick = 1;
                let mut pkt = Vec::with_capacity(5);
                pkt.push(0u8);
                pkt.extend_from_slice(&idx.to_be_bytes());
                return Some(pkt);
            }
            return None;
        }

        if encoded.len() <= u8::MAX as usize {
            self.pending.push((idx, encoded));
        }

        let target = self.profile.frames_per_packet.clamp(1, 5) as usize;
        if self.pending.len() >= target {
            Some(self.flush_pending())
        } else {
            None
        }
    }

    fn flush_pending(&mut self) -> Vec<u8> {
        let primary = std::mem::take(&mut self.pending);
        let base_idx = primary[0].0;
        let primary_count = primary.len().min(5) as u8;

        let mut red_to_send: Vec<&[u8]> = Vec::new();
        let want_red = self.profile.red_frames.min(3) as u32;
        if want_red > 0 {
            for offset in (1..=want_red).rev() {
                let target_idx = base_idx.wrapping_sub(offset);
                if let Some((_, bytes)) = self.history.iter().find(|(i, _)| *i == target_idx)
                    && bytes.len() <= u8::MAX as usize
                {
                    red_to_send.push(bytes.as_slice());
                }
            }
        }
        let red_count = red_to_send.len() as u8;
        let flags = (primary_count & 0x07) | ((red_count & 0x07) << 3);

        let total_payload: usize = red_to_send.iter().map(|b| 1 + b.len()).sum::<usize>()
            + primary.iter().map(|(_, b)| 1 + b.len()).sum::<usize>();
        let mut out = Vec::with_capacity(5 + total_payload);
        out.push(flags);
        out.extend_from_slice(&base_idx.to_be_bytes());

        for r in red_to_send {
            out.push(r.len() as u8);
            out.extend_from_slice(r);
        }
        for (i, p) in primary {
            out.push(p.len() as u8);
            out.extend_from_slice(&p);
            self.history.push_back((i, p));
            while self.history.len() > 8 {
                self.history.pop_front();
            }
        }
        out
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct VoiceRecoveryStats {
    pub primary_frames: u64,
    pub red_recovered_frames: u64,
    pub plc_frames: u64,
    pub dtx_keepalives: u64,
}

pub struct VoicePacketUnpacker {
    next_play_idx: Option<u32>,
    pending: BTreeMap<u32, (Vec<u8>, bool)>,
    pub stats: VoiceRecoveryStats,
}

impl Default for VoicePacketUnpacker {
    fn default() -> Self {
        Self::new()
    }
}

impl VoicePacketUnpacker {
    pub fn new() -> Self {
        Self {
            next_play_idx: None,
            pending: BTreeMap::new(),
            stats: VoiceRecoveryStats::default(),
        }
    }

    pub fn push_packet(&mut self, stream_tier: u8, payload: &[u8]) {
        if stream_tier != VOICE_BUNDLE_TIER {
            let idx = self
                .pending
                .keys()
                .next_back()
                .map(|&k| k.wrapping_add(1))
                .or(self.next_play_idx)
                .unwrap_or(1);
            if self.next_play_idx.is_none() {
                self.next_play_idx = Some(idx);
            }
            self.pending.insert(idx, (payload.to_vec(), false));
            return;
        }
        if payload.len() < 5 {
            return;
        }
        let flags = payload[0];
        let primary_count = (flags & 0x07) as usize;
        let red_count = ((flags >> 3) & 0x07) as usize;
        let base_idx = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);

        if primary_count == 0 {
            self.stats.dtx_keepalives += 1;
            self.next_play_idx = Some(base_idx.wrapping_add(1));
            self.pending.retain(|&k, _| k > base_idx);
            return;
        }

        let mut cursor = 5usize;
        let mut red_frames = Vec::with_capacity(red_count);
        for _ in 0..red_count {
            if cursor >= payload.len() {
                return;
            }
            let len = payload[cursor] as usize;
            cursor += 1;
            if cursor + len > payload.len() {
                return;
            }
            red_frames.push(&payload[cursor..cursor + len]);
            cursor += len;
        }

        let mut primary_frames = Vec::with_capacity(primary_count);
        for _ in 0..primary_count {
            if cursor >= payload.len() {
                return;
            }
            let len = payload[cursor] as usize;
            cursor += 1;
            if cursor + len > payload.len() {
                return;
            }
            primary_frames.push(&payload[cursor..cursor + len]);
            cursor += len;
        }

        let cur_next = match self.next_play_idx {
            Some(n) => {
                if base_idx > n.saturating_add(18) {
                    self.pending.clear();
                    self.next_play_idx = Some(base_idx);
                    base_idx
                } else {
                    n
                }
            }
            None => {
                self.next_play_idx = Some(base_idx);
                base_idx
            }
        };

        for (i, r) in red_frames.into_iter().enumerate() {
            let offset = (red_count - i) as u32;
            let r_idx = base_idx.wrapping_sub(offset);
            if r_idx >= cur_next && !self.pending.contains_key(&r_idx) {
                self.pending.insert(r_idx, (r.to_vec(), true));
            }
        }
        for (i, p) in primary_frames.into_iter().enumerate() {
            let p_idx = base_idx.wrapping_add(i as u32);
            if p_idx >= cur_next {
                self.pending.insert(p_idx, (p.to_vec(), false));
            }
        }
        while self.pending.len() > 18 {
            if let Some(&oldest) = self.pending.keys().next() {
                self.pending.remove(&oldest);
                self.next_play_idx = Some(oldest.wrapping_add(1));
            }
        }
    }

    pub fn drain_playable(
        &mut self,
        dec: &mut OpusVoiceDecoder,
        max_wait_frames: u32,
    ) -> Vec<([f32; VOICE_FRAME_SAMPLES], bool)> {
        let mut out = Vec::new();
        while let Some(next) = self.next_play_idx {
            if let Some((bytes, via_red)) = self.pending.remove(&next) {
                if let Ok(pcm) = dec.decode_20ms(&bytes) {
                    if via_red {
                        self.stats.red_recovered_frames += 1;
                    } else {
                        self.stats.primary_frames += 1;
                    }
                    out.push((pcm, true));
                }
                self.next_play_idx = Some(next.wrapping_add(1));
            } else if let Some(&highest) = self.pending.keys().next_back()
                && highest.saturating_sub(next) > max_wait_frames
            {
                let plc = dec.decode_plc_20ms();
                self.stats.plc_frames += 1;
                out.push((plc, false));
                self.next_play_idx = Some(next.wrapping_add(1));
            } else {
                break;
            }
        }
        out
    }
}

pub fn frame_rms_f32(samples: &[f32]) -> f32 {
    if samples.is_empty() {
        return 0.0;
    }
    let sum_sq: f64 = samples.iter().map(|&s| (s as f64) * (s as f64)).sum();
    (sum_sq / samples.len() as f64).sqrt() as f32
}

struct InputResampler {
    ratio: f64,
    phase: f64,
    prev: f32,
}

impl InputResampler {
    fn new(in_rate: u32, out_rate: u32) -> Self {
        Self {
            ratio: in_rate as f64 / out_rate.max(1) as f64,
            phase: 0.0,
            prev: 0.0,
        }
    }

    fn push_sample(&mut self, sample: f32, tx: &mut ringbuf::HeapProd<f32>) {
        if (self.ratio - 1.0).abs() < 1e-6 {
            let _ = tx.try_push(sample);
            return;
        }
        while self.phase < 1.0 {
            let frac = self.phase as f32;
            let interp = self.prev + (sample - self.prev) * frac;
            let _ = tx.try_push(interp);
            self.phase += self.ratio;
        }
        self.phase -= 1.0;
        self.prev = sample;
    }
}

struct OutputResampler {
    ratio: f64,
    phase: f64,
    curr: f32,
    next: f32,
    primed: bool,
    prime_frames: Arc<AtomicUsize>,
}

impl OutputResampler {
    fn new(in_rate: u32, out_rate: u32, prime_frames: Arc<AtomicUsize>) -> Self {
        Self {
            ratio: in_rate as f64 / out_rate.max(1) as f64,
            phase: 0.0,
            curr: 0.0,
            next: 0.0,
            primed: false,
            prime_frames,
        }
    }

    fn next_sample(&mut self, rx: &mut ringbuf::HeapCons<f32>) -> f32 {
        let prime = self.prime_frames.load(Ordering::Relaxed).clamp(1, 7);
        let max_frames = (prime * 3).clamp(4, 18);
        while rx.occupied_len() > VOICE_FRAME_SAMPLES * max_frames {
            for _ in 0..VOICE_FRAME_SAMPLES {
                let _ = rx.try_pop();
            }
        }
        if !self.primed {
            if rx.occupied_len() < VOICE_FRAME_SAMPLES * prime {
                return 0.0;
            }
            self.primed = true;
            self.curr = rx.try_pop().unwrap_or(0.0);
            self.next = rx.try_pop().unwrap_or(self.curr);
        }

        if (self.ratio - 1.0).abs() < 1e-6 {
            match rx.try_pop() {
                Some(s) => {
                    self.curr = s;
                    return s;
                }
                None => {
                    self.primed = false;
                    self.curr = 0.0;
                    return 0.0;
                }
            }
        }

        let out = self.curr + (self.next - self.curr) * (self.phase as f32);
        self.phase += self.ratio;
        while self.phase >= 1.0 {
            self.phase -= 1.0;
            self.curr = self.next;
            match rx.try_pop() {
                Some(s) => self.next = s,
                None => {
                    self.primed = false;
                    self.curr = 0.0;
                    self.next = 0.0;
                    break;
                }
            }
        }
        out
    }
}

pub struct LockFreeAudioEngine {
    _in_stream: Option<Stream>,
    _out_stream: Option<Stream>,
    mic_rx: Option<ringbuf::HeapCons<f32>>,
    spk_tx: Option<ringbuf::HeapProd<f32>>,
    prime_frames: Arc<AtomicUsize>,
    pub muted: Arc<AtomicBool>,
}

impl LockFreeAudioEngine {
    pub fn start(muted: Arc<AtomicBool>) -> Self {
        let host = cpal::default_host();
        let (mut mic_tx, mic_rx) = HeapRb::<f32>::new(VOICE_FRAME_SAMPLES * 24).split();
        let (spk_tx, mut spk_rx) = HeapRb::<f32>::new(VOICE_FRAME_SAMPLES * 24).split();
        let prime_frames = Arc::new(AtomicUsize::new(1));

        let in_stream = host.default_input_device().and_then(|dev| {
            let cfg = dev.default_input_config().ok()?;
            let in_rate = cfg.sample_rate().0;
            let channels = cfg.channels().max(1) as usize;
            let muted_flag = Arc::clone(&muted);
            let stream_cfg: StreamConfig = cfg.clone().into();
            let mut resampler = InputResampler::new(in_rate, SAMPLE_RATE_HZ);
            match cfg.sample_format() {
                SampleFormat::F32 => dev
                    .build_input_stream(
                        &stream_cfg,
                        move |data: &[f32], _| {
                            if muted_flag.load(Ordering::Relaxed) {
                                return;
                            }
                            for frame in data.chunks(channels) {
                                let sum: f32 = frame.iter().copied().sum();
                                resampler.push_sample(sum / channels as f32, &mut mic_tx);
                            }
                        },
                        |_| {},
                        None,
                    )
                    .ok(),
                SampleFormat::I16 => dev
                    .build_input_stream(
                        &stream_cfg,
                        move |data: &[i16], _| {
                            if muted_flag.load(Ordering::Relaxed) {
                                return;
                            }
                            for frame in data.chunks(channels) {
                                let sum: f32 = frame.iter().map(|&s| s as f32 / 32768.0).sum();
                                resampler.push_sample(sum / channels as f32, &mut mic_tx);
                            }
                        },
                        |_| {},
                        None,
                    )
                    .ok(),
                SampleFormat::I32 => dev
                    .build_input_stream(
                        &stream_cfg,
                        move |data: &[i32], _| {
                            if muted_flag.load(Ordering::Relaxed) {
                                return;
                            }
                            for frame in data.chunks(channels) {
                                let sum: f32 =
                                    frame.iter().map(|&s| s as f32 / 2_147_483_648.0).sum();
                                resampler.push_sample(sum / channels as f32, &mut mic_tx);
                            }
                        },
                        |_| {},
                        None,
                    )
                    .ok(),
                SampleFormat::U16 => dev
                    .build_input_stream(
                        &stream_cfg,
                        move |data: &[u16], _| {
                            if muted_flag.load(Ordering::Relaxed) {
                                return;
                            }
                            for frame in data.chunks(channels) {
                                let sum: f32 =
                                    frame.iter().map(|&s| (s as f32 - 32768.0) / 32768.0).sum();
                                resampler.push_sample(sum / channels as f32, &mut mic_tx);
                            }
                        },
                        |_| {},
                        None,
                    )
                    .ok(),
                _ => None,
            }
        });
        if let Some(ref s) = in_stream {
            let _ = s.play();
        }

        let out_stream = host.default_output_device().and_then(|dev| {
            let cfg = dev.default_output_config().ok()?;
            let out_rate = cfg.sample_rate().0;
            let channels = cfg.channels().max(1) as usize;
            let stream_cfg: StreamConfig = cfg.clone().into();
            let mut resampler =
                OutputResampler::new(SAMPLE_RATE_HZ, out_rate, Arc::clone(&prime_frames));
            match cfg.sample_format() {
                SampleFormat::F32 => dev
                    .build_output_stream(
                        &stream_cfg,
                        move |data: &mut [f32], _| {
                            for frame in data.chunks_mut(channels) {
                                let sample = resampler.next_sample(&mut spk_rx).clamp(-1.0, 1.0);
                                for ch in frame {
                                    *ch = sample;
                                }
                            }
                        },
                        |_| {},
                        None,
                    )
                    .ok(),
                SampleFormat::I16 => dev
                    .build_output_stream(
                        &stream_cfg,
                        move |data: &mut [i16], _| {
                            for frame in data.chunks_mut(channels) {
                                let sample = (resampler.next_sample(&mut spk_rx).clamp(-1.0, 1.0)
                                    * 32767.0) as i16;
                                for ch in frame {
                                    *ch = sample;
                                }
                            }
                        },
                        |_| {},
                        None,
                    )
                    .ok(),
                SampleFormat::I32 => dev
                    .build_output_stream(
                        &stream_cfg,
                        move |data: &mut [i32], _| {
                            for frame in data.chunks_mut(channels) {
                                let sample = (resampler.next_sample(&mut spk_rx).clamp(-1.0, 1.0)
                                    * 2_147_483_647.0)
                                    as i32;
                                for ch in frame {
                                    *ch = sample;
                                }
                            }
                        },
                        |_| {},
                        None,
                    )
                    .ok(),
                SampleFormat::U16 => dev
                    .build_output_stream(
                        &stream_cfg,
                        move |data: &mut [u16], _| {
                            for frame in data.chunks_mut(channels) {
                                let sample = ((resampler.next_sample(&mut spk_rx).clamp(-1.0, 1.0)
                                    * 32767.0)
                                    + 32768.0) as u16;
                                for ch in frame {
                                    *ch = sample;
                                }
                            }
                        },
                        |_| {},
                        None,
                    )
                    .ok(),
                _ => None,
            }
        });
        if let Some(ref s) = out_stream {
            let _ = s.play();
        }

        Self {
            _in_stream: in_stream,
            _out_stream: out_stream,
            mic_rx: Some(mic_rx),
            spk_tx: Some(spk_tx),
            prime_frames,
            muted,
        }
    }

    pub fn set_network_jitter_ms(&self, jitter_ms: u16) {
        let target = if jitter_ms < 25 {
            1
        } else if jitter_ms < 70 {
            3
        } else if jitter_ms < 140 {
            5
        } else {
            7
        };
        self.prime_frames.store(target, Ordering::Relaxed);
    }

    pub fn pop_20ms_capture(&mut self) -> Option<[f32; VOICE_FRAME_SAMPLES]> {
        let rx = self.mic_rx.as_mut()?;
        while rx.occupied_len() > VOICE_FRAME_SAMPLES * 6 {
            for _ in 0..VOICE_FRAME_SAMPLES {
                let _ = rx.try_pop();
            }
        }
        if rx.occupied_len() < VOICE_FRAME_SAMPLES {
            return None;
        }
        let mut frame = [0.0f32; VOICE_FRAME_SAMPLES];
        for slot in &mut frame {
            *slot = rx.try_pop().unwrap_or(0.0);
        }
        Some(frame)
    }

    pub fn push_playback(&mut self, samples: &[f32]) {
        if let Some(ref mut tx) = self.spk_tx {
            for &s in samples {
                let _ = tx.try_push(s.clamp(-1.0, 1.0));
            }
        }
    }
}

pub struct SystemAudioCapture {
    _stream: Option<Stream>,
    rx: Option<ringbuf::HeapCons<f32>>,
    active: bool,
}

impl SystemAudioCapture {
    pub fn start() -> Self {
        let host = cpal::default_host();
        let (mut tx, rx) = HeapRb::<f32>::new(VOICE_FRAME_SAMPLES * 8).split();

        let stream = host.default_output_device().and_then(|dev| {
            let cfg = dev.default_output_config().ok()?;
            let in_rate = cfg.sample_rate().0;
            let channels = cfg.channels().max(1) as usize;
            let stream_cfg: StreamConfig = cfg.clone().into();
            let mut resampler = InputResampler::new(in_rate, SAMPLE_RATE_HZ);
            match cfg.sample_format() {
                SampleFormat::F32 => dev
                    .build_input_stream(
                        &stream_cfg,
                        move |data: &[f32], _| {
                            for frame in data.chunks(channels) {
                                let sum: f32 = frame.iter().copied().sum();
                                resampler.push_sample((sum / channels as f32) * 0.85, &mut tx);
                            }
                        },
                        |_| {},
                        None,
                    )
                    .ok(),
                SampleFormat::I16 => dev
                    .build_input_stream(
                        &stream_cfg,
                        move |data: &[i16], _| {
                            for frame in data.chunks(channels) {
                                let sum: f32 = frame.iter().map(|&s| s as f32 / 32768.0).sum();
                                resampler.push_sample((sum / channels as f32) * 0.85, &mut tx);
                            }
                        },
                        |_| {},
                        None,
                    )
                    .ok(),
                SampleFormat::I32 => dev
                    .build_input_stream(
                        &stream_cfg,
                        move |data: &[i32], _| {
                            for frame in data.chunks(channels) {
                                let sum: f32 =
                                    frame.iter().map(|&s| s as f32 / 2_147_483_648.0).sum();
                                resampler.push_sample((sum / channels as f32) * 0.85, &mut tx);
                            }
                        },
                        |_| {},
                        None,
                    )
                    .ok(),
                SampleFormat::U16 => dev
                    .build_input_stream(
                        &stream_cfg,
                        move |data: &[u16], _| {
                            for frame in data.chunks(channels) {
                                let sum: f32 =
                                    frame.iter().map(|&s| (s as f32 - 32768.0) / 32768.0).sum();
                                resampler.push_sample((sum / channels as f32) * 0.85, &mut tx);
                            }
                        },
                        |_| {},
                        None,
                    )
                    .ok(),
                _ => None,
            }
        });

        let active = if let Some(ref s) = stream {
            s.play().is_ok()
        } else {
            false
        };

        Self {
            _stream: stream,
            rx: if active { Some(rx) } else { None },
            active,
        }
    }

    pub fn is_active(&self) -> bool {
        self.active
    }

    pub fn pop_20ms(&mut self) -> Option<[f32; VOICE_FRAME_SAMPLES]> {
        let rx = self.rx.as_mut()?;
        while rx.occupied_len() > VOICE_FRAME_SAMPLES * 3 {
            let _ = rx.try_pop();
        }
        if rx.occupied_len() < VOICE_FRAME_SAMPLES {
            return None;
        }
        let mut frame = [0.0f32; VOICE_FRAME_SAMPLES];
        for slot in &mut frame {
            *slot = rx.try_pop().unwrap_or(0.0);
        }
        Some(frame)
    }
}

pub struct CameraCapture {
    latest: Arc<Mutex<Option<YuvI420Frame>>>,
    target_cfg: Arc<Mutex<(usize, usize, u8)>>,
    hardware_active: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl CameraCapture {
    pub fn start(target_width: usize, target_height: usize, target_fps: u8) -> Self {
        let latest = Arc::new(Mutex::new(None));
        let target_cfg = Arc::new(Mutex::new((target_width, target_height, target_fps.max(1))));
        let hardware_active = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));

        let latest_bg = Arc::clone(&latest);
        let target_bg = Arc::clone(&target_cfg);
        let active_bg = Arc::clone(&hardware_active);
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            let Ok(devices) = cameras::devices() else {
                return;
            };
            let Some(device) = devices.first() else {
                return;
            };

            let candidates = [
                (640u32, 480u32, 30u32),
                (640, 360, 30),
                (1280, 720, 30),
                (640, 480, 15),
                (640, 360, 15),
                (1280, 720, 15),
            ];

            let mut opened = None;
            for (w, h, fps) in candidates {
                if stop_bg.load(Ordering::Relaxed) {
                    return;
                }
                let cfg = cameras::StreamConfig {
                    resolution: cameras::Resolution {
                        width: w,
                        height: h,
                    },
                    framerate: fps,
                    pixel_format: cameras::PixelFormat::Bgra8,
                };
                if let Ok(cam) = cameras::open(device, cfg) {
                    opened = Some(cam);
                    break;
                }
            }

            let Some(camera) = opened else {
                return;
            };

            active_bg.store(true, Ordering::Relaxed);
            let mut scratch_rgb = Vec::new();
            let mut x_lut = Vec::new();
            let mut last_converted = Instant::now() - Duration::from_secs(1);

            while !stop_bg.load(Ordering::Relaxed) {
                if let Ok(frame) = cameras::next_frame(&camera, Duration::from_millis(12)) {
                    let (dst_w, dst_h, fps) =
                        target_bg.lock().map(|g| *g).unwrap_or((640, 360, 30));
                    let capture_fps = fps.max(30);
                    let min_interval =
                        Duration::from_millis((1000 / capture_fps as u64).saturating_sub(6));
                    let now = Instant::now();
                    if now.duration_since(last_converted) < min_interval {
                        continue;
                    }
                    if let Ok(rgb) = cameras::to_rgb8(&frame) {
                        let src_w = frame.width as usize;
                        let src_h = frame.height as usize;
                        if src_w >= 2 && src_h >= 2 && rgb.len() >= src_w * src_h * 3 {
                            let yuv = rgb8_crop_bilinear_to_yuv_i420_scratch(
                                &rgb,
                                src_w,
                                src_h,
                                dst_w,
                                dst_h,
                                &mut scratch_rgb,
                                &mut x_lut,
                            );
                            if let Ok(mut slot) = latest_bg.lock() {
                                *slot = Some(yuv);
                            }
                            last_converted = now;
                        }
                    }
                }
            }
            active_bg.store(false, Ordering::Relaxed);
        });

        Self {
            latest,
            target_cfg,
            hardware_active,
            stop,
            handle: Some(handle),
        }
    }

    pub fn set_target(&self, width: usize, height: usize, fps: u8) {
        if let Ok(mut g) = self.target_cfg.lock() {
            *g = (width, height, fps.max(1));
        }
    }

    pub fn is_hardware_active(&self) -> bool {
        self.hardware_active.load(Ordering::Relaxed)
    }

    pub fn take_latest(&self) -> Option<YuvI420Frame> {
        self.latest.lock().ok().and_then(|mut g| g.take())
    }
}

impl Drop for CameraCapture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

enum ActiveSource {
    Monitor(Monitor),
    Window(Window, u32),
}

fn find_monitor(mon_id: u32) -> Option<Monitor> {
    let mut monitors = Monitor::all().ok()?;
    if monitors.is_empty() {
        return None;
    }
    if let Some(pos) = monitors.iter().position(|m| m.id().ok() == Some(mon_id)) {
        return Some(monitors.swap_remove(pos));
    }
    let primary = monitors
        .iter()
        .position(|m| m.is_primary().unwrap_or(false))
        .unwrap_or(0);
    Some(monitors.swap_remove(primary))
}

fn find_window(win_id: u32) -> Option<Window> {
    let mut windows = Window::all().ok()?;
    let pos = windows.iter().position(|w| w.id().ok() == Some(win_id))?;
    Some(windows.swap_remove(pos))
}

fn sleep_interruptible(mut rem: Duration, stop: &AtomicBool) {
    while rem > Duration::ZERO && !stop.load(Ordering::Relaxed) {
        let step = rem.min(Duration::from_millis(20));
        thread::sleep(step);
        rem = rem.saturating_sub(step);
    }
}

pub struct ScreenCapture {
    latest: Arc<Mutex<Option<YuvI420Frame>>>,
    target_cfg: Arc<Mutex<(usize, usize, u8)>>,
    active: Arc<AtomicBool>,
    ended: Arc<AtomicBool>,
    force_next: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl ScreenCapture {
    pub fn start(
        target: CaptureTarget,
        target_width: usize,
        target_height: usize,
        target_fps: u8,
    ) -> Self {
        let latest = Arc::new(Mutex::new(None));
        let target_cfg = Arc::new(Mutex::new((target_width, target_height, target_fps.max(1))));
        let active = Arc::new(AtomicBool::new(false));
        let ended = Arc::new(AtomicBool::new(false));
        let force_next = Arc::new(AtomicBool::new(true));
        let stop = Arc::new(AtomicBool::new(false));

        let latest_bg = Arc::clone(&latest);
        let target_bg = Arc::clone(&target_cfg);
        let active_bg = Arc::clone(&active);
        let ended_bg = Arc::clone(&ended);
        let force_bg = Arc::clone(&force_next);
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            let mut source = match target {
                CaptureTarget::Monitor(mon_id) => match find_monitor(mon_id) {
                    Some(m) => ActiveSource::Monitor(m),
                    None => {
                        ended_bg.store(true, Ordering::Relaxed);
                        return;
                    }
                },
                CaptureTarget::Window(win_id) => match find_window(win_id) {
                    Some(w) => ActiveSource::Window(w, win_id),
                    None => {
                        ended_bg.store(true, Ordering::Relaxed);
                        return;
                    }
                },
            };

            active_bg.store(true, Ordering::Relaxed);
            let mut scratch_rgb = Vec::new();
            let mut x_lut = Vec::new();
            let mut last_hash: Option<u64> = None;
            let mut last_pushed = Instant::now() - Duration::from_secs(5);
            let mut miss_count = 0u8;

            while !stop_bg.load(Ordering::Relaxed) {
                let tick_start = Instant::now();
                let (dst_w, dst_h, fps) = target_bg.lock().map(|g| *g).unwrap_or((1280, 720, 12));
                let frame_interval = Duration::from_millis(1000 / fps.max(1) as u64);

                let captured = match &mut source {
                    ActiveSource::Monitor(m) => m.capture_image().ok(),
                    ActiveSource::Window(w, win_id) => {
                        if w.is_minimized().unwrap_or(false) {
                            sleep_interruptible(frame_interval, &stop_bg);
                            continue;
                        }
                        match w.capture_image() {
                            Ok(img) => {
                                miss_count = 0;
                                Some(img)
                            }
                            Err(_) => {
                                miss_count = miss_count.saturating_add(1);
                                if miss_count >= 3 {
                                    if let Some(refreshed) = find_window(*win_id) {
                                        *w = refreshed;
                                        miss_count = 0;
                                    } else {
                                        ended_bg.store(true, Ordering::Relaxed);
                                        break;
                                    }
                                }
                                None
                            }
                        }
                    }
                };

                if let Some(img) = captured {
                    let src_w = img.width() as usize;
                    let src_h = img.height() as usize;
                    let raw = img.into_raw();
                    if src_w >= 2 && src_h >= 2 && raw.len() >= src_w * src_h * 4 {
                        let hash = fast_sample_hash(&raw) ^ ((src_w as u64) << 32) ^ (src_h as u64);
                        let forced = force_bg.swap(false, Ordering::AcqRel);
                        let changed = last_hash != Some(hash);
                        let periodic =
                            tick_start.duration_since(last_pushed) >= Duration::from_millis(1_100);

                        if forced || changed || periodic {
                            let yuv = rgba8_fit_bilinear_to_yuv_i420_scratch(
                                &raw,
                                src_w,
                                src_h,
                                dst_w,
                                dst_h,
                                &mut scratch_rgb,
                                &mut x_lut,
                            );
                            if let Ok(mut slot) = latest_bg.lock() {
                                *slot = Some(yuv);
                            }
                            last_hash = Some(hash);
                            last_pushed = tick_start;
                        }
                    }
                }

                let elapsed = tick_start.elapsed();
                if elapsed < frame_interval {
                    sleep_interruptible(frame_interval - elapsed, &stop_bg);
                }
            }
            active_bg.store(false, Ordering::Relaxed);
        });

        Self {
            latest,
            target_cfg,
            active,
            ended,
            force_next,
            stop,
            handle: Some(handle),
        }
    }

    pub fn set_target(&self, width: usize, height: usize, fps: u8) {
        if let Ok(mut g) = self.target_cfg.lock()
            && *g != (width, height, fps.max(1))
        {
            *g = (width, height, fps.max(1));
            self.force_next.store(true, Ordering::Release);
        }
    }

    pub fn request_refresh(&self) {
        self.force_next.store(true, Ordering::Release);
    }

    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Relaxed)
    }

    pub fn is_ended(&self) -> bool {
        self.ended.load(Ordering::Relaxed)
    }

    pub fn take_latest(&self) -> Option<YuvI420Frame> {
        self.latest.lock().ok().and_then(|mut g| g.take())
    }
}

impl Drop for ScreenCapture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn fast_sample_hash(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let step = (bytes.len() / 2048).max(1);
    let mut i = 0usize;
    while i < bytes.len() {
        h ^= bytes[i] as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
        i += step;
    }
    h
}

pub fn rgb8_crop_bilinear_to_yuv_i420(
    rgb: &[u8],
    src_w: usize,
    src_h: usize,
    dst_w: usize,
    dst_h: usize,
) -> YuvI420Frame {
    let mut scratch = Vec::new();
    let mut x_lut = Vec::new();
    rgb8_crop_bilinear_to_yuv_i420_scratch(
        rgb,
        src_w,
        src_h,
        dst_w,
        dst_h,
        &mut scratch,
        &mut x_lut,
    )
}

pub fn rgba8_fit_bilinear_to_yuv_i420(
    rgba: &[u8],
    src_w: usize,
    src_h: usize,
    dst_w: usize,
    dst_h: usize,
) -> YuvI420Frame {
    let mut scratch = Vec::new();
    let mut x_lut = Vec::new();
    rgba8_fit_bilinear_to_yuv_i420_scratch(
        rgba,
        src_w,
        src_h,
        dst_w,
        dst_h,
        &mut scratch,
        &mut x_lut,
    )
}

fn rgb_crop_direct_to_yuv_i420(
    rgb: &[u8],
    src_w: usize,
    crop_x: usize,
    crop_y: usize,
    dst_w: usize,
    dst_h: usize,
) -> YuvI420Frame {
    let mut y_plane = vec![0u8; dst_w * dst_h];
    let uv_w = dst_w / 2;
    let uv_h = dst_h / 2;
    let mut u_plane = vec![128u8; uv_w * uv_h];
    let mut v_plane = vec![128u8; uv_w * uv_h];

    for dy in 0..dst_h {
        let src_row_px = (crop_y + dy) * src_w + crop_x;
        let y_row = dy * dst_w;
        for dx in 0..dst_w {
            let idx = (src_row_px + dx) * 3;
            let r = rgb[idx] as i32;
            let g = rgb[idx + 1] as i32;
            let b = rgb[idx + 2] as i32;
            let y = ((66 * r + 129 * g + 25 * b + 128) >> 8) + 16;
            y_plane[y_row + dx] = y.clamp(16, 235) as u8;
        }
    }

    for uy in 0..uv_h {
        let row0_px = (crop_y + uy * 2) * src_w + crop_x;
        let row1_px = row0_px + src_w;
        let uv_row = uy * uv_w;
        for ux in 0..uv_w {
            let col0 = ux * 2;
            let p00 = (row0_px + col0) * 3;
            let p10 = p00 + 3;
            let p01 = (row1_px + col0) * 3;
            let p11 = p01 + 3;

            let r =
                (rgb[p00] as i32 + rgb[p10] as i32 + rgb[p01] as i32 + rgb[p11] as i32 + 2) >> 2;
            let g = (rgb[p00 + 1] as i32
                + rgb[p10 + 1] as i32
                + rgb[p01 + 1] as i32
                + rgb[p11 + 1] as i32
                + 2)
                >> 2;
            let b = (rgb[p00 + 2] as i32
                + rgb[p10 + 2] as i32
                + rgb[p01 + 2] as i32
                + rgb[p11 + 2] as i32
                + 2)
                >> 2;

            let u = ((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128;
            let v = ((112 * r - 94 * g - 18 * b + 128) >> 8) + 128;
            u_plane[uv_row + ux] = u.clamp(16, 240) as u8;
            v_plane[uv_row + ux] = v.clamp(16, 240) as u8;
        }
    }

    YuvI420Frame {
        width: dst_w,
        height: dst_h,
        y: y_plane,
        u: u_plane,
        v: v_plane,
    }
}

fn rgb_buffer_to_yuv_i420(scaled_rgb: &[u8], dst_w: usize, dst_h: usize) -> YuvI420Frame {
    rgb_crop_direct_to_yuv_i420(scaled_rgb, dst_w, 0, 0, dst_w, dst_h)
}

fn rgb8_crop_bilinear_to_yuv_i420_scratch(
    rgb: &[u8],
    src_w: usize,
    src_h: usize,
    dst_w: usize,
    dst_h: usize,
    scaled_rgb: &mut Vec<u8>,
    x_lut: &mut Vec<(usize, usize, i32)>,
) -> YuvI420Frame {
    let src_ratio = src_w as f32 / src_h as f32;
    let dst_ratio = dst_w as f32 / dst_h as f32;

    let (crop_x, crop_y, crop_w, crop_h) = if src_ratio > dst_ratio {
        let cw = ((src_h as f32) * dst_ratio)
            .round()
            .clamp(2.0, src_w as f32) as usize;
        ((src_w - cw) / 2, 0usize, cw, src_h)
    } else {
        let ch = ((src_w as f32) / dst_ratio)
            .round()
            .clamp(2.0, src_h as f32) as usize;
        (0usize, (src_h - ch) / 2, src_w, ch)
    };

    if crop_w == dst_w && crop_h == dst_h {
        return rgb_crop_direct_to_yuv_i420(rgb, src_w, crop_x, crop_y, dst_w, dst_h);
    }

    scaled_rgb.resize(dst_w * dst_h * 3, 0);
    let scale_x = crop_w as f32 / dst_w as f32;
    let scale_y = crop_h as f32 / dst_h as f32;
    let max_sx = src_w - 1;
    let max_sy = src_h - 1;

    x_lut.clear();
    x_lut.reserve(dst_w);
    for dx in 0..dst_w {
        let fx = crop_x as f32 + (dx as f32 + 0.5) * scale_x - 0.5;
        let x0 = (fx.floor().max(0.0) as usize).min(max_sx);
        let x1 = (x0 + 1).min(max_sx);
        let wx = ((fx - x0 as f32).clamp(0.0, 1.0) * 256.0) as i32;
        x_lut.push((x0 * 3, x1 * 3, wx));
    }

    let src_stride = src_w * 3;
    for dy in 0..dst_h {
        let fy = crop_y as f32 + (dy as f32 + 0.5) * scale_y - 0.5;
        let y0 = (fy.floor().max(0.0) as usize).min(max_sy);
        let y1 = (y0 + 1).min(max_sy);
        let wy = ((fy - y0 as f32).clamp(0.0, 1.0) * 256.0) as i32;
        let iwy = 256 - wy;

        let row0 = y0 * src_stride;
        let row1 = y1 * src_stride;
        let dst_row = dy * dst_w * 3;

        for (dx, &(x0_off, x1_off, wx)) in x_lut.iter().enumerate() {
            let iwx = 256 - wx;
            let i00 = row0 + x0_off;
            let i10 = row0 + x1_off;
            let i01 = row1 + x0_off;
            let i11 = row1 + x1_off;
            let dst = dst_row + dx * 3;

            let top0 = rgb[i00] as i32 * iwx + rgb[i10] as i32 * wx;
            let bot0 = rgb[i01] as i32 * iwx + rgb[i11] as i32 * wx;
            scaled_rgb[dst] = ((top0 * iwy + bot0 * wy + 32768) >> 16) as u8;

            let top1 = rgb[i00 + 1] as i32 * iwx + rgb[i10 + 1] as i32 * wx;
            let bot1 = rgb[i01 + 1] as i32 * iwx + rgb[i11 + 1] as i32 * wx;
            scaled_rgb[dst + 1] = ((top1 * iwy + bot1 * wy + 32768) >> 16) as u8;

            let top2 = rgb[i00 + 2] as i32 * iwx + rgb[i10 + 2] as i32 * wx;
            let bot2 = rgb[i01 + 2] as i32 * iwx + rgb[i11 + 2] as i32 * wx;
            scaled_rgb[dst + 2] = ((top2 * iwy + bot2 * wy + 32768) >> 16) as u8;
        }
    }

    rgb_buffer_to_yuv_i420(scaled_rgb, dst_w, dst_h)
}

fn rgba8_fit_bilinear_to_yuv_i420_scratch(
    rgba: &[u8],
    src_w: usize,
    src_h: usize,
    dst_w: usize,
    dst_h: usize,
    scaled_rgb: &mut Vec<u8>,
    x_lut: &mut Vec<(usize, usize, i32)>,
) -> YuvI420Frame {
    let src_ratio = src_w as f32 / src_h as f32;
    let dst_ratio = dst_w as f32 / dst_h as f32;

    let (fit_w, fit_h) = if src_ratio > dst_ratio {
        let fh = ((dst_w as f32) / src_ratio)
            .round()
            .clamp(2.0, dst_h as f32) as usize;
        (dst_w, fh)
    } else {
        let fw = ((dst_h as f32) * src_ratio)
            .round()
            .clamp(2.0, dst_w as f32) as usize;
        (fw, dst_h)
    };
    let off_x = (dst_w - fit_w) / 2;
    let off_y = (dst_h - fit_h) / 2;

    scaled_rgb.resize(dst_w * dst_h * 3, 14);
    for px in scaled_rgb.as_chunks_mut::<3>().0 {
        px[0] = 14;
        px[1] = 15;
        px[2] = 17;
    }

    let scale_x = src_w as f32 / fit_w as f32;
    let scale_y = src_h as f32 / fit_h as f32;
    let max_sx = src_w - 1;
    let max_sy = src_h - 1;

    x_lut.clear();
    x_lut.reserve(fit_w);
    for dx in 0..fit_w {
        let fx = (dx as f32 + 0.5) * scale_x - 0.5;
        let x0 = (fx.floor().max(0.0) as usize).min(max_sx);
        let x1 = (x0 + 1).min(max_sx);
        let wx = ((fx - x0 as f32).clamp(0.0, 1.0) * 256.0) as i32;
        x_lut.push((x0 * 4, x1 * 4, wx));
    }

    let src_stride = src_w * 4;
    for dy in 0..fit_h {
        let fy = (dy as f32 + 0.5) * scale_y - 0.5;
        let y0 = (fy.floor().max(0.0) as usize).min(max_sy);
        let y1 = (y0 + 1).min(max_sy);
        let wy = ((fy - y0 as f32).clamp(0.0, 1.0) * 256.0) as i32;
        let iwy = 256 - wy;

        let row0 = y0 * src_stride;
        let row1 = y1 * src_stride;
        let out_row = (off_y + dy) * dst_w;

        for (dx, &(x0_off, x1_off, wx)) in x_lut.iter().enumerate() {
            let iwx = 256 - wx;
            let i00 = row0 + x0_off;
            let i10 = row0 + x1_off;
            let i01 = row1 + x0_off;
            let i11 = row1 + x1_off;
            let dst = (out_row + off_x + dx) * 3;

            let top0 = rgba[i00] as i32 * iwx + rgba[i10] as i32 * wx;
            let bot0 = rgba[i01] as i32 * iwx + rgba[i11] as i32 * wx;
            scaled_rgb[dst] = ((top0 * iwy + bot0 * wy + 32768) >> 16) as u8;

            let top1 = rgba[i00 + 1] as i32 * iwx + rgba[i10 + 1] as i32 * wx;
            let bot1 = rgba[i01 + 1] as i32 * iwx + rgba[i11 + 1] as i32 * wx;
            scaled_rgb[dst + 1] = ((top1 * iwy + bot1 * wy + 32768) >> 16) as u8;

            let top2 = rgba[i00 + 2] as i32 * iwx + rgba[i10 + 2] as i32 * wx;
            let bot2 = rgba[i01 + 2] as i32 * iwx + rgba[i11 + 2] as i32 * wx;
            scaled_rgb[dst + 2] = ((top2 * iwy + bot2 * wy + 32768) >> 16) as u8;
        }
    }

    rgb_buffer_to_yuv_i420(scaled_rgb, dst_w, dst_h)
}

pub struct H264VideoEncoder {
    profile: VideoProfile,
    enc: H264Encoder,
    gop_size: u32,
    frames_encoded: u32,
}

impl H264VideoEncoder {
    pub fn new(profile: VideoProfile) -> Result<Self, MediaError> {
        let enc = build_h264_encoder(profile)?;
        let gop_size = if profile.tier >= 4 {
            (profile.fps as u32 * 3).max(24)
        } else {
            (profile.fps as u32 * 2).max(20)
        };
        Ok(Self {
            profile,
            enc,
            gop_size,
            frames_encoded: 0,
        })
    }

    pub fn reconfigure(&mut self, next: VideoProfile) {
        if self.profile != next
            && let Ok(fresh) = build_h264_encoder(next)
        {
            self.profile = next;
            self.enc = fresh;
            self.gop_size = if next.tier >= 4 {
                (next.fps as u32 * 3).max(24)
            } else {
                (next.fps as u32 * 2).max(20)
            };
            self.frames_encoded = 0;
        }
    }

    pub fn force_keyframe(&mut self) {
        self.enc.request_keyframe();
        self.frames_encoded = 0;
    }

    pub fn encode_frame(&mut self, frame: YuvI420Frame) -> Vec<u8> {
        if self.frames_encoded >= self.gop_size {
            self.force_keyframe();
        }
        self.frames_encoded = self.frames_encoded.saturating_add(1);
        let yuv = YuvFrame {
            width: frame.width,
            height: frame.height,
            y: frame.y,
            u: frame.u,
            v: frame.v,
        };
        self.enc.encode(&yuv)
    }
}

fn build_h264_encoder(profile: VideoProfile) -> Result<H264Encoder, MediaError> {
    let mut cfg = EncoderConfig::new(profile.width, profile.height);
    cfg.preset = if profile.fast_preset {
        Preset::Fast
    } else {
        Preset::Balanced
    };
    cfg.gop_size = if profile.tier >= 4 {
        (profile.fps as u32 * 3).max(24)
    } else {
        (profile.fps as u32 * 2).max(16)
    };
    cfg.bitrate = profile.bitrate_bps as _;
    cfg.framerate = profile.fps as f32;
    cfg.lookahead = 0;
    cfg.scenecut = 0;
    cfg.bframes = 0;
    cfg.num_ref_frames = 1;
    H264Encoder::new(cfg).map_err(|_| MediaError::H264Failure)
}

pub struct H264VideoDecoder {
    dec: H264Decoder,
}

impl Default for H264VideoDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl H264VideoDecoder {
    pub fn new() -> Self {
        Self {
            dec: H264Decoder::new(),
        }
    }

    pub fn decode_au(&mut self, access_unit: &[u8]) -> Option<YuvI420Frame> {
        match self.dec.decode(access_unit) {
            Ok(Some(f)) => Some(YuvI420Frame {
                width: f.width,
                height: f.height,
                y: f.y,
                u: f.u,
                v: f.v,
            }),
            _ => None,
        }
    }
}

pub fn yuv_i420_to_rgba_into(frame: &YuvI420Frame, rgba: &mut [u8]) {
    let w = frame.width;
    let h = frame.height;
    let half_w = w / 2;

    for row in 0..h {
        let y_row = row * w;
        let uv_row = (row >> 1) * half_w;
        let dst_row = y_row * 4;
        for col in 0..w {
            let y_val = frame.y[y_row + col] as i32 - 16;
            let uv_idx = uv_row + (col >> 1);
            let u_val = frame.u[uv_idx] as i32 - 128;
            let v_val = frame.v[uv_idx] as i32 - 128;

            let c = 298 * y_val.max(0);
            let r = ((c + 409 * v_val + 128) >> 8).clamp(0, 255) as u8;
            let g = ((c - 100 * u_val - 208 * v_val + 128) >> 8).clamp(0, 255) as u8;
            let b = ((c + 516 * u_val + 128) >> 8).clamp(0, 255) as u8;

            let dst = dst_row + col * 4;
            rgba[dst] = r;
            rgba[dst + 1] = g;
            rgba[dst + 2] = b;
            rgba[dst + 3] = 255;
        }
    }
}

pub fn yuv_i420_to_rgba(frame: &YuvI420Frame) -> Vec<u8> {
    let mut rgba = vec![255u8; frame.width * frame.height * 4];
    yuv_i420_to_rgba_into(frame, &mut rgba);
    rgba
}

type DecodedFramesMap = HashMap<u16, (u32, bool, DecodedRgbaFrame)>;

struct EncodeJob {
    frame: YuvI420Frame,
    profile: VideoProfile,
    thermal: ThermalTier,
    enhance: bool,
    should_encode: bool,
    gen_id: u32,
}

struct EncodeSlot {
    job: Option<EncodeJob>,
    stop: bool,
}

pub struct VideoEncodeWorker {
    slot: Arc<(Mutex<EncodeSlot>, Condvar)>,
    generation: Arc<AtomicU32>,
    keyframe_req: Arc<AtomicBool>,
    ema_ms_x10: Arc<AtomicU32>,
    local_preview: Arc<Mutex<Option<(u32, DecodedRgbaFrame)>>>,
    encoded_out: Arc<Mutex<VecDeque<(u32, EncodedVideoPacket)>>>,
    handle: Option<JoinHandle<()>>,
}

impl VideoEncodeWorker {
    pub fn start(initial_profile: VideoProfile) -> Result<Self, MediaError> {
        let mut encoder = H264VideoEncoder::new(initial_profile)?;
        let slot = Arc::new((
            Mutex::new(EncodeSlot {
                job: None,
                stop: false,
            }),
            Condvar::new(),
        ));
        let generation = Arc::new(AtomicU32::new(1));
        let keyframe_req = Arc::new(AtomicBool::new(false));
        let ema_ms_x10 = Arc::new(AtomicU32::new(60));
        let local_preview = Arc::new(Mutex::new(None));
        let encoded_out = Arc::new(Mutex::new(VecDeque::with_capacity(2)));

        let slot_bg = Arc::clone(&slot);
        let gen_bg = Arc::clone(&generation);
        let kf_bg = Arc::clone(&keyframe_req);
        let ema_bg = Arc::clone(&ema_ms_x10);
        let preview_bg = Arc::clone(&local_preview);
        let out_bg = Arc::clone(&encoded_out);

        let handle = thread::spawn(move || {
            let mut enhancer = LocalCameraEnhancer::new();
            let mut frame_id = 0u32;
            let mut ema_ms = 6.0f32;
            let mut last_encoded = Instant::now() - Duration::from_secs(1);

            loop {
                let job = {
                    let (lock, cvar) = &*slot_bg;
                    let Ok(mut guard) = lock.lock() else { break };
                    while !guard.stop && guard.job.is_none() {
                        match cvar.wait(guard) {
                            Ok(g) => guard = g,
                            Err(_) => return,
                        }
                    }
                    if guard.stop {
                        break;
                    }
                    guard.job.take()
                };

                let Some(mut job) = job else { continue };
                if gen_bg.load(Ordering::Acquire) != job.gen_id {
                    continue;
                }

                let started = Instant::now();
                if job.enhance {
                    let _ = enhancer.process_in_place(&mut job.frame, 100, job.thermal);
                }

                if gen_bg.load(Ordering::Acquire) != job.gen_id {
                    continue;
                }

                let rgba = yuv_i420_to_rgba(&job.frame);
                if gen_bg.load(Ordering::Acquire) == job.gen_id
                    && let Ok(mut prev) = preview_bg.lock()
                {
                    *prev = Some((
                        job.gen_id,
                        DecodedRgbaFrame {
                            width: job.frame.width,
                            height: job.frame.height,
                            rgba,
                        },
                    ));
                }

                if job.should_encode && gen_bg.load(Ordering::Acquire) == job.gen_id {
                    let encode_interval = Duration::from_millis(
                        (1000 / job.profile.fps.max(1) as u64).saturating_sub(6),
                    );
                    let need_kf = kf_bg.load(Ordering::Acquire);
                    if !need_kf && started.duration_since(last_encoded) < encode_interval {
                        continue;
                    }

                    let mut effective_profile = job.profile;
                    if job.frame.width != effective_profile.width
                        || job.frame.height != effective_profile.height
                    {
                        effective_profile.width = job.frame.width;
                        effective_profile.height = job.frame.height;
                    }
                    encoder.reconfigure(effective_profile);
                    if kf_bg.swap(false, Ordering::AcqRel) {
                        encoder.force_keyframe();
                    }
                    let enc_start = Instant::now();
                    let au = encoder.encode_frame(job.frame);
                    last_encoded = enc_start;
                    if !au.is_empty() && gen_bg.load(Ordering::Acquire) == job.gen_id {
                        frame_id = frame_id.wrapping_add(1);
                        let chunks = chunk_compressed_frame(frame_id, &au);
                        if !chunks.is_empty()
                            && let Ok(mut q) = out_bg.lock()
                        {
                            while !q.is_empty() {
                                q.pop_front();
                            }
                            q.push_back((
                                job.gen_id,
                                EncodedVideoPacket {
                                    tier: effective_profile.tier,
                                    chunks,
                                },
                            ));
                        }
                    }
                    let elapsed_ms = enc_start.elapsed().as_secs_f32() * 1000.0;
                    ema_ms = ema_ms * 0.85 + elapsed_ms * 0.15;
                    ema_bg.store((ema_ms * 10.0) as u32, Ordering::Relaxed);
                }
            }
        });

        Ok(Self {
            slot,
            generation,
            keyframe_req,
            ema_ms_x10,
            local_preview,
            encoded_out,
            handle: Some(handle),
        })
    }

    pub fn submit(
        &self,
        frame: YuvI420Frame,
        profile: VideoProfile,
        thermal: ThermalTier,
        enhance: bool,
        should_encode: bool,
    ) {
        let gen_id = self.generation.load(Ordering::Acquire);
        let (lock, cvar) = &*self.slot;
        if let Ok(mut guard) = lock.lock() {
            guard.job = Some(EncodeJob {
                frame,
                profile,
                thermal,
                enhance,
                should_encode,
                gen_id,
            });
            cvar.notify_one();
        }
    }

    pub fn invalidate(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        let (lock, _) = &*self.slot;
        if let Ok(mut guard) = lock.lock() {
            guard.job = None;
        }
        if let Ok(mut g) = self.local_preview.lock() {
            *g = None;
        }
        if let Ok(mut q) = self.encoded_out.lock() {
            q.clear();
        }
    }

    pub fn request_keyframe(&self) {
        self.keyframe_req.store(true, Ordering::Release);
    }

    pub fn ema_encode_ms(&self) -> f32 {
        self.ema_ms_x10.load(Ordering::Relaxed) as f32 * 0.1
    }

    pub fn take_local_preview(&self) -> Option<DecodedRgbaFrame> {
        let cur_gen = self.generation.load(Ordering::Acquire);
        self.local_preview.lock().ok().and_then(|mut g| {
            let (gen_id, frame) = g.take()?;
            if gen_id == cur_gen { Some(frame) } else { None }
        })
    }

    pub fn drain_encoded(&self) -> Vec<EncodedVideoPacket> {
        let cur_gen = self.generation.load(Ordering::Acquire);
        self.encoded_out
            .lock()
            .map(|mut q| {
                q.drain(..)
                    .filter_map(|(gen_id, pkt)| if gen_id == cur_gen { Some(pkt) } else { None })
                    .collect()
            })
            .unwrap_or_default()
    }
}

impl Drop for VideoEncodeWorker {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.slot;
        if let Ok(mut guard) = lock.lock() {
            guard.stop = true;
            cvar.notify_one();
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn is_h264_keyframe(au: &[u8]) -> bool {
    let mut i = 0usize;
    while i + 4 < au.len() {
        if au[i] == 0 && au[i + 1] == 0 {
            let nal_pos = if au[i + 2] == 1 {
                Some(i + 3)
            } else if au[i + 2] == 0 && au[i + 3] == 1 && i + 4 < au.len() {
                Some(i + 4)
            } else {
                None
            };
            if let Some(p) = nal_pos {
                let nal_type = au[p] & 0x1F;
                if nal_type == 5 || nal_type == 7 {
                    return true;
                }
                i = p + 1;
                continue;
            }
        }
        i += 1;
    }
    false
}

struct DecodeQueue {
    pending: VecDeque<(u16, u32, u8, Vec<u8>)>,
    peer_gens: HashMap<u16, u32>,
    last_frame: HashMap<u16, u32>,
    remove_peers: Vec<u16>,
    stop: bool,
}

pub struct VideoDecodeWorker {
    queue: Arc<(Mutex<DecodeQueue>, Condvar)>,
    decoded_out: Arc<Mutex<DecodedFramesMap>>,
    handle: Option<JoinHandle<()>>,
}

impl Default for VideoDecodeWorker {
    fn default() -> Self {
        Self::start()
    }
}

impl VideoDecodeWorker {
    pub fn start() -> Self {
        let queue = Arc::new((
            Mutex::new(DecodeQueue {
                pending: VecDeque::with_capacity(8),
                peer_gens: HashMap::new(),
                last_frame: HashMap::new(),
                remove_peers: Vec::new(),
                stop: false,
            }),
            Condvar::new(),
        ));
        let decoded_out = Arc::new(Mutex::new(HashMap::new()));

        let q_bg = Arc::clone(&queue);
        let out_bg = Arc::clone(&decoded_out);

        let handle = thread::spawn(move || {
            let mut decoders: HashMap<u16, (u8, H264VideoDecoder)> = HashMap::new();

            loop {
                let (item, to_remove) = {
                    let (lock, cvar) = &*q_bg;
                    let Ok(mut guard) = lock.lock() else { break };
                    while !guard.stop && guard.pending.is_empty() && guard.remove_peers.is_empty() {
                        match cvar.wait(guard) {
                            Ok(g) => guard = g,
                            Err(_) => return,
                        }
                    }
                    if guard.stop {
                        break;
                    }
                    let removed = std::mem::take(&mut guard.remove_peers);
                    let next = guard.pending.pop_front();
                    (next, removed)
                };

                for peer_id in to_remove {
                    decoders.remove(&peer_id);
                    if let Ok(mut out) = out_bg.lock() {
                        out.remove(&peer_id);
                    }
                }

                if let Some((peer_id, item_gen, tier, au)) = item {
                    let reset_needed = decoders
                        .get(&peer_id)
                        .map(|(old_tier, _)| *old_tier != tier)
                        .unwrap_or(true);
                    if reset_needed {
                        decoders.insert(peer_id, (tier, H264VideoDecoder::new()));
                    }
                    if let Some((_, dec)) = decoders.get_mut(&peer_id)
                        && let Some(yuv) = dec.decode_au(&au)
                    {
                        let rgba = yuv_i420_to_rgba(&yuv);
                        let still_valid = q_bg
                            .0
                            .lock()
                            .map(|g| *g.peer_gens.get(&peer_id).unwrap_or(&0) == item_gen)
                            .unwrap_or(false);
                        if still_valid && let Ok(mut out) = out_bg.lock() {
                            out.insert(
                                peer_id,
                                (
                                    item_gen,
                                    tier >= 4,
                                    DecodedRgbaFrame {
                                        width: yuv.width,
                                        height: yuv.height,
                                        rgba,
                                    },
                                ),
                            );
                        }
                    }
                }
            }
        });

        Self {
            queue,
            decoded_out,
            handle: Some(handle),
        }
    }

    pub fn submit(&self, peer_id: u16, stream_tier: u8, frame_id: u32, au: Vec<u8>) -> bool {
        let is_kf = is_h264_keyframe(&au);
        let (lock, cvar) = &*self.queue;
        let mut gap = false;
        if let Ok(mut guard) = lock.lock() {
            let gen_id = *guard.peer_gens.entry(peer_id).or_insert(0);
            if !is_kf {
                if let Some(last) = guard.last_frame.get(&peer_id).copied() {
                    if frame_id <= last {
                        if last - frame_id <= 8 {
                            return false;
                        }
                    } else if frame_id > last.saturating_add(1) {
                        gap = true;
                    }
                }
            }
            if is_kf {
                guard.pending.retain(|(id, _, _, _)| *id != peer_id);
            } else {
                let mut per_peer = guard
                    .pending
                    .iter()
                    .filter(|(id, _, _, _)| *id == peer_id)
                    .count();
                while per_peer >= 2 {
                    if let Some(pos) = guard
                        .pending
                        .iter()
                        .position(|(id, _, _, bytes)| *id == peer_id && !is_h264_keyframe(bytes))
                    {
                        guard.pending.remove(pos);
                        per_peer -= 1;
                    } else {
                        break;
                    }
                }
            }
            guard.pending.push_back((peer_id, gen_id, stream_tier, au));
            guard.last_frame.insert(peer_id, frame_id);
            cvar.notify_one();
        }
        gap
    }

    pub fn remove_peer(&self, peer_id: u16) {
        let (lock, cvar) = &*self.queue;
        if let Ok(mut guard) = lock.lock() {
            let next = guard
                .peer_gens
                .get(&peer_id)
                .copied()
                .unwrap_or(0)
                .wrapping_add(1);
            guard.peer_gens.insert(peer_id, next);
            guard.last_frame.remove(&peer_id);
            guard.pending.retain(|(id, _, _, _)| *id != peer_id);
            guard.remove_peers.push(peer_id);
            cvar.notify_one();
        }
        if let Ok(mut out) = self.decoded_out.lock() {
            out.remove(&peer_id);
        }
    }

    pub fn drain_decoded(&self) -> Vec<(u16, bool, DecodedRgbaFrame)> {
        let gens: HashMap<u16, u32> = self
            .queue
            .0
            .lock()
            .map(|g| g.peer_gens.clone())
            .unwrap_or_default();
        self.decoded_out
            .lock()
            .map(|mut map| {
                map.drain()
                    .filter_map(|(id, (item_gen, is_scr, frame))| {
                        if *gens.get(&id).unwrap_or(&0) == item_gen {
                            Some((id, is_scr, frame))
                        } else {
                            None
                        }
                    })
                    .collect()
            })
            .unwrap_or_default()
    }
}

impl Drop for VideoDecodeWorker {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.queue;
        if let Ok(mut guard) = lock.lock() {
            guard.stop = true;
            cvar.notify_one();
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

pub fn chunk_compressed_frame(frame_id: u32, payload: &[u8]) -> Vec<Vec<u8>> {
    if payload.is_empty() {
        return Vec::new();
    }
    let total_chunks = payload.len().div_ceil(MAX_UDP_CHUNK_PAYLOAD).max(1) as u16;
    let mut packets = Vec::with_capacity(total_chunks as usize);

    for (idx, slice) in payload.chunks(MAX_UDP_CHUNK_PAYLOAD).enumerate() {
        let mut pkt = Vec::with_capacity(VIDEO_CHUNK_HEADER_LEN + slice.len());
        pkt.extend_from_slice(&frame_id.to_be_bytes());
        pkt.extend_from_slice(&(idx as u16).to_be_bytes());
        pkt.extend_from_slice(&total_chunks.to_be_bytes());
        pkt.extend_from_slice(slice);
        packets.push(pkt);
    }
    packets
}

struct PartialFrame {
    total_chunks: usize,
    received: usize,
    chunks: Vec<Option<Vec<u8>>>,
    updated_at: Instant,
    started_at: Instant,
}

pub struct FrameReassembler {
    latest_frame_id: u32,
    pending: HashMap<u32, PartialFrame>,
}

impl Default for FrameReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl FrameReassembler {
    pub fn new() -> Self {
        Self {
            latest_frame_id: 0,
            pending: HashMap::new(),
        }
    }

    pub fn push_chunk(
        &mut self,
        pkt: &[u8],
        now: Instant,
    ) -> Result<Option<(u32, Vec<u8>)>, MediaError> {
        if pkt.len() < VIDEO_CHUNK_HEADER_LEN {
            return Err(MediaError::InvalidVideoChunk);
        }
        let frame_id = u32::from_be_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
        let chunk_idx = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
        let total_chunks = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;

        if frame_id <= 2 && self.latest_frame_id > 10 {
            self.latest_frame_id = 0;
            self.pending.clear();
        }
        let in_flight = self.pending.contains_key(&frame_id);
        let too_old = !in_flight && frame_id < self.latest_frame_id.saturating_sub(1);
        if too_old || total_chunks == 0 || chunk_idx >= total_chunks {
            return Ok(None);
        }

        self.pending.retain(|&id, entry| {
            id >= frame_id.saturating_sub(3)
                && now.duration_since(entry.updated_at) < Duration::from_millis(350)
        });

        let entry = self
            .pending
            .entry(frame_id)
            .or_insert_with(|| PartialFrame {
                total_chunks,
                received: 0,
                chunks: vec![None; total_chunks],
                updated_at: now,
                started_at: now,
            });

        if entry.chunks[chunk_idx].is_none() {
            entry.chunks[chunk_idx] = Some(pkt[VIDEO_CHUNK_HEADER_LEN..].to_vec());
            entry.received += 1;
            entry.updated_at = now;
        }

        if entry.received == entry.total_chunks {
            let completed = self.pending.remove(&frame_id).unwrap();
            self.latest_frame_id = self.latest_frame_id.max(frame_id);
            let mut full = Vec::new();
            for part in completed.chunks.into_iter().flatten() {
                full.extend_from_slice(&part);
            }
            return Ok(Some((frame_id, full)));
        }

        Ok(None)
    }

    pub fn missing_chunks(&self, now: Instant) -> Vec<(u32, u16, u16)> {
        let mut out = Vec::new();
        for (&id, entry) in &self.pending {
            if now.duration_since(entry.started_at) < Duration::from_millis(120) {
                continue;
            }
            for (idx, chunk) in entry.chunks.iter().enumerate() {
                if chunk.is_none() {
                    out.push((id, idx as u16, entry.total_chunks as u16));
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opus_camera_and_screen_h264_roundtrip() {
        let mut aenc = OpusVoiceEncoder::new(32_000).unwrap();
        let mut adec = OpusVoiceDecoder::new().unwrap();
        let pcm = [0.05f32; VOICE_FRAME_SAMPLES];
        let (pkt, _rms, _speaking) = aenc.process_and_encode(&pcm).unwrap();
        assert!(!pkt.is_empty());
        let decoded_pcm = adec.decode_20ms(&pkt).unwrap();
        assert_eq!(decoded_pcm.len(), VOICE_FRAME_SAMPLES);

        let mut menc = OpusMediaEncoder::new(48_000).unwrap();
        let mpkt = menc.encode_20ms(&pcm).unwrap();
        assert!(!mpkt.is_empty());
        let decoded_media = adec.decode_20ms(&mpkt).unwrap();
        assert_eq!(decoded_media.len(), VOICE_FRAME_SAMPLES);

        let cam_prof = VideoProfile::high_1to1();
        let mut venc = H264VideoEncoder::new(cam_prof).unwrap();
        let mut vdec = H264VideoDecoder::new();
        let rgb = vec![120u8; 640 * 480 * 3];
        let frame = rgb8_crop_bilinear_to_yuv_i420(&rgb, 640, 480, cam_prof.width, cam_prof.height);
        let au = venc.encode_frame(frame);
        assert!(!au.is_empty());

        let chunks = chunk_compressed_frame(1, &au);
        assert!(!chunks.is_empty());
        let mut reasm = FrameReassembler::new();
        let mut reassembled = None;
        for c in chunks {
            if let Ok(Some(data)) = reasm.push_chunk(&c, Instant::now()) {
                reassembled = Some(data);
            }
        }
        let t_enc = Instant::now();
        let au2 = venc.encode_frame(rgb8_crop_bilinear_to_yuv_i420(
            &rgb,
            640,
            480,
            cam_prof.width,
            cam_prof.height,
        ));
        let enc_ms = t_enc.elapsed().as_secs_f32() * 1000.0;
        let t_dec = Instant::now();
        let decoded_frame = vdec.decode_au(&reassembled.unwrap()).unwrap();
        let _ = vdec.decode_au(&au2);
        let dec_ms = t_dec.elapsed().as_secs_f32() * 1000.0;
        println!(
            "[LATENCY] 640x360 camera H.264 Fast: encode={enc_ms:.2}ms | decode={dec_ms:.2}ms | keyframe_bytes={}",
            au.len()
        );
        assert_eq!(decoded_frame.width, cam_prof.width);
        assert_eq!(decoded_frame.height, cam_prof.height);

        let scr_prof = VideoProfile::screen_high();
        let mut scr_enc = H264VideoEncoder::new(scr_prof).unwrap();
        let mut scr_dec = H264VideoDecoder::new();
        let rgba = vec![180u8; 1280 * 800 * 4];
        let scr_frame =
            rgba8_fit_bilinear_to_yuv_i420(&rgba, 1280, 800, scr_prof.width, scr_prof.height);
        let scr_au = scr_enc.encode_frame(scr_frame);
        assert!(!scr_au.is_empty());
        let decoded_scr = scr_dec.decode_au(&scr_au).unwrap();
        assert_eq!(decoded_scr.width, scr_prof.width);
        assert_eq!(decoded_scr.height, scr_prof.height);
    }
}
