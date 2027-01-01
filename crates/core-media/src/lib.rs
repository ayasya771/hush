#[cfg(target_os = "android")]
mod phone_camera;
#[cfg(any(target_os = "android", test))]
mod phone_screen;
#[cfg(target_os = "android")]
mod phone_sound;
pub mod picture_line;
mod playout;
pub mod repair;
#[cfg(any(target_os = "android", test))]
mod upright;

pub use playout::VoicePlayout;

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
use std::sync::{Arc, Condvar, Mutex, OnceLock, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use thiserror::Error;
#[cfg(not(target_os = "android"))]
use xcap::{Monitor, Window};

pub const VOICE_FRAME_SAMPLES: usize = FRAME_20MS_SAMPLES;
pub const MAX_UDP_CHUNK_PAYLOAD: usize = 1_120;
pub const VIDEO_CHUNK_HEADER_LEN: usize = 8;
pub const VOICE_BUNDLE_TIER: u8 = 10;

static CLOSING_CAMERA: Mutex<Option<JoinHandle<()>>> = Mutex::new(None);
static CLOSING_SOUND: Mutex<Option<JoinHandle<()>>> = Mutex::new(None);
static SCREEN_TURN: OnceLock<fn() -> u16> = OnceLock::new();

pub fn set_screen_turn_source(source: fn() -> u16) {
    let _ = SCREEN_TURN.set(source);
}

#[cfg(target_os = "android")]
pub use phone_screen::{
    mark_stopped as stop_android_screen_capture, push_frame as push_android_screen_frame,
    set_capture_hooks as set_android_screen_capture, set_screen_size as set_android_screen_size,
};

#[cfg(target_os = "android")]
fn screen_turn() -> u16 {
    SCREEN_TURN.get().map_or(0, |source| source())
}

fn wait_until_closed(closing: &Mutex<Option<JoinHandle<()>>>) -> impl FnOnce() + Send + 'static {
    let previous = closing.lock().ok().and_then(|mut last| last.take());
    move || {
        if let Some(previous) = previous {
            let _ = previous.join();
        }
    }
}

fn close_in_background(closing: &Mutex<Option<JoinHandle<()>>>, handle: Option<JoinHandle<()>>) {
    if let Ok(mut last) = closing.lock() {
        *last = handle;
    }
}

const MOST_UNSENT_FRAMES: usize = 2;
const MOST_PENDING_DECODES: usize = 24;
const LONGEST_DECODE_BACKLOG_MS: f32 = 160.0;
const SHORTEST_PICTURE_GAP: Duration = Duration::from_millis(30);
const MOST_REPEATED_FRAMES: usize = 5;
const PICTURES_IN_FLIGHT: u32 = 12;
const MOST_FRAME_CHUNKS: usize = 512;
const PACER_SLACK: Duration = Duration::from_millis(12);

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
    let mut chars = s.chars();
    let mut out: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        out.push_str("...");
    }
    out
}

pub fn list_screen_sources() -> Vec<ScreenSourceInfo> {
    #[cfg(target_os = "android")]
    return phone_screen::sources();

    #[cfg(not(target_os = "android"))]
    {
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
                    || matches!(
                        title.as_str(),
                        "Call"
                            | "Program Manager"
                            | "Default IME"
                            | "MSCTFIME UI"
                            | "Windows Input Experience"
                    )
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
    const fn preset(
        tier: u8,
        width: usize,
        height: usize,
        fps: u8,
        bitrate_bps: u32,
        fast_preset: bool,
    ) -> Self {
        Self {
            tier,
            width,
            height,
            fps,
            bitrate_bps,
            fast_preset,
        }
    }

    pub fn high_1to1() -> Self {
        Self::preset(3, 640, 360, 30, 680_000, true)
    }

    pub fn medium_group() -> Self {
        Self::preset(2, 480, 272, 20, 380_000, true)
    }

    pub fn low_restricted() -> Self {
        Self::preset(1, 320, 176, 15, 150_000, true)
    }

    pub fn screen_high() -> Self {
        Self::preset(5, 1280, 720, 12, 2_400_000, true)
    }

    pub fn screen_compact() -> Self {
        Self::preset(4, 960, 544, 10, 1_400_000, true)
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
        if current.tier == 1
            && !(participant_count < 6 && available_kbps >= 260 && ema_encode_ms < 22.0)
        {
            return Self::low_restricted();
        }
        let high = participant_count < 3 && available_kbps >= 560;
        if current.tier == 1 {
            if high && ema_encode_ms < 16.0 {
                return Self::high_1to1();
            }
            return Self::medium_group();
        }
        if available_kbps < 200 || ema_encode_ms > 42.0 || participant_count >= 6 {
            return Self::low_restricted();
        }
        if current.tier == 2 {
            if high && ema_encode_ms < 18.0 {
                Self::high_1to1()
            } else {
                Self::medium_group()
            }
        } else if participant_count >= 3 || available_kbps < 450 || ema_encode_ms > 30.0 {
            Self::medium_group()
        } else {
            Self::high_1to1()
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

    pub fn select_screen_with_hysteresis(
        current: Self,
        participant_count: usize,
        available_kbps: u32,
        ema_encode_ms: f32,
    ) -> Self {
        let next = Self::select_screen(participant_count, available_kbps, ema_encode_ms);
        let growing = next.tier > current.tier;
        if growing && (available_kbps < 1_200 || ema_encode_ms > 22.0) {
            current
        } else {
            next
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
        enc.use_inband_fec = false;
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
        enc.use_inband_fec = false;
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
        self.dec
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
        let base_idx = self.pending[0].0;
        let primary_count = self.pending.len().min(5) as u8;

        let mut red_to_send: [&[u8]; MOST_REPEATED_FRAMES] = [&[]; MOST_REPEATED_FRAMES];
        let mut red_count = 0usize;
        let want_red = u32::from(self.profile.red_frames).min(MOST_REPEATED_FRAMES as u32);
        if want_red > 0 {
            for offset in (1..=want_red).rev() {
                let target_idx = base_idx.wrapping_sub(offset);
                if let Some((_, bytes)) = self.history.iter().find(|(i, _)| *i == target_idx)
                    && bytes.len() <= u8::MAX as usize
                {
                    red_to_send[red_count] = bytes.as_slice();
                    red_count += 1;
                }
            }
        }
        let flags = (primary_count & 0x07) | ((red_count as u8 & 0x07) << 3);

        let total_payload: usize = red_to_send[..red_count]
            .iter()
            .map(|b| 1 + b.len())
            .sum::<usize>()
            + self.pending.iter().map(|(_, b)| 1 + b.len()).sum::<usize>();
        let mut out = Vec::with_capacity(5 + total_payload);
        out.push(flags);
        out.extend_from_slice(&base_idx.to_be_bytes());

        for r in &red_to_send[..red_count] {
            out.push(r.len() as u8);
            out.extend_from_slice(r);
        }
        for (i, p) in self.pending.drain(..) {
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

fn read_frames<'a>(payload: &'a [u8], count: usize, cursor: &mut usize) -> Option<[&'a [u8]; 7]> {
    if count > 7 {
        return None;
    }
    let mut frames: [&'a [u8]; 7] = [&[]; 7];
    for frame in frames.iter_mut().take(count) {
        let len = *payload.get(*cursor)? as usize;
        let start = *cursor + 1;
        let end = start + len;
        *frame = payload.get(start..end)?;
        *cursor = end;
    }
    Some(frames)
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
            let overtaken = self
                .next_play_idx
                .is_some_and(|next| base_idx < next && next - base_idx <= 18);
            if !overtaken {
                self.next_play_idx = Some(base_idx.wrapping_add(1));
                self.pending.retain(|&k, _| k > base_idx);
            }
            return;
        }

        let mut cursor = 5usize;
        let Some(red_frames) = read_frames(payload, red_count, &mut cursor) else {
            return;
        };
        let Some(primary_frames) = read_frames(payload, primary_count, &mut cursor) else {
            return;
        };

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

        for (i, r) in red_frames[..red_count].iter().enumerate() {
            let offset = (red_count - i) as u32;
            let r_idx = base_idx.wrapping_sub(offset);
            if r_idx >= cur_next {
                self.pending
                    .entry(r_idx)
                    .or_insert_with(|| (r.to_vec(), true));
            }
        }
        for (i, p) in primary_frames[..primary_count].iter().enumerate() {
            let p_idx = base_idx.wrapping_add(i as u32);
            if p_idx >= cur_next {
                self.pending.insert(p_idx, (p.to_vec(), false));
            }
        }
        while self.pending.len() > 18 {
            if let Some((oldest, _)) = self.pending.pop_first() {
                self.next_play_idx = Some(oldest.wrapping_add(1));
            }
        }
    }

    pub fn skip_missing(&mut self, most: u32) {
        if let (Some(next), Some(&first)) = (self.next_play_idx, self.pending.keys().next()) {
            self.next_play_idx = Some(next + first.saturating_sub(next).min(most));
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
    ran_empty: Arc<AtomicUsize>,
}

impl OutputResampler {
    fn new(in_rate: u32, out_rate: u32, ran_empty: Arc<AtomicUsize>) -> Self {
        Self {
            ratio: in_rate as f64 / out_rate.max(1) as f64,
            phase: 0.0,
            curr: 0.0,
            next: 0.0,
            primed: false,
            ran_empty,
        }
    }

    fn run_empty(&mut self) {
        self.primed = false;
        self.curr = 0.0;
        self.next = 0.0;
        self.ran_empty.fetch_add(1, Ordering::Relaxed);
    }

    fn next_sample(&mut self, rx: &mut ringbuf::HeapCons<f32>) -> f32 {
        if !self.primed {
            if rx.occupied_len() < VOICE_FRAME_SAMPLES {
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
                    self.run_empty();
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
                    self.run_empty();
                    break;
                }
            }
        }
        out
    }
}

struct InputState {
    muted: Option<Arc<AtomicBool>>,
    gain: f32,
    resampler: InputResampler,
    tx: ringbuf::HeapProd<f32>,
}

fn input_stream<T, F>(
    dev: &cpal::Device,
    cfg: &StreamConfig,
    channels: usize,
    state: InputState,
    to_f32: F,
) -> Option<Stream>
where
    T: cpal::SizedSample + Copy + 'static,
    F: Fn(T) -> f32 + Copy + Send + 'static,
{
    let InputState {
        muted,
        gain,
        mut resampler,
        mut tx,
    } = state;
    dev.build_input_stream(
        cfg,
        move |data: &[T], _| {
            if muted.as_ref().is_some_and(|m| m.load(Ordering::Relaxed)) {
                return;
            }
            for frame in data.chunks(channels) {
                let sum: f32 = frame.iter().copied().map(to_f32).sum();
                resampler.push_sample(sum / channels as f32 * gain, &mut tx);
            }
        },
        |_| {},
        None,
    )
    .ok()
}

#[cfg(target_os = "linux")]
fn shortest_buffer(
    cfg: &cpal::SupportedStreamConfig,
    opens: impl Fn(&StreamConfig) -> bool,
) -> cpal::BufferSize {
    let fifty_ms = cfg.sample_rate().0 / 20;
    [fifty_ms, 2_048]
        .map(cpal::BufferSize::Fixed)
        .into_iter()
        .find(|&buffer_size| {
            let mut trial: StreamConfig = cfg.clone().into();
            trial.buffer_size = buffer_size;
            opens(&trial)
        })
        .unwrap_or(cpal::BufferSize::Default)
}

fn open_input(
    dev: &cpal::Device,
    cfg: cpal::SupportedStreamConfig,
    muted: Option<Arc<AtomicBool>>,
    gain: f32,
    tx: ringbuf::HeapProd<f32>,
) -> Option<Stream> {
    let channels = cfg.channels().max(1) as usize;
    let resampler = InputResampler::new(cfg.sample_rate().0, SAMPLE_RATE_HZ);
    let format = cfg.sample_format();
    #[cfg(target_os = "linux")]
    let buffer_size = shortest_buffer(&cfg, |trial| {
        dev.build_input_stream_raw(trial, format, |_, _| {}, |_| {}, None)
            .is_ok()
    });
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut stream_cfg: StreamConfig = cfg.into();
    #[cfg(target_os = "linux")]
    {
        stream_cfg.buffer_size = buffer_size;
    }
    let state = InputState {
        muted,
        gain,
        resampler,
        tx,
    };
    match format {
        SampleFormat::F32 => input_stream(dev, &stream_cfg, channels, state, |s: f32| s),
        SampleFormat::I16 => input_stream(dev, &stream_cfg, channels, state, |s: i16| {
            s as f32 / 32768.0
        }),
        SampleFormat::I32 => input_stream(dev, &stream_cfg, channels, state, |s: i32| {
            s as f32 / 2_147_483_648.0
        }),
        SampleFormat::U16 => input_stream(dev, &stream_cfg, channels, state, |s: u16| {
            (s as f32 - 32768.0) / 32768.0
        }),
        _ => None,
    }
}

#[cfg(not(target_os = "android"))]
struct OutputState {
    resampler: OutputResampler,
    rx: ringbuf::HeapCons<f32>,
}

#[cfg(not(target_os = "android"))]
fn output_stream<T, F>(
    dev: &cpal::Device,
    cfg: &StreamConfig,
    channels: usize,
    state: OutputState,
    from_f32: F,
) -> Option<Stream>
where
    T: cpal::SizedSample + Copy + 'static,
    F: Fn(f32) -> T + Send + 'static,
{
    let OutputState {
        mut resampler,
        mut rx,
    } = state;
    dev.build_output_stream(
        cfg,
        move |data: &mut [T], _| {
            for frame in data.chunks_mut(channels) {
                let sample = from_f32(resampler.next_sample(&mut rx).clamp(-1.0, 1.0));
                frame.fill(sample);
            }
        },
        |_| {},
        None,
    )
    .ok()
}

#[cfg(not(target_os = "android"))]
fn open_output(
    dev: &cpal::Device,
    cfg: cpal::SupportedStreamConfig,
    ran_empty: Arc<AtomicUsize>,
    rx: ringbuf::HeapCons<f32>,
) -> Option<Stream> {
    let channels = cfg.channels().max(1) as usize;
    let resampler = OutputResampler::new(SAMPLE_RATE_HZ, cfg.sample_rate().0, ran_empty);
    let format = cfg.sample_format();
    #[cfg(target_os = "linux")]
    let buffer_size = shortest_buffer(&cfg, |trial| {
        dev.build_output_stream_raw(trial, format, |_, _| {}, |_| {}, None)
            .is_ok()
    });
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut stream_cfg: StreamConfig = cfg.into();
    #[cfg(target_os = "linux")]
    {
        stream_cfg.buffer_size = buffer_size;
    }
    let state = OutputState { resampler, rx };
    match format {
        SampleFormat::F32 => output_stream(dev, &stream_cfg, channels, state, |s: f32| s),
        SampleFormat::I16 => output_stream(dev, &stream_cfg, channels, state, |s: f32| {
            (s * 32767.0) as i16
        }),
        SampleFormat::I32 => output_stream(dev, &stream_cfg, channels, state, |s: f32| {
            (s * 2_147_483_647.0) as i32
        }),
        SampleFormat::U16 => output_stream(dev, &stream_cfg, channels, state, |s: f32| {
            (s * 32767.0 + 32768.0) as u16
        }),
        _ => None,
    }
}

fn pop_voice_frame(rx: &mut ringbuf::HeapCons<f32>) -> Option<[f32; VOICE_FRAME_SAMPLES]> {
    if rx.occupied_len() < VOICE_FRAME_SAMPLES {
        return None;
    }
    let mut frame = [0.0f32; VOICE_FRAME_SAMPLES];
    let _ = rx.pop_slice(&mut frame);
    Some(frame)
}

struct SpeakerLead {
    frames: usize,
    seen_empty: usize,
    calm_since: Instant,
}

impl SpeakerLead {
    const SMALLEST: usize = 2;
    const LARGEST: usize = 6;
    const CALM: Duration = Duration::from_secs(20);

    fn new(now: Instant) -> Self {
        Self {
            frames: Self::SMALLEST,
            seen_empty: 0,
            calm_since: now,
        }
    }

    fn update(&mut self, ran_empty: usize, now: Instant) -> usize {
        if ran_empty != self.seen_empty {
            self.seen_empty = ran_empty;
            self.calm_since = now;
            self.frames = (self.frames + 1).min(Self::LARGEST);
        } else if now.duration_since(self.calm_since) >= Self::CALM {
            self.calm_since = now;
            self.frames = (self.frames - 1).max(Self::SMALLEST);
        }
        self.frames
    }
}

#[cfg(target_os = "android")]
use phone_sound::run as run_sound_devices;

#[cfg(not(target_os = "android"))]
fn run_sound_devices(
    muted: Arc<AtomicBool>,
    ran_empty: Arc<AtomicUsize>,
    mic_tx: ringbuf::HeapProd<f32>,
    spk_rx: ringbuf::HeapCons<f32>,
    until_dropped: &mpsc::Receiver<()>,
) {
    let host = cpal::default_host();
    let out_stream = host.default_output_device().and_then(|dev| {
        let cfg = dev.default_output_config().ok()?;
        open_output(&dev, cfg, ran_empty, spk_rx)
    });
    if let Some(ref s) = out_stream {
        let _ = s.play();
    }
    let in_stream = host.default_input_device().and_then(|dev| {
        let cfg = dev.default_input_config().ok()?;
        open_input(&dev, cfg, Some(muted), 1.0, mic_tx)
    });
    if let Some(ref s) = in_stream {
        let _ = s.play();
    }
    let _ = until_dropped.recv();
}

pub struct LockFreeAudioEngine {
    mic_rx: Option<ringbuf::HeapCons<f32>>,
    spk_tx: Option<ringbuf::HeapProd<f32>>,
    ran_empty: Arc<AtomicUsize>,
    lead: SpeakerLead,
    shaky_network: AtomicBool,
    keep_open: Option<mpsc::Sender<()>>,
    handle: Option<JoinHandle<()>>,
    pub muted: Arc<AtomicBool>,
}

impl LockFreeAudioEngine {
    pub fn start(muted: Arc<AtomicBool>) -> Self {
        let (mic_tx, mic_rx) = HeapRb::<f32>::new(VOICE_FRAME_SAMPLES * 24).split();
        let (spk_tx, spk_rx) = HeapRb::<f32>::new(VOICE_FRAME_SAMPLES * 24).split();
        let ran_empty = Arc::new(AtomicUsize::new(0));
        let (keep_open, until_dropped) = mpsc::channel();

        let previous_closed = wait_until_closed(&CLOSING_SOUND);
        let muted_bg = Arc::clone(&muted);
        let empty_bg = Arc::clone(&ran_empty);
        let handle = thread::spawn(move || {
            previous_closed();
            run_sound_devices(muted_bg, empty_bg, mic_tx, spk_rx, &until_dropped);
        });

        Self {
            mic_rx: Some(mic_rx),
            spk_tx: Some(spk_tx),
            ran_empty,
            lead: SpeakerLead::new(Instant::now()),
            shaky_network: AtomicBool::new(false),
            keep_open: Some(keep_open),
            handle: Some(handle),
            muted,
        }
    }

    pub fn set_network_jitter_ms(&self, jitter_ms: u16) {
        self.shaky_network.store(jitter_ms >= 70, Ordering::Relaxed);
    }

    pub fn wanted_playback_frames(&mut self, now: Instant) -> usize {
        let Some(tx) = self.spk_tx.as_ref() else {
            return 0;
        };
        let extra = usize::from(self.shaky_network.load(Ordering::Relaxed));
        let lead = self
            .lead
            .update(self.ran_empty.load(Ordering::Relaxed), now)
            + extra;
        (lead * VOICE_FRAME_SAMPLES)
            .saturating_sub(tx.occupied_len())
            .div_ceil(VOICE_FRAME_SAMPLES)
    }

    pub fn pop_20ms_capture(&mut self) -> Option<[f32; VOICE_FRAME_SAMPLES]> {
        let rx = self.mic_rx.as_mut()?;
        while rx.occupied_len() > VOICE_FRAME_SAMPLES * 6 {
            rx.skip(VOICE_FRAME_SAMPLES);
        }
        pop_voice_frame(rx)
    }

    pub fn push_playback(&mut self, samples: &[f32]) {
        if let Some(ref mut tx) = self.spk_tx {
            for &s in samples {
                let _ = tx.try_push(s.clamp(-1.0, 1.0));
            }
        }
    }
}

impl Drop for LockFreeAudioEngine {
    fn drop(&mut self) {
        self.keep_open = None;
        close_in_background(&CLOSING_SOUND, self.handle.take());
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
        let (tx, rx) = HeapRb::<f32>::new(VOICE_FRAME_SAMPLES * 8).split();
        let stream = host.default_output_device().and_then(|dev| {
            let cfg = dev.default_output_config().ok()?;
            open_input(&dev, cfg, None, 0.85, tx)
        });
        let active = stream.as_ref().is_some_and(|s| s.play().is_ok());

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
        let limit = VOICE_FRAME_SAMPLES * 3;
        while rx.occupied_len() > limit {
            let excess = rx.occupied_len() - limit;
            rx.skip(excess);
        }
        pop_voice_frame(rx)
    }
}

#[cfg(not(target_os = "android"))]
fn run_camera(
    latest: &Mutex<Option<YuvI420Frame>>,
    wanted: &Mutex<(usize, usize, u8)>,
    active: &AtomicBool,
    stop: &AtomicBool,
) {
    while !stop.load(Ordering::Relaxed) {
        film_until_lost(latest, wanted, active, stop);
        active.store(false, Ordering::Relaxed);
        sleep_interruptible(Duration::from_secs(2), stop);
    }
}

#[cfg(not(target_os = "android"))]
fn film_until_lost(
    latest: &Mutex<Option<YuvI420Frame>>,
    wanted: &Mutex<(usize, usize, u8)>,
    active: &AtomicBool,
    stop: &AtomicBool,
) {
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
        if stop.load(Ordering::Relaxed) {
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

    active.store(true, Ordering::Relaxed);
    let mut row_scratch = Vec::new();
    let mut x_lut = Vec::new();
    let mut last_converted = Instant::now() - Duration::from_secs(1);

    while !stop.load(Ordering::Relaxed) {
        let mut frame = match cameras::next_frame(&camera, Duration::from_millis(40)) {
            Ok(frame) => frame,
            Err(cameras::Error::Timeout) => continue,
            Err(_) => return,
        };
        while let Some(Ok(newer)) = cameras::try_next_frame(&camera) {
            frame = newer;
        }
        let (dst_w, dst_h, fps) = wanted.lock().map(|g| *g).unwrap_or((640, 360, 30));
        let capture_fps = fps.max(30);
        let min_interval = Duration::from_millis((1000 / capture_fps as u64).saturating_sub(6));
        let now = Instant::now();
        if now.duration_since(last_converted) < min_interval {
            continue;
        }
        let Ok(rgb) = cameras::to_rgb8(&frame) else {
            continue;
        };
        let src_w = frame.width as usize;
        let src_h = frame.height as usize;
        if src_w < 2 || src_h < 2 || rgb.len() < src_w * src_h * 3 {
            continue;
        }
        let yuv = rgb8_crop_bilinear_to_yuv_i420_scratch(
            &rgb,
            src_w,
            src_h,
            dst_w,
            dst_h,
            &mut row_scratch,
            &mut x_lut,
        );
        if let Ok(mut slot) = latest.lock() {
            *slot = Some(yuv);
        }
        last_converted = now;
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

        let previous_closed = wait_until_closed(&CLOSING_CAMERA);
        let handle = thread::spawn(move || {
            previous_closed();
            #[cfg(target_os = "android")]
            phone_camera::run(&latest_bg, &target_bg, &active_bg, &stop_bg);
            #[cfg(not(target_os = "android"))]
            run_camera(&latest_bg, &target_bg, &active_bg, &stop_bg);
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

    pub fn switch_camera(&self) {
        #[cfg(target_os = "android")]
        phone_camera::request_switch();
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
        close_in_background(&CLOSING_CAMERA, self.handle.take());
    }
}

#[cfg(not(target_os = "android"))]
enum ActiveSource {
    Monitor(Monitor),
    Window(Window, u32),
}

#[cfg(not(target_os = "android"))]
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

#[cfg(not(target_os = "android"))]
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
    #[cfg(target_os = "android")]
    android_id: u64,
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

        #[cfg(target_os = "android")]
        {
            let _ = target;
            let android_id = phone_screen::start(
                Arc::clone(&latest),
                Arc::clone(&target_cfg),
                Arc::clone(&active),
                Arc::clone(&ended),
                Arc::clone(&force_next),
                target_width,
                target_height,
            );
            return Self {
                latest,
                target_cfg,
                active,
                ended,
                force_next,
                stop,
                android_id,
            };
        }

        #[cfg(not(target_os = "android"))]
        {
            let latest_bg = Arc::clone(&latest);
            let target_bg = Arc::clone(&target_cfg);
            let active_bg = Arc::clone(&active);
            let ended_bg = Arc::clone(&ended);
            let force_bg = Arc::clone(&force_next);
            let stop_bg = Arc::clone(&stop);

            thread::spawn(move || {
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
                let mut row_scratch = Vec::new();
                let mut x_lut = Vec::new();
                let mut last_hash: Option<u64> = None;
                let mut last_pushed = Instant::now() - Duration::from_secs(5);
                let mut miss_count = 0u8;

                while !stop_bg.load(Ordering::Relaxed) {
                    let tick_start = Instant::now();
                    let (dst_w, dst_h, fps) =
                        target_bg.lock().map(|g| *g).unwrap_or((1280, 720, 12));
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
                            let hash =
                                fast_sample_hash(&raw) ^ ((src_w as u64) << 32) ^ (src_h as u64);
                            let forced = force_bg.swap(false, Ordering::AcqRel);
                            let changed = last_hash != Some(hash);
                            let periodic = tick_start.duration_since(last_pushed)
                                >= Duration::from_millis(1_100);

                            if forced || changed || periodic {
                                let yuv = rgba8_fit_bilinear_to_yuv_i420_scratch(
                                    &raw,
                                    src_w,
                                    src_h,
                                    dst_w,
                                    dst_h,
                                    &mut row_scratch,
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
            }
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
        #[cfg(target_os = "android")]
        return phone_screen::take_latest(&self.latest, &self.force_next);

        #[cfg(not(target_os = "android"))]
        self.latest.lock().ok().and_then(|mut g| g.take())
    }
}

impl Drop for ScreenCapture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        #[cfg(target_os = "android")]
        phone_screen::stop(self.android_id);
    }
}

fn fast_sample_hash(bytes: &[u8]) -> u64 {
    let step = (bytes.len() / 2048).max(1);
    bytes
        .iter()
        .step_by(step)
        .fold(0xcbf2_9ce4_8422_2325u64, |h, &b| {
            (h ^ b as u64).wrapping_mul(0x0000_0100_0000_01b3)
        })
}

pub fn rgb8_crop_bilinear_to_yuv_i420(
    rgb: &[u8],
    src_w: usize,
    src_h: usize,
    dst_w: usize,
    dst_h: usize,
) -> YuvI420Frame {
    let mut row_scratch = Vec::new();
    let mut x_lut = Vec::new();
    rgb8_crop_bilinear_to_yuv_i420_scratch(
        rgb,
        src_w,
        src_h,
        dst_w,
        dst_h,
        &mut row_scratch,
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
    let mut row_scratch = Vec::new();
    let mut x_lut = Vec::new();
    rgba8_fit_bilinear_to_yuv_i420_scratch(
        rgba,
        src_w,
        src_h,
        dst_w,
        dst_h,
        &mut row_scratch,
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
    let uv_w = dst_w / 2;
    let uv_h = dst_h / 2;
    let mut y_plane = vec![0u8; dst_w * dst_h];
    let mut u_plane = vec![128u8; uv_w * uv_h];
    let mut v_plane = vec![128u8; uv_w * uv_h];

    for dy in 0..dst_h {
        let row = ((crop_y + dy) * src_w + crop_x) * 3;
        write_y_row(
            &rgb[row..row + dst_w * 3],
            &mut y_plane[dy * dst_w..][..dst_w],
        );
    }

    for uy in 0..uv_h {
        let row0 = ((crop_y + uy * 2) * src_w + crop_x) * 3;
        let row1 = row0 + src_w * 3;
        write_uv_row(
            &rgb[row0..row0 + dst_w * 3],
            &rgb[row1..row1 + dst_w * 3],
            &mut u_plane[uy * uv_w..][..uv_w],
            &mut v_plane[uy * uv_w..][..uv_w],
        );
    }

    YuvI420Frame {
        width: dst_w,
        height: dst_h,
        y: y_plane,
        u: u_plane,
        v: v_plane,
    }
}

#[derive(Clone, Copy)]
struct ScaleSpec {
    bpp: usize,
    src_x: usize,
    src_y: usize,
    src_w: usize,
    src_h: usize,
    dst_x: usize,
    dst_y: usize,
    dst_w: usize,
    dst_h: usize,
    out_w: usize,
    out_h: usize,
    fill: Option<[u8; 3]>,
}

fn scale_rgb_row_bilinear(
    src: &[u8],
    src_w: usize,
    src_h: usize,
    spec: &ScaleSpec,
    row_y: usize,
    x_lut: &[(usize, usize, i32)],
    out_row: &mut [u8],
) {
    if let Some(fill) = spec.fill {
        for px in out_row.as_chunks_mut::<3>().0 {
            px.copy_from_slice(&fill);
        }
    }
    if row_y < spec.dst_y || row_y >= spec.dst_y + spec.dst_h {
        return;
    }
    let dy = row_y - spec.dst_y;
    let scale_y = spec.src_h as f32 / spec.dst_h as f32;
    let max_sy = src_h - 1;
    let fy = spec.src_y as f32 + (dy as f32 + 0.5) * scale_y - 0.5;
    let y0 = (fy.floor().max(0.0) as usize).min(max_sy);
    let y1 = (y0 + 1).min(max_sy);
    let wy = ((fy - y0 as f32).clamp(0.0, 1.0) * 256.0) as i32;
    let iwy = 256 - wy;

    let src_stride = src_w * spec.bpp;
    let row0 = y0 * src_stride;
    let row1 = y1 * src_stride;
    let out_base = spec.dst_x * 3;
    let dst_row = &mut out_row[out_base..out_base + x_lut.len() * 3];
    for (px, &(x0_off, x1_off, wx)) in dst_row.as_chunks_mut::<3>().0.iter_mut().zip(x_lut) {
        let iwx = 256 - wx;
        let i00 = row0 + x0_off;
        let i10 = row0 + x1_off;
        let i01 = row1 + x0_off;
        let i11 = row1 + x1_off;

        for (ch, out) in px.iter_mut().enumerate() {
            let top = src[i00 + ch] as i32 * iwx + src[i10 + ch] as i32 * wx;
            let bot = src[i01 + ch] as i32 * iwx + src[i11 + ch] as i32 * wx;
            *out = ((top * iwy + bot * wy + 32768) >> 16) as u8;
        }
    }
}

#[inline]
fn write_y_row(rgb_row: &[u8], y_row: &mut [u8]) {
    for (px, out) in rgb_row.as_chunks::<3>().0.iter().zip(y_row.iter_mut()) {
        let y = ((66 * px[0] as i32 + 129 * px[1] as i32 + 25 * px[2] as i32 + 128) >> 8) + 16;
        *out = y.clamp(16, 235) as u8;
    }
}

#[inline]
fn write_uv_row(rgb_even: &[u8], rgb_odd: &[u8], u_row: &mut [u8], v_row: &mut [u8]) {
    for (((even, odd), u_out), v_out) in rgb_even
        .as_chunks::<6>()
        .0
        .iter()
        .zip(rgb_odd.as_chunks::<6>().0.iter())
        .zip(u_row.iter_mut())
        .zip(v_row.iter_mut())
    {
        let r = (even[0] as i32 + even[3] as i32 + odd[0] as i32 + odd[3] as i32 + 2) >> 2;
        let g = (even[1] as i32 + even[4] as i32 + odd[1] as i32 + odd[4] as i32 + 2) >> 2;
        let b = (even[2] as i32 + even[5] as i32 + odd[2] as i32 + odd[5] as i32 + 2) >> 2;
        let u = ((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128;
        let v = ((112 * r - 94 * g - 18 * b + 128) >> 8) + 128;
        *u_out = u.clamp(16, 240) as u8;
        *v_out = v.clamp(16, 240) as u8;
    }
}

fn scale_rgb_bilinear_to_yuv_i420(
    src: &[u8],
    src_w: usize,
    src_h: usize,
    spec: ScaleSpec,
    row_rgb: &mut Vec<u8>,
    x_lut: &mut Vec<(usize, usize, i32)>,
) -> YuvI420Frame {
    let uv_w = spec.out_w / 2;
    let uv_h = spec.out_h / 2;
    let mut y_plane = vec![0u8; spec.out_w * spec.out_h];
    let mut u_plane = vec![128u8; uv_w * uv_h];
    let mut v_plane = vec![128u8; uv_w * uv_h];

    let scale_x = spec.src_w as f32 / spec.dst_w as f32;
    let max_sx = src_w - 1;
    x_lut.clear();
    x_lut.reserve(spec.dst_w);
    for dx in 0..spec.dst_w {
        let fx = spec.src_x as f32 + (dx as f32 + 0.5) * scale_x - 0.5;
        let x0 = (fx.floor().max(0.0) as usize).min(max_sx);
        let x1 = (x0 + 1).min(max_sx);
        let wx = ((fx - x0 as f32).clamp(0.0, 1.0) * 256.0) as i32;
        x_lut.push((x0 * spec.bpp, x1 * spec.bpp, wx));
    }

    let row_len = spec.out_w * 3;
    row_rgb.resize(row_len * 2, 0);
    let (row_even, row_odd) = row_rgb.split_at_mut(row_len);

    for uy in 0..uv_h {
        let row_y = uy * 2;
        scale_rgb_row_bilinear(src, src_w, src_h, &spec, row_y, x_lut, row_even);
        scale_rgb_row_bilinear(src, src_w, src_h, &spec, row_y + 1, x_lut, row_odd);
        write_y_row(row_even, &mut y_plane[row_y * spec.out_w..][..spec.out_w]);
        write_y_row(
            row_odd,
            &mut y_plane[(row_y + 1) * spec.out_w..][..spec.out_w],
        );
        write_uv_row(
            row_even,
            row_odd,
            &mut u_plane[uy * uv_w..][..uv_w],
            &mut v_plane[uy * uv_w..][..uv_w],
        );
    }
    if spec.out_h % 2 == 1 {
        let row_y = spec.out_h - 1;
        scale_rgb_row_bilinear(src, src_w, src_h, &spec, row_y, x_lut, row_even);
        write_y_row(row_even, &mut y_plane[row_y * spec.out_w..][..spec.out_w]);
    }

    YuvI420Frame {
        width: spec.out_w,
        height: spec.out_h,
        y: y_plane,
        u: u_plane,
        v: v_plane,
    }
}

fn rgb8_crop_bilinear_to_yuv_i420_scratch(
    rgb: &[u8],
    src_w: usize,
    src_h: usize,
    dst_w: usize,
    dst_h: usize,
    row_rgb: &mut Vec<u8>,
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

    scale_rgb_bilinear_to_yuv_i420(
        rgb,
        src_w,
        src_h,
        ScaleSpec {
            bpp: 3,
            src_x: crop_x,
            src_y: crop_y,
            src_w: crop_w,
            src_h: crop_h,
            dst_x: 0,
            dst_y: 0,
            dst_w,
            dst_h,
            out_w: dst_w,
            out_h: dst_h,
            fill: None,
        },
        row_rgb,
        x_lut,
    )
}

fn rgba8_fit_bilinear_to_yuv_i420_scratch(
    rgba: &[u8],
    src_w: usize,
    src_h: usize,
    dst_w: usize,
    dst_h: usize,
    row_rgb: &mut Vec<u8>,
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

    scale_rgb_bilinear_to_yuv_i420(
        rgba,
        src_w,
        src_h,
        ScaleSpec {
            bpp: 4,
            src_x: 0,
            src_y: 0,
            src_w,
            src_h,
            dst_x: off_x,
            dst_y: off_y,
            dst_w: fit_w,
            dst_h: fit_h,
            out_w: dst_w,
            out_h: dst_h,
            fill: Some([14, 15, 17]),
        },
        row_rgb,
        x_lut,
    )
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
        Ok(Self {
            profile,
            enc,
            gop_size: video_gop_size(profile),
            frames_encoded: 0,
        })
    }

    pub fn reconfigure(&mut self, next: VideoProfile) {
        if self.profile == next {
            return;
        }
        let Ok(fresh) = build_h264_encoder(next) else {
            return;
        };
        self.profile = next;
        self.enc = fresh;
        self.gop_size = video_gop_size(next);
        self.frames_encoded = 0;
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

fn video_gop_size(profile: VideoProfile) -> u32 {
    if profile.tier >= 4 {
        (profile.fps as u32 * 3).max(24)
    } else {
        (profile.fps as u32 * 2).max(20)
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
        self.try_decode(access_unit).ok().flatten()
    }

    fn try_decode(&mut self, access_unit: &[u8]) -> Result<Option<YuvI420Frame>, MediaError> {
        let picture = self
            .dec
            .decode(access_unit)
            .map_err(|_| MediaError::H264Failure)?;
        Ok(picture.map(|f| YuvI420Frame {
            width: f.width,
            height: f.height,
            y: f.y,
            u: f.u,
            v: f.v,
        }))
    }
}

pub fn yuv_i420_to_rgba_into(frame: &YuvI420Frame, rgba: &mut [u8]) {
    let w = frame.width;
    let h = frame.height;
    let half_w = w / 2;

    for row in 0..h {
        let y_row = &frame.y[row * w..(row + 1) * w];
        let uv_row = (row >> 1) * half_w;
        let out_row = &mut rgba[row * w * 4..(row + 1) * w * 4];
        for (pair_idx, (y_pair, out_pair)) in y_row.chunks(2).zip(out_row.chunks_mut(8)).enumerate()
        {
            let u_val = frame.u[uv_row + pair_idx] as i32 - 128;
            let v_val = frame.v[uv_row + pair_idx] as i32 - 128;
            let r_term = 409 * v_val + 128;
            let g_term = -100 * u_val - 208 * v_val + 128;
            let b_term = 516 * u_val + 128;
            for (&y, px) in y_pair.iter().zip(out_pair.chunks_mut(4)) {
                let luma = 298 * (y as i32 - 16).max(0);
                px[0] = ((luma + r_term) >> 8).clamp(0, 255) as u8;
                px[1] = ((luma + g_term) >> 8).clamp(0, 255) as u8;
                px[2] = ((luma + b_term) >> 8).clamp(0, 255) as u8;
                px[3] = 255;
            }
        }
    }
}

pub fn yuv_i420_to_rgba(frame: &YuvI420Frame) -> Vec<u8> {
    let mut rgba = vec![255u8; frame.width * frame.height * 4];
    yuv_i420_to_rgba_into(frame, &mut rgba);
    rgba
}

pub(crate) struct PicturePacer {
    due: Option<Instant>,
}

impl PicturePacer {
    pub(crate) const fn new() -> Self {
        Self { due: None }
    }

    pub(crate) fn accept(&mut self, now: Instant, fps: u8, forced: bool) -> bool {
        let period = Duration::from_micros(100_000_000 / (u64::from(fps.max(1)) * 105));
        let slack = (period / 3).min(PACER_SLACK);
        if !forced && self.due.is_some_and(|due| now + slack < due) {
            return false;
        }
        self.due = Some(match self.due {
            Some(due) if !forced && due + period >= now => due + period,
            _ => now + period,
        });
        true
    }
}

const fn picture_effort(thermal: ThermalTier) -> ThermalTier {
    match thermal {
        ThermalTier::Nominal if cfg!(target_os = "android") => ThermalTier::WarmOrLowBattery,
        other => other,
    }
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

        thread::spawn(move || {
            let mut enhancer = LocalCameraEnhancer::new();
            let mut frame_id = 0u32;
            let mut ema_ms = 6.0f32;
            let mut pacer = PicturePacer::new();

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
                    let effort = picture_effort(job.thermal);
                    let _ = enhancer.process_in_place(&mut job.frame, 100, effort);
                }

                if gen_bg.load(Ordering::Acquire) != job.gen_id {
                    continue;
                }

                let unsent = out_bg.lock().map_or(0, |q| q.len());
                let encode_now = job.should_encode
                    && unsent < MOST_UNSENT_FRAMES
                    && pacer.accept(started, job.profile.fps, kf_bg.load(Ordering::Acquire));
                let shown = if encode_now {
                    let shown = job.frame.clone();
                    let mut effective_profile = job.profile;
                    effective_profile.width = job.frame.width;
                    effective_profile.height = job.frame.height;
                    encoder.reconfigure(effective_profile);
                    if kf_bg.swap(false, Ordering::AcqRel) {
                        encoder.force_keyframe();
                    }
                    let enc_start = Instant::now();
                    let au = encoder.encode_frame(job.frame);
                    if !au.is_empty() && gen_bg.load(Ordering::Acquire) == job.gen_id {
                        frame_id = frame_id.wrapping_add(1);
                        let chunks = chunk_compressed_frame(frame_id, &au);
                        if !chunks.is_empty()
                            && let Ok(mut q) = out_bg.lock()
                        {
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
                    shown
                } else {
                    job.frame
                };
                let rgba = yuv_i420_to_rgba(&shown);
                if gen_bg.load(Ordering::Acquire) == job.gen_id
                    && let Ok(mut prev) = preview_bg.lock()
                {
                    *prev = Some((
                        job.gen_id,
                        DecodedRgbaFrame {
                            width: shown.width,
                            height: shown.height,
                            rgba,
                        },
                    ));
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
    }
}

fn is_h264_keyframe(au: &[u8]) -> bool {
    let mut i = 0usize;
    while i + 3 < au.len() {
        if au[i] == 0 && au[i + 1] == 0 {
            let nal_pos = if au[i + 2] == 1 {
                Some(i + 3)
            } else if i + 4 < au.len() && au[i + 2] == 0 && au[i + 3] == 1 {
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

struct PendingDecode {
    peer_id: u16,
    gen_id: u32,
    tier: u8,
    is_keyframe: bool,
    au: Vec<u8>,
}

struct DecodeQueue {
    pending: VecDeque<PendingDecode>,
    peer_gens: HashMap<u16, u32>,
    last_frame: HashMap<u16, u32>,
    broken: HashSet<u16>,
    remove_peers: Vec<u16>,
    stop: bool,
}

pub struct VideoDecodeWorker {
    queue: Arc<(Mutex<DecodeQueue>, Condvar)>,
    decoded_out: Arc<Mutex<DecodedFramesMap>>,
    decode_ms_x10: Arc<AtomicU32>,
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
                broken: HashSet::new(),
                remove_peers: Vec::new(),
                stop: false,
            }),
            Condvar::new(),
        ));
        let decoded_out = Arc::new(Mutex::new(HashMap::new()));

        let decode_ms_x10 = Arc::new(AtomicU32::new(50));

        let q_bg = Arc::clone(&queue);
        let out_bg = Arc::clone(&decoded_out);
        let decode_ms_bg = Arc::clone(&decode_ms_x10);

        thread::spawn(move || {
            let mut decoders: HashMap<u16, (u8, H264VideoDecoder)> = HashMap::new();
            let mut last_shown: HashMap<u16, Instant> = HashMap::new();
            let mut decode_ms = 5.0f32;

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
                    last_shown.remove(&peer_id);
                    if let Ok(mut out) = out_bg.lock() {
                        out.remove(&peer_id);
                    }
                }

                if let Some(PendingDecode {
                    peer_id,
                    gen_id: item_gen,
                    tier,
                    au,
                    ..
                }) = item
                {
                    let reset_needed = decoders
                        .get(&peer_id)
                        .is_none_or(|(old_tier, _)| *old_tier != tier);
                    if reset_needed {
                        decoders.insert(peer_id, (tier, H264VideoDecoder::new()));
                    }
                    let started = Instant::now();
                    let decoded = decoders
                        .get_mut(&peer_id)
                        .map_or(Ok(None), |(_, dec)| dec.try_decode(&au));
                    if decoded.is_err()
                        && let Ok(mut guard) = q_bg.0.lock()
                        && !guard
                            .pending
                            .iter()
                            .any(|p| p.peer_id == peer_id && p.is_keyframe)
                    {
                        guard.broken.insert(peer_id);
                    }
                    let decoded = decoded.ok().flatten();
                    decode_ms = decode_ms * 0.9 + started.elapsed().as_secs_f32() * 1000.0 * 0.1;
                    decode_ms_bg.store((decode_ms * 10.0) as u32, Ordering::Relaxed);
                    let newer_waits = q_bg
                        .0
                        .lock()
                        .is_ok_and(|g| g.pending.iter().any(|p| p.peer_id == peer_id));
                    let just_shown = last_shown
                        .get(&peer_id)
                        .is_some_and(|at| at.elapsed() < SHORTEST_PICTURE_GAP);
                    if !(newer_waits && just_shown)
                        && let Some(yuv) = decoded
                    {
                        last_shown.insert(peer_id, Instant::now());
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
            decode_ms_x10,
        }
    }

    pub fn submit(&self, peer_id: u16, stream_tier: u8, frame_id: u32, au: Vec<u8>) -> bool {
        let is_kf = is_h264_keyframe(&au);
        let (lock, cvar) = &*self.queue;
        let mut broken = false;
        if let Ok(mut guard) = lock.lock() {
            let gen_id = *guard.peer_gens.entry(peer_id).or_insert(0);
            if !is_kf {
                let Some(last) = guard.last_frame.get(&peer_id).copied() else {
                    return true;
                };
                if frame_id <= last && last - frame_id <= 8 {
                    return false;
                } else if frame_id > last.saturating_add(1) {
                    guard.broken.insert(peer_id);
                }
            }
            let backlog = guard
                .pending
                .iter()
                .filter(|p| p.peer_id == peer_id)
                .count();
            let decode_ms = self.decode_ms_x10.load(Ordering::Relaxed) as f32 * 0.1;
            let too_far_behind = backlog >= MOST_PENDING_DECODES
                || backlog as f32 * decode_ms > LONGEST_DECODE_BACKLOG_MS;
            if is_kf {
                guard.pending.retain(|p| p.peer_id != peer_id);
                guard.broken.remove(&peer_id);
            } else if too_far_behind {
                guard
                    .pending
                    .retain(|p| p.peer_id != peer_id || p.is_keyframe);
                guard.broken.insert(peer_id);
            }
            broken = guard.broken.contains(&peer_id);
            guard.pending.push_back(PendingDecode {
                peer_id,
                gen_id,
                tier: stream_tier,
                is_keyframe: is_kf,
                au,
            });
            guard.last_frame.insert(peer_id, frame_id);
            cvar.notify_one();
        }
        broken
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
            guard.broken.remove(&peer_id);
            guard.pending.retain(|p| p.peer_id != peer_id);
            guard.remove_peers.push(peer_id);
            cvar.notify_one();
        }
        if let Ok(mut out) = self.decoded_out.lock() {
            out.remove(&peer_id);
        }
    }

    pub fn drain_decoded(&self) -> Vec<(u16, bool, DecodedRgbaFrame)> {
        let queue = self.queue.0.lock();
        let Ok(mut map) = self.decoded_out.lock() else {
            return Vec::new();
        };
        map.drain()
            .filter_map(|(id, (item_gen, is_scr, frame))| {
                let current = match &queue {
                    Ok(g) => g.peer_gens.get(&id).copied().unwrap_or(0),
                    Err(_) => 0,
                };
                (current == item_gen).then_some((id, is_scr, frame))
            })
            .collect()
    }
}

impl Drop for VideoDecodeWorker {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.queue;
        if let Ok(mut guard) = lock.lock() {
            guard.stop = true;
            cvar.notify_one();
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
    received: usize,
    chunks: Vec<Option<Vec<u8>>>,
    spares: Vec<repair::Spare>,
    updated_at: Instant,
    started_at: Instant,
}

pub struct FrameReassembler {
    latest_frame_id: u32,
    pending: HashMap<u32, PartialFrame>,
    completed: VecDeque<u32>,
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
            completed: VecDeque::new(),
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
            self.completed.clear();
        }
        if chunk_idx >= total_chunks {
            return Ok(None);
        }
        let Some(entry) = self.partial(frame_id, total_chunks, now) else {
            return Ok(None);
        };
        if entry.chunks[chunk_idx].is_none() {
            entry.chunks[chunk_idx] = Some(pkt[VIDEO_CHUNK_HEADER_LEN..].to_vec());
            entry.received += 1;
            entry.updated_at = now;
        }
        Ok(self.complete(frame_id))
    }

    pub fn push_spare(&mut self, pkt: &[u8], now: Instant) -> Option<(u32, Vec<u8>)> {
        let spare = repair::Spare::read(pkt)?;
        let frame_id = spare.frame_id;
        let entry = self.partial(frame_id, spare.pieces, now)?;
        if entry
            .spares
            .iter()
            .all(|known| known.number != spare.number)
        {
            entry.spares.push(spare);
            entry.updated_at = now;
        }
        self.complete(frame_id)
    }

    fn partial(
        &mut self,
        frame_id: u32,
        total_chunks: usize,
        now: Instant,
    ) -> Option<&mut PartialFrame> {
        let in_flight = self.pending.contains_key(&frame_id);
        let too_old = frame_id.saturating_add(PICTURES_IN_FLIGHT) < self.latest_frame_id;
        if !in_flight && (too_old || self.completed.contains(&frame_id))
            || total_chunks == 0
            || total_chunks > MOST_FRAME_CHUNKS
        {
            return None;
        }
        self.pending.retain(|&id, entry| {
            id.saturating_add(PICTURES_IN_FLIGHT) >= frame_id
                && now.duration_since(entry.updated_at) < Duration::from_millis(350)
        });
        let entry = self
            .pending
            .entry(frame_id)
            .or_insert_with(|| PartialFrame {
                received: 0,
                chunks: vec![None; total_chunks],
                spares: Vec::new(),
                updated_at: now,
                started_at: now,
            });
        (entry.chunks.len() == total_chunks).then_some(entry)
    }

    fn complete(&mut self, frame_id: u32) -> Option<(u32, Vec<u8>)> {
        let entry = self.pending.get_mut(&frame_id)?;
        let missing = entry.chunks.len() - entry.received;
        if missing > entry.spares.len() || !repair::rebuild(&mut entry.chunks, &entry.spares) {
            return None;
        }
        let whole = self.pending.remove(&frame_id)?;
        self.latest_frame_id = self.latest_frame_id.max(frame_id);
        self.completed.push_back(frame_id);
        while self.completed.len() > PICTURES_IN_FLIGHT as usize * 2 {
            self.completed.pop_front();
        }
        Some((
            frame_id,
            whole.chunks.into_iter().flatten().flatten().collect(),
        ))
    }

    pub fn has_begun(&self, frame_id: u32) -> bool {
        self.pending.contains_key(&frame_id) || self.completed.contains(&frame_id)
    }

    pub fn missing_since(&self, quiet: Duration, now: Instant) -> Vec<(u32, u16)> {
        self.pending
            .iter()
            .filter(|(_, entry)| now.duration_since(entry.updated_at) >= quiet)
            .flat_map(|(&id, entry)| {
                let missing = entry.chunks.iter().enumerate();
                missing
                    .filter(|(_, chunk)| chunk.is_none())
                    .map(move |(index, _)| (id, index as u16))
            })
            .collect()
    }

    pub fn missing_chunks(&self, now: Instant) -> Vec<(u32, u16, u16)> {
        let mut out = Vec::new();
        for (&id, entry) in &self.pending {
            if now.duration_since(entry.started_at) < Duration::from_millis(120) {
                continue;
            }
            for (idx, chunk) in entry.chunks.iter().enumerate() {
                if chunk.is_none() {
                    out.push((id, idx as u16, entry.chunks.len() as u16));
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn small_profile() -> VideoProfile {
        let mut profile = VideoProfile::low_restricted();
        (profile.width, profile.height) = (160, 96);
        profile
    }

    fn moving_picture(step: usize) -> YuvI420Frame {
        let (width, height) = (160, 96);
        let y = (0..width * height)
            .map(|i| {
                if i % width / 8 == step % 20 {
                    220
                } else {
                    60 + (i / width) as u8
                }
            })
            .collect();
        YuvI420Frame {
            width,
            height,
            y,
            u: vec![110; width * height / 4],
            v: vec![140; width * height / 4],
        }
    }

    fn wait_for(mut done: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            if done() {
                return true;
            }
            thread::sleep(Duration::from_millis(2));
        }
        false
    }

    #[test]
    fn frames_that_wait_to_be_sent_are_never_thrown_away() {
        let worker = VideoEncodeWorker::start(small_profile()).unwrap();
        let mut sent = Vec::new();
        for round in 0..3 {
            for step in 0..6 {
                worker.request_keyframe();
                worker.submit(
                    moving_picture(round * 6 + step),
                    small_profile(),
                    ThermalTier::Nominal,
                    false,
                    true,
                );
                assert!(wait_for(|| worker.take_local_preview().is_some()));
            }
            let mut waiting = Vec::new();
            assert!(wait_for(|| {
                waiting.extend(worker.drain_encoded());
                !waiting.is_empty()
            }));
            assert!(waiting.len() <= MOST_UNSENT_FRAMES + 1);
            sent.extend(waiting);
        }
        let ids: Vec<u32> = sent
            .iter()
            .map(|packet| u32::from_be_bytes(packet.chunks[0][..4].try_into().unwrap()))
            .collect();
        assert!(ids.windows(2).all(|pair| pair[1] == pair[0] + 1), "{ids:?}");
    }

    #[test]
    fn a_burst_of_frames_is_decoded_completely_and_in_order() {
        let mut encoder = H264VideoEncoder::new(small_profile()).unwrap();
        let worker = VideoDecodeWorker::start();
        let mut last = Vec::new();
        for step in 0..12 {
            let picture = moving_picture(step);
            last.clone_from(&picture.y);
            let coded = encoder.encode_frame(picture);
            assert!(!worker.submit(5, 1, step as u32 + 1, coded), "step {step}");
        }
        let mut shown = None;
        assert!(wait_for(|| {
            shown = worker.drain_decoded().pop().or(shown.take());
            thread::sleep(Duration::from_millis(60));
            shown.is_some() && worker.queue.0.lock().unwrap().pending.is_empty()
        }));
        shown = worker.drain_decoded().pop().or(shown);
        let (_, _, frame) = shown.unwrap();
        let bright = frame.rgba[(48 * 160 + 11 * 8 + 4) * 4 + 1];
        let dark = frame.rgba[(48 * 160 + 4) * 4 + 1];
        assert!(bright > dark + 60, "{bright} {dark}");
    }

    #[test]
    fn a_picture_is_still_shown_when_frames_come_faster_than_they_are_decoded() {
        let mut encoder = H264VideoEncoder::new(small_profile()).unwrap();
        let coded: Vec<Vec<u8>> = (0..120)
            .map(|step| encoder.encode_frame(moving_picture(step)))
            .collect();
        let worker = VideoDecodeWorker::start();
        let mut shown = 0;
        for (step, coded) in coded.into_iter().enumerate() {
            assert!(!worker.submit(5, 1, step as u32 + 1, coded), "step {step}");
            while worker.queue.0.lock().unwrap().pending.len() > 3 {
                thread::sleep(Duration::from_micros(100));
            }
            shown += worker.drain_decoded().len();
        }
        assert!(shown > 0);
    }

    #[test]
    fn the_pacer_keeps_every_picture_it_should() {
        let begin = Instant::now();
        let shake = [0, 4, 1, 5, 2, 0, 3];
        let kept = |fps: u8| {
            let mut pacer = PicturePacer::new();
            (0..300u64)
                .filter(|&n| {
                    let at = n * 33_333 + shake[n as usize % shake.len()] * 1_000;
                    pacer.accept(begin + Duration::from_micros(at), fps, false)
                })
                .count()
        };
        assert_eq!(kept(30), 300);
        assert!((195..=212).contains(&kept(20)), "{}", kept(20));
        assert!((148..=160).contains(&kept(15)), "{}", kept(15));

        let mut pacer = PicturePacer::new();
        assert!(pacer.accept(begin, 15, false));
        assert!(!pacer.accept(begin + Duration::from_millis(33), 15, false));
        assert!(pacer.accept(begin + Duration::from_millis(34), 15, true));
        assert!(pacer.accept(begin + Duration::from_secs(2), 15, false));
        assert!(!pacer.accept(begin + Duration::from_millis(2_020), 15, false));
    }

    #[test]
    fn a_missing_frame_and_an_overload_ask_for_a_full_picture() {
        let mut encoder = H264VideoEncoder::new(small_profile()).unwrap();
        let coded: Vec<Vec<u8>> = (0..60)
            .map(|step| encoder.encode_frame(moving_picture(step)))
            .collect();
        let worker = VideoDecodeWorker::start();
        assert!(worker.submit(5, 1, 2, coded[1].clone()));
        assert!(worker.queue.0.lock().unwrap().pending.is_empty());
        assert!(!worker.submit(5, 1, 1, coded[0].clone()));
        assert!(!worker.submit(5, 1, 2, coded[1].clone()));
        assert!(worker.submit(5, 1, 4, coded[3].clone()));
        assert!(worker.submit(5, 1, 5, coded[4].clone()));
        assert!(!worker.submit(5, 1, 6, coded[0].clone()));
        assert!(!worker.submit(5, 1, 7, coded[1].clone()));

        worker.decode_ms_x10.store(1_000, Ordering::Relaxed);
        let mut asked = false;
        for (step, coded) in coded.iter().enumerate().skip(4).take(20) {
            asked |= worker.submit(5, 1, step as u32 + 1, coded.clone());
            worker.decode_ms_x10.store(1_000, Ordering::Relaxed);
        }
        assert!(asked);
        assert!(worker.queue.0.lock().unwrap().pending.len() <= 3);
    }

    #[test]
    fn h264_keyframe_detection_accepts_headers_at_the_access_unit_boundary() {
        assert!(is_h264_keyframe(&[0, 0, 1, 5]));
        assert!(is_h264_keyframe(&[0, 0, 0, 1, 5]));
        assert!(is_h264_keyframe(&[1, 2, 0, 0, 1, 7]));
        assert!(!is_h264_keyframe(&[0, 0, 1]));
        assert!(!is_h264_keyframe(&[0, 0, 0, 1]));
    }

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
            if let Ok(Some((_id, data))) = reasm.push_chunk(&c, Instant::now()) {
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

    #[test]
    fn select_with_hysteresis_matches_boundary_tables() {
        let profiles = [
            VideoProfile::low_restricted(),
            VideoProfile::medium_group(),
            VideoProfile::high_1to1(),
            VideoProfile::screen_compact(),
            VideoProfile::screen_high(),
        ];
        let low = profiles[0].tier;
        let medium = profiles[1].tier;
        let high = profiles[2].tier;
        let kbps_values = [0, 199, 200, 259, 260, 449, 450, 559, 560, 2400];
        let kbps_expected = [
            [
                low, low, low, low, medium, medium, medium, medium, high, high,
            ],
            [
                low, low, medium, medium, medium, medium, medium, medium, high, high,
            ],
            [
                low, low, medium, medium, medium, medium, high, high, high, high,
            ],
        ];
        for &profile in &profiles {
            for (i, &kbps) in kbps_values.iter().enumerate() {
                let expected = match profile.tier {
                    1 => kbps_expected[0][i],
                    2 => kbps_expected[1][i],
                    _ => kbps_expected[2][i],
                };
                let got = VideoProfile::select_with_hysteresis(profile, 2, kbps, 0.0).tier;
                assert_eq!(got, expected, "tier={} kbps={kbps}", profile.tier);
            }
        }

        let ema_values = [
            0.0,
            15.999,
            16.0,
            17.999,
            18.0,
            21.999,
            22.0,
            29.999,
            30.0,
            30.001,
            41.999,
            42.0,
            42.001,
            f32::NAN,
        ];
        let ema_expected = [
            [
                high, high, medium, medium, medium, medium, low, low, low, low, low, low, low, low,
            ],
            [
                high, high, high, high, medium, medium, medium, medium, medium, medium, medium,
                medium, low, medium,
            ],
            [
                high, high, high, high, high, high, high, high, high, medium, medium, medium, low,
                high,
            ],
        ];
        for &profile in &profiles {
            let kbps = if profile.tier <= 2 { 560 } else { 450 };
            for (i, &ema) in ema_values.iter().enumerate() {
                let expected = match profile.tier {
                    1 => ema_expected[0][i],
                    2 => ema_expected[1][i],
                    _ => ema_expected[2][i],
                };
                let got = VideoProfile::select_with_hysteresis(profile, 2, kbps, ema).tier;
                assert_eq!(got, expected, "tier={} ema={ema:?}", profile.tier);
            }
        }

        let count_expected = [high, high, high, medium, medium, medium, low, low, low];
        for &profile in &profiles {
            for (count, &expected) in count_expected.iter().enumerate() {
                let got = VideoProfile::select_with_hysteresis(profile, count, 560, 0.0).tier;
                assert_eq!(got, expected, "tier={} count={count}", profile.tier);
            }
        }

        let nan_conditions = [(2, 199), (2, 200), (2, 560), (3, 560), (6, 560), (2, 450)];
        let nan_expected = [
            [low, low, low, low, low, low],
            [low, medium, medium, medium, low, medium],
            [low, medium, high, medium, low, high],
        ];
        for &profile in &profiles {
            for (i, &(count, kbps)) in nan_conditions.iter().enumerate() {
                let expected = match profile.tier {
                    1 => nan_expected[0][i],
                    2 => nan_expected[1][i],
                    _ => nan_expected[2][i],
                };
                let got = VideoProfile::select_with_hysteresis(profile, count, kbps, f32::NAN).tier;
                assert_eq!(
                    got, expected,
                    "tier={} count={count} kbps={kbps} NaN",
                    profile.tier
                );
            }
        }
    }

    fn reference_scale_rgb_bilinear(
        src: &[u8],
        src_w: usize,
        src_h: usize,
        spec: ScaleSpec,
    ) -> Vec<u8> {
        let mut scaled = vec![0u8; spec.out_w * spec.out_h * 3];
        if let Some(fill) = spec.fill {
            for px in scaled.as_chunks_mut::<3>().0 {
                px.copy_from_slice(&fill);
            }
        }
        let scale_x = spec.src_w as f32 / spec.dst_w as f32;
        let scale_y = spec.src_h as f32 / spec.dst_h as f32;
        let max_sx = src_w - 1;
        let max_sy = src_h - 1;
        let src_stride = src_w * spec.bpp;
        for dy in 0..spec.dst_h {
            let fy = spec.src_y as f32 + (dy as f32 + 0.5) * scale_y - 0.5;
            let y0 = (fy.floor().max(0.0) as usize).min(max_sy);
            let y1 = (y0 + 1).min(max_sy);
            let wy = ((fy - y0 as f32).clamp(0.0, 1.0) * 256.0) as i32;
            let iwy = 256 - wy;
            let row0 = y0 * src_stride;
            let row1 = y1 * src_stride;
            let out_row = (spec.dst_y + dy) * spec.out_w;
            for dx in 0..spec.dst_w {
                let fx = spec.src_x as f32 + (dx as f32 + 0.5) * scale_x - 0.5;
                let x0 = (fx.floor().max(0.0) as usize).min(max_sx);
                let x1 = (x0 + 1).min(max_sx);
                let wx = ((fx - x0 as f32).clamp(0.0, 1.0) * 256.0) as i32;
                let iwx = 256 - wx;
                let i00 = row0 + x0 * spec.bpp;
                let i10 = row0 + x1 * spec.bpp;
                let i01 = row1 + x0 * spec.bpp;
                let i11 = row1 + x1 * spec.bpp;
                let dst = (out_row + spec.dst_x + dx) * 3;
                for ch in 0..3 {
                    let top = src[i00 + ch] as i32 * iwx + src[i10 + ch] as i32 * wx;
                    let bot = src[i01 + ch] as i32 * iwx + src[i11 + ch] as i32 * wx;
                    scaled[dst + ch] = ((top * iwy + bot * wy + 32768) >> 16) as u8;
                }
            }
        }
        scaled
    }

    fn reference_crop_direct_to_yuv_i420(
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

                let r = (rgb[p00] as i32 + rgb[p10] as i32 + rgb[p01] as i32 + rgb[p11] as i32 + 2)
                    >> 2;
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

    fn reference_scaled_to_yuv(scaled: &[u8], dst_w: usize, dst_h: usize) -> YuvI420Frame {
        reference_crop_direct_to_yuv_i420(scaled, dst_w, 0, 0, dst_w, dst_h)
    }

    #[test]
    fn fused_bilinear_scaling_matches_the_full_frame_reference() {
        let src_w = 64;
        let src_h = 48;
        let mut rgb = vec![0u8; src_w * src_h * 3];
        for (i, px) in rgb.as_chunks_mut::<3>().0.iter_mut().enumerate() {
            px[0] = (i * 7 % 251) as u8;
            px[1] = (i * 13 % 253) as u8;
            px[2] = (i * 29 % 241) as u8;
        }
        for &(dst_w, dst_h, src_x, src_y, src_w_used, src_h_used) in &[
            (32usize, 24usize, 0usize, 0usize, 64usize, 48usize),
            (40, 20, 4, 6, 56, 36),
            (17, 13, 1, 2, 60, 44),
        ] {
            let spec = ScaleSpec {
                bpp: 3,
                src_x,
                src_y,
                src_w: src_w_used,
                src_h: src_h_used,
                dst_x: 0,
                dst_y: 0,
                dst_w,
                dst_h,
                out_w: dst_w,
                out_h: dst_h,
                fill: None,
            };
            let reference = reference_scale_rgb_bilinear(&rgb, src_w, src_h, spec);
            let expected = reference_scaled_to_yuv(&reference, dst_w, dst_h);
            let mut row_rgb = Vec::new();
            let mut x_lut = Vec::new();
            let got =
                scale_rgb_bilinear_to_yuv_i420(&rgb, src_w, src_h, spec, &mut row_rgb, &mut x_lut);
            assert_eq!(got.width, expected.width);
            assert_eq!(got.height, expected.height);
            assert_eq!(got.y, expected.y, "luma mismatch for {dst_w}x{dst_h}");
            assert_eq!(got.u, expected.u, "chroma u mismatch for {dst_w}x{dst_h}");
            assert_eq!(got.v, expected.v, "chroma v mismatch for {dst_w}x{dst_h}");
        }
    }

    #[test]
    fn fused_scaling_with_letterbox_fill_matches_the_full_frame_reference() {
        let src_w = 40;
        let src_h = 30;
        let mut rgba = vec![0u8; src_w * src_h * 4];
        for (i, px) in rgba.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            px[0] = (i * 11 % 251) as u8;
            px[1] = (i * 17 % 253) as u8;
            px[2] = (i * 23 % 241) as u8;
            px[3] = 255;
        }
        let (dst_w, dst_h, off_x, off_y, fit_w, fit_h) =
            (32usize, 32usize, 4usize, 7usize, 24usize, 18usize);
        let spec = ScaleSpec {
            bpp: 4,
            src_x: 0,
            src_y: 0,
            src_w,
            src_h,
            dst_x: off_x,
            dst_y: off_y,
            dst_w: fit_w,
            dst_h: fit_h,
            out_w: dst_w,
            out_h: dst_h,
            fill: Some([14, 15, 17]),
        };
        let reference = reference_scale_rgb_bilinear(&rgba, src_w, src_h, spec);
        let expected = reference_scaled_to_yuv(&reference, dst_w, dst_h);
        let mut row_rgb = Vec::new();
        let mut x_lut = Vec::new();
        let got =
            scale_rgb_bilinear_to_yuv_i420(&rgba, src_w, src_h, spec, &mut row_rgb, &mut x_lut);
        assert_eq!(got.y, expected.y, "luma mismatch with letterbox fill");
        assert_eq!(got.u, expected.u, "chroma u mismatch with letterbox fill");
        assert_eq!(got.v, expected.v, "chroma v mismatch with letterbox fill");
    }

    #[test]
    fn direct_crop_conversion_matches_inline_reference() {
        let src_w = 24usize;
        let src_h = 18usize;
        let mut rgb = vec![0u8; src_w * src_h * 3];
        for (i, px) in rgb.as_chunks_mut::<3>().0.iter_mut().enumerate() {
            px[0] = (i * 5 % 251) as u8;
            px[1] = (i * 11 % 253) as u8;
            px[2] = (i * 19 % 241) as u8;
        }
        for &(crop_x, crop_y, dst_w, dst_h) in &[
            (0usize, 0usize, 24usize, 18usize),
            (2, 1, 14, 12),
            (1, 3, 9, 7),
            (3, 2, 17, 13),
        ] {
            let got = rgb_crop_direct_to_yuv_i420(&rgb, src_w, crop_x, crop_y, dst_w, dst_h);
            let expected =
                reference_crop_direct_to_yuv_i420(&rgb, src_w, crop_x, crop_y, dst_w, dst_h);
            assert_eq!(got.y, expected.y, "luma mismatch for {dst_w}x{dst_h}");
            assert_eq!(got.u, expected.u, "chroma u mismatch for {dst_w}x{dst_h}");
            assert_eq!(got.v, expected.v, "chroma v mismatch for {dst_w}x{dst_h}");
        }
    }

    #[test]
    fn yuv_i420_to_rgba_matches_inline_reference() {
        let w = 12usize;
        let h = 8usize;
        let frame = YuvI420Frame {
            width: w,
            height: h,
            y: (0..w * h).map(|i| (i * 9 % 236) as u8).collect(),
            u: (0..w * h / 4).map(|i| (i * 13 % 241) as u8).collect(),
            v: (0..w * h / 4).map(|i| (i * 17 % 239) as u8).collect(),
        };
        let got = yuv_i420_to_rgba(&frame);
        let mut expected = vec![0u8; w * h * 4];
        for row in 0..h {
            for col in 0..w {
                let uv_idx = (row >> 1) * (w / 2) + (col >> 1);
                let u_val = frame.u[uv_idx] as i32 - 128;
                let v_val = frame.v[uv_idx] as i32 - 128;
                let luma = 298 * (frame.y[row * w + col] as i32 - 16).max(0);
                let dst = (row * w + col) * 4;
                expected[dst] = ((luma + 409 * v_val + 128) >> 8).clamp(0, 255) as u8;
                expected[dst + 1] =
                    ((luma - 100 * u_val - 208 * v_val + 128) >> 8).clamp(0, 255) as u8;
                expected[dst + 2] = ((luma + 516 * u_val + 128) >> 8).clamp(0, 255) as u8;
                expected[dst + 3] = 255;
            }
        }
        assert_eq!(got, expected);
    }

    #[test]
    fn reassembler_rejects_oversized_chunks_and_high_frame_ids_without_overflow() {
        let now = Instant::now();
        let mut r = FrameReassembler::new();
        let mut oversized = vec![0, 0, 0, 1, 0, 0];
        oversized.extend_from_slice(&((MOST_FRAME_CHUNKS as u16) + 1).to_be_bytes());
        oversized.extend_from_slice(&[1, 2, 3, 4]);
        assert!(r.push_chunk(&oversized, now).unwrap().is_none());

        let near_max = u32::MAX - 2;
        for chunk in chunk_compressed_frame(near_max, &[1, 2, 3, 4]) {
            let done = r.push_chunk(&chunk, now).unwrap();
            assert_eq!(done, Some((near_max, vec![1, 2, 3, 4])));
        }
    }
}
