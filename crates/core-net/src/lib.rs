pub mod chunk;
pub mod cookie;
pub mod door;
pub mod far;
#[cfg(test)]
mod far_world;
pub mod hushv3;
pub mod qr;
pub mod relay_link;
pub mod relay_uri;
pub mod wire;

pub use relay_uri::{PrivacyMode, RelayProfileConfig, RelayUriError, parse_relay_uri};

use crate::chunk::UDP_IP_OVERHEAD_BYTES;
use core_crypto::{
    CONFIRM_MAC_LEN, MAX_AUTH_ATTEMPTS, ORG_REJOIN_SECRET_LEN, PinCode, RELAY_ECDH_PK_LEN,
    SPAKE2_SHARE_LEN, SessionKey, WRAPPED_KEY_LEN, compute_slot_id, derive_second_pin,
};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};
use thiserror::Error;
use zeroize::Zeroize;

pub(crate) fn read_array<const N: usize>(buf: &[u8], offset: usize) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&buf[offset..offset + N]);
    out
}

pub(crate) fn read_u16(buf: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes(read_array(buf, offset))
}

pub(crate) fn read_u32(buf: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(read_array(buf, offset))
}

pub(crate) fn read_u64(buf: &[u8], offset: usize) -> u64 {
    u64::from_be_bytes(read_array(buf, offset))
}

pub const TURN_FALLBACK_TIMEOUT: Duration = Duration::from_millis(800);
pub const SECOND_PIN_ROTATION_INTERVAL: Duration = Duration::from_secs(600);
pub const TELEMETRY_INTERVAL: Duration = Duration::from_millis(250);
pub const TELEMETRY_PACKET_LEN: usize = 20;
pub const CONTROL_MAGIC_V3: [u8; 4] = *b"P2C3";
pub const CONTROL_MAGIC: [u8; 4] = *b"P2C4";
pub const PROTOCOL_VERSION: u8 = 4;
pub const LEGACY_PROTOCOL_VERSION: u8 = 0;
pub const MEDIA_KIND_COVER: u8 = 250;
pub const SHAPE_BUCKET_MAGIC: u8 = 0x5B;
pub const SHAPE_BUCKETS: [usize; 5] = [64, 128, 256, 512, 1152];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TrafficShapingConfig {
    pub pad_to_buckets: bool,
    pub constant_bitrate_audio: bool,
    pub max_jitter_ms: u8,
}

impl TrafficShapingConfig {
    pub fn zero_trace_default() -> Self {
        Self {
            pad_to_buckets: true,
            constant_bitrate_audio: true,
            max_jitter_ms: 8,
        }
    }
}

pub fn pad_to_bucket(payload: &[u8]) -> Vec<u8> {
    let raw_len = 3 + payload.len();
    let target = SHAPE_BUCKETS
        .iter()
        .copied()
        .find(|&b| b >= raw_len)
        .unwrap_or(raw_len);
    let mut out = vec![0u8; target];
    if let Ok(len_u16) = u16::try_from(payload.len()) {
        out[0] = SHAPE_BUCKET_MAGIC;
        out[1..3].copy_from_slice(&len_u16.to_be_bytes());
        out[3..3 + payload.len()].copy_from_slice(payload);
    } else {
        return payload.to_vec();
    }
    out
}

pub fn unpad_from_bucket(buf: &[u8]) -> Option<&[u8]> {
    if buf.len() < 3 || buf[0] != SHAPE_BUCKET_MAGIC {
        return None;
    }
    let len = usize::from(read_u16(buf, 1));
    if 3 + len > buf.len() {
        return None;
    }
    Some(&buf[3..3 + len])
}

pub fn jitter_delay(seed: u64, max_jitter_ms: u8) -> Duration {
    if max_jitter_ms == 0 {
        return Duration::ZERO;
    }
    let mixed = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 32;
    Duration::from_millis(mixed % (u64::from(max_jitter_ms) + 1))
}

/// Inspects an incoming v4 (`P2C4`) or v3 (`P2C3`) packet header for explicit version negotiation.
pub fn peek_frame_version(buf: &[u8]) -> Option<(u8, [u8; 8], u16)> {
    if buf.len() < 11 {
        return None;
    }
    if buf[..4] == CONTROL_MAGIC_V3 {
        let p = hushv3::decode_v3_probe(buf)?;
        return Some((p.version, p.slot_id, p.sender_id));
    }
    if buf[..4] != CONTROL_MAGIC {
        return None;
    }
    match buf[4] {
        1 if buf.len() >= 19 => Some((
            buf.get(19).copied().unwrap_or(LEGACY_PROTOCOL_VERSION),
            read_array(buf, 5),
            read_u16(buf, 17),
        )),
        2 if buf.len() >= 15 + SPAKE2_SHARE_LEN => Some((
            buf.get(15 + SPAKE2_SHARE_LEN)
                .copied()
                .unwrap_or(LEGACY_PROTOCOL_VERSION),
            read_array(buf, 5),
            read_u16(buf, 13),
        )),
        hushv3::HUSH_FRAME_PAKE_OFFER if buf.len() >= hushv3::HUSH_FRAME_HEADER_BYTES => {
            Some((buf[21], read_array(buf, 5), read_u16(buf, 17)))
        }
        24 if buf.len() >= 65 => Some((buf[64], read_array(buf, 5), read_u16(buf, 13))),
        _ => None,
    }
}
pub const LAN_DISCOVERY_PORT: u16 = 3479;
pub const LAN_MULTICAST_ADDR: Ipv4Addr = Ipv4Addr::new(239, 255, 77, 88);
const UDP_SOCKET_BUF_BYTES: usize = 2 * 1024 * 1024;
const STARTING_JITTER_MS: f32 = 8.0;
const VOICE_JITTER_MEMORY: Duration = Duration::from_secs(2);
const LOST_IN_A_ROW_MEMORY: Duration = Duration::from_secs(15);
const MOST_LOST_IN_A_ROW: u32 = 5;
const LOSS_MEMORY_REPORTS: u16 = 60;
const QUIET_RECOVERY_KBPS: u32 = 600;
const LOSS_WORTH_REPAIRING_BPS: f32 = 50.0;
const REDUCTIONS_BEFORE_ACCEPTING: u8 = 3;
const USUAL_LOSS_MEMORY: Duration = Duration::from_secs(60);
const MOST_USUAL_LOSS_BPS: f32 = 3_000.0;
const VIDEO_HURRY: f64 = 2.5;
const VIDEO_SPREAD: Duration = Duration::from_millis(25);
const VIDEO_STEP: Duration = Duration::from_millis(6);
const VIDEO_PIECE: f64 = 1_200.0;

#[derive(Debug, Error)]
pub enum NetError {
    #[error("invalid telemetry packet length")]
    InvalidTelemetry,
    #[error("invalid control frame")]
    InvalidControlFrame,
    #[error("network socket error: {0}")]
    Io(#[from] std::io::Error),
    #[error("crypto error: {0}")]
    Crypto(#[from] core_crypto::CryptoError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportPath {
    HolePunching,
    DirectPeer,
    TurnRelay,
    BlindMicroSfu,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayoutMode {
    WaitingSingle,
    FullBleedPip,
    ThreePeerGrid,
    FourPeerGrid,
    SpeakerFirst,
}

impl LayoutMode {
    pub fn for_participant_count(n: usize) -> Self {
        match n {
            0 | 1 => Self::WaitingSingle,
            2 => Self::FullBleedPip,
            3 => Self::ThreePeerGrid,
            4 => Self::FourPeerGrid,
            _ => Self::SpeakerFirst,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum QualityTier {
    Tier0AudioOnly,
    Tier1Low,
    Tier2Medium,
    Tier3High,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VideoPreset {
    pub width: u16,
    pub height: u16,
    pub fps: u8,
    pub video_kbps: u32,
    pub audio_kbps: u32,
}

impl QualityTier {
    pub fn from_available_kbps(kbps: u32) -> Self {
        if kbps < 95 {
            Self::Tier0AudioOnly
        } else if kbps < 240 {
            Self::Tier1Low
        } else if kbps < 560 {
            Self::Tier2Medium
        } else {
            Self::Tier3High
        }
    }

    pub fn preset(self) -> Option<VideoPreset> {
        match self {
            Self::Tier0AudioOnly => None,
            Self::Tier1Low => Some(VideoPreset {
                width: 320,
                height: 176,
                fps: 10,
                video_kbps: 140,
                audio_kbps: 14,
            }),
            Self::Tier2Medium => Some(VideoPreset {
                width: 480,
                height: 272,
                fps: 15,
                video_kbps: 360,
                audio_kbps: 20,
            }),
            Self::Tier3High => Some(VideoPreset {
                width: 640,
                height: 360,
                fps: 20,
                video_kbps: 720,
                audio_kbps: 32,
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiverTelemetry {
    pub highest_seq: u32,
    pub packet_loss_bps: u16,
    pub jitter_ms: u16,
    pub estimated_goodput_kbps: u32,
    pub flags: u16,
}

impl ReceiverTelemetry {
    pub fn encode(self) -> [u8; TELEMETRY_PACKET_LEN] {
        let mut out = [0u8; TELEMETRY_PACKET_LEN];
        out[0..4].copy_from_slice(&self.highest_seq.to_be_bytes());
        out[4..6].copy_from_slice(&self.packet_loss_bps.to_be_bytes());
        out[6..8].copy_from_slice(&self.jitter_ms.to_be_bytes());
        out[8..12].copy_from_slice(&self.estimated_goodput_kbps.to_be_bytes());
        out[12..14].copy_from_slice(&self.flags.to_be_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, NetError> {
        if buf.len() < TELEMETRY_PACKET_LEN {
            return Err(NetError::InvalidTelemetry);
        }
        Ok(Self {
            highest_seq: read_u32(buf, 0),
            packet_loss_bps: read_u16(buf, 4),
            jitter_ms: read_u16(buf, 6),
            estimated_goodput_kbps: read_u32(buf, 8),
            flags: read_u16(buf, 12),
        })
    }
}

#[derive(Default)]
struct StreamSeqTracker {
    highest_seq: u32,
    seen_mask: u64,
    initialized: bool,
    window_received: u32,
    window_expected: u32,
}

impl StreamSeqTracker {
    fn observe(&mut self, seq: u32) {
        if !self.initialized {
            self.initialized = true;
            self.highest_seq = seq;
            self.seen_mask = 1;
            self.window_received = 1;
            self.window_expected = 1;
            return;
        }
        let delta = seq.wrapping_sub(self.highest_seq) as i32;
        if delta > 0 {
            let shift = (delta as u32).min(64);
            self.seen_mask = if shift >= 64 {
                1
            } else {
                (self.seen_mask << shift) | 1
            };
            self.highest_seq = seq;
            self.window_received = self.window_received.saturating_add(1);
            self.window_expected = self.window_expected.saturating_add((delta as u32).min(256));
        } else if delta < 0 {
            let back = delta.unsigned_abs();
            if back < 64 {
                let bit = 1u64 << back;
                if (self.seen_mask & bit) == 0 {
                    self.seen_mask |= bit;
                    self.window_received = self.window_received.saturating_add(1);
                }
            }
        }
    }

    fn take_window(&mut self) -> (u32, u32) {
        let out = (self.window_received, self.window_expected);
        self.window_received = 0;
        self.window_expected = 0;
        out
    }
}

struct VoiceArrivals {
    last_seq: u32,
    lost_in_a_row: u16,
    lost_at: Instant,
    last_arrival: Instant,
    last_measured: Instant,
    last_gap_ms: Option<f32>,
    jitter_ms: f32,
}

impl VoiceArrivals {
    fn new(seq_num: u32, now: Instant) -> Self {
        Self {
            last_seq: seq_num,
            lost_in_a_row: 0,
            lost_at: now,
            last_arrival: now,
            last_measured: now,
            last_gap_ms: None,
            jitter_ms: STARTING_JITTER_MS,
        }
    }

    fn observe(&mut self, seq_num: u32, now: Instant) {
        let ahead = seq_num.wrapping_sub(self.last_seq);
        if (1..1_000).contains(&ahead) {
            let lost = (ahead - 1).min(MOST_LOST_IN_A_ROW) as u16;
            if lost >= self.lost_in_a_row.max(1) {
                (self.lost_in_a_row, self.lost_at) = (lost, now);
            }
            self.last_seq = seq_num;
        }
        let gap = now.duration_since(self.last_arrival).as_secs_f32() * 1000.0;
        if (2.0..220.0).contains(&gap) {
            if let Some(prev_gap) = self.last_gap_ms {
                let d = (gap - prev_gap).abs();
                self.jitter_ms += (d - self.jitter_ms) / 16.0;
                self.last_measured = now;
            }
            self.last_gap_ms = Some(gap);
        } else if gap >= 220.0 {
            self.last_gap_ms = None;
        }
        self.last_arrival = now;
    }

    fn forget_when_quiet(&mut self, now: Instant) {
        if now.duration_since(self.last_measured) > VOICE_JITTER_MEMORY {
            self.jitter_ms = self.jitter_ms.min(STARTING_JITTER_MS);
        }
        if now.duration_since(self.lost_at) > LOST_IN_A_ROW_MEMORY {
            (self.lost_in_a_row, self.lost_at) = (self.lost_in_a_row / 2, now);
        }
    }

    fn wait_ms(&self) -> u16 {
        self.jitter_ms().min(60).max(self.lost_in_a_row * 20)
    }

    fn jitter_ms(&self) -> u16 {
        self.jitter_ms.round().clamp(0.0, 2000.0) as u16
    }
}

pub struct RxLinkMonitor {
    streams: HashMap<(u16, u8), StreamSeqTracker>,
    voices: HashMap<u16, VoiceArrivals>,
    window_start: Instant,
    rx_wire_bytes: u64,
    highest_seq: u32,
    video_observed: bool,
}

impl RxLinkMonitor {
    pub fn new(now: Instant) -> Self {
        Self {
            streams: HashMap::new(),
            voices: HashMap::new(),
            window_start: now,
            rx_wire_bytes: 0,
            highest_seq: 0,
            video_observed: false,
        }
    }

    pub fn on_packet(
        &mut self,
        sender_id: u16,
        media_kind: u8,
        seq_num: u32,
        udp_payload_len: usize,
        now: Instant,
    ) {
        self.rx_wire_bytes = self
            .rx_wire_bytes
            .saturating_add((udp_payload_len + UDP_IP_OVERHEAD_BYTES) as u64);
        self.highest_seq = self.highest_seq.max(seq_num);
        if matches!(media_kind, 1 | 7) {
            self.video_observed = true;
        }
        if matches!(media_kind, 0 | 1 | 6 | 7 | 9 | 10) {
            self.streams
                .entry((sender_id, media_kind))
                .or_default()
                .observe(seq_num);
        }
        if media_kind == 0 {
            self.voices
                .entry(sender_id)
                .and_modify(|voice| voice.observe(seq_num, now))
                .or_insert_with(|| VoiceArrivals::new(seq_num, now));
        }
    }

    pub fn remove_peer(&mut self, sender_id: u16) {
        self.streams.retain(|&(id, _), _| id != sender_id);
        self.voices.remove(&sender_id);
    }

    pub fn jitter_ms(&self) -> u16 {
        self.voices
            .values()
            .map(VoiceArrivals::jitter_ms)
            .max()
            .unwrap_or(STARTING_JITTER_MS as u16)
    }

    pub fn voice_wait_ms(&self) -> impl Iterator<Item = (u16, u16)> + '_ {
        self.voices
            .iter()
            .map(|(&sender_id, voice)| (sender_id, voice.wait_ms()))
    }

    pub fn snapshot_and_reset(&mut self, now: Instant) -> ReceiverTelemetry {
        let elapsed_secs = now
            .duration_since(self.window_start)
            .as_secs_f64()
            .max(0.05);
        let goodput_kbps = ((self.rx_wire_bytes as f64 * 8.0) / (elapsed_secs * 1000.0)) as u32;

        let mut total_rx = 0u64;
        let mut total_exp = 0u64;
        for tracker in self.streams.values_mut() {
            let (r, e) = tracker.take_window();
            total_rx += r as u64;
            total_exp += e as u64;
        }
        let lost = total_exp.saturating_sub(total_rx);
        let loss_bps = (lost * 10_000)
            .checked_div(total_exp)
            .map_or(0, |v| v.min(10_000)) as u16;
        let flags = u16::from(self.video_observed);
        for voice in self.voices.values_mut() {
            voice.forget_when_quiet(now);
        }

        self.window_start = now;
        self.rx_wire_bytes = 0;
        self.video_observed = false;

        ReceiverTelemetry {
            highest_seq: self.highest_seq,
            packet_loss_bps: loss_bps,
            jitter_ms: self.jitter_ms(),
            estimated_goodput_kbps: goodput_kbps,
            flags,
        }
    }
}

pub struct GccRateController {
    target_video_kbps: u32,
    baseline_jitter_ms: u16,
    last_loss_bps: u16,
    line_loss_bps: f32,
    reports_since_loss: u16,
    loss_when_reducing: Option<(f32, u8)>,
    usual_loss: Option<(u16, Instant)>,
    last_jitter_ms: u16,
    bad_streak: u8,
    clean_since: Option<Instant>,
}

impl GccRateController {
    pub fn new(initial_kbps: u32) -> Self {
        Self {
            target_video_kbps: initial_kbps.clamp(20, 2_800),
            baseline_jitter_ms: 15,
            last_loss_bps: 0,
            line_loss_bps: 0.0,
            reports_since_loss: LOSS_MEMORY_REPORTS,
            loss_when_reducing: None,
            usual_loss: None,
            last_jitter_ms: 8,
            bad_streak: 0,
            clean_since: None,
        }
    }

    pub fn target_video_kbps(&self) -> u32 {
        self.target_video_kbps
    }

    pub fn last_loss_bps(&self) -> u16 {
        self.last_loss_bps
    }

    pub fn last_jitter_ms(&self) -> u16 {
        self.last_jitter_ms
    }

    pub fn line_loss_bps(&self) -> u16 {
        let floor = if self.reports_since_loss < LOSS_MEMORY_REPORTS {
            LOSS_WORTH_REPAIRING_BPS
        } else {
            0.0
        };
        self.line_loss_bps.max(floor).round() as u16
    }

    fn note_loss(&mut self, loss_bps: u16) {
        let loss = f32::from(loss_bps);
        let weight = if loss > self.line_loss_bps { 0.2 } else { 0.04 };
        self.line_loss_bps += (loss - self.line_loss_bps) * weight;
        self.reports_since_loss = if loss_bps > 0 {
            0
        } else {
            self.reports_since_loss.saturating_add(1)
        };
    }

    pub fn on_telemetry(&mut self, now: Instant, report: ReceiverTelemetry) -> QualityTier {
        self.on_telemetry_with_tx(now, report, 0)
    }

    pub fn on_telemetry_with_tx(
        &mut self,
        now: Instant,
        report: ReceiverTelemetry,
        tx_kbps: u32,
    ) -> QualityTier {
        self.last_loss_bps = report.packet_loss_bps;
        self.last_jitter_ms = report.jitter_ms;
        self.note_loss(report.packet_loss_bps);

        if report.jitter_ms < self.baseline_jitter_ms {
            self.baseline_jitter_ms = report.jitter_ms;
        }
        let jitter_spike = report.jitter_ms.saturating_sub(self.baseline_jitter_ms);
        let usual_loss = self
            .usual_loss
            .filter(|&(_, since)| now.duration_since(since) < USUAL_LOSS_MEMORY)
            .map_or(0, |(loss, _)| loss);
        let severe_loss = report.packet_loss_bps >= usual_loss.max(450);
        let heavy_jitter = jitter_spike >= 80 || report.jitter_ms >= 130;
        let throughput_capped = report.packet_loss_bps >= 200
            && tx_kbps >= 100
            && report.estimated_goodput_kbps > 0
            && report.estimated_goodput_kbps * 100 < tx_kbps * 72;
        let nothing_arrives = tx_kbps >= 100 && report.estimated_goodput_kbps * 100 < tx_kbps * 15;

        if severe_loss || heavy_jitter || throughput_capped || nothing_arrives {
            self.bad_streak = self.bad_streak.saturating_add(1);
            self.clean_since = None;
        } else {
            self.bad_streak = 0;
        }

        let only_loss = !(heavy_jitter || throughput_capped || nothing_arrives);
        let should_backoff = (severe_loss && self.bad_streak >= 2) || self.bad_streak >= 3;

        if should_backoff {
            self.learn_usual_loss(only_loss, now);
            let mut next = ((self.target_video_kbps * 70) / 100).max(20);
            if self.bad_streak >= 3
                && report.packet_loss_bps >= 600
                && report.estimated_goodput_kbps > 0
                && tx_kbps > report.estimated_goodput_kbps + 30
            {
                let cap = ((report.estimated_goodput_kbps * 90) / 100).max(20);
                next = next.min(cap);
            }
            self.target_video_kbps = next;
        } else if report.packet_loss_bps < usual_loss.max(150)
            && jitter_spike < 45
            && report.jitter_ms < 90
        {
            match self.clean_since {
                None => self.clean_since = Some(now),
                Some(since) if now.duration_since(since) >= Duration::from_millis(1_500) => {
                    let mut probed =
                        ((self.target_video_kbps * 135) / 100).max(self.target_video_kbps + 60);
                    if (report.flags & 1) != 0 && tx_kbps > 120 && report.estimated_goodput_kbps > 0
                    {
                        let safe_cap = ((report.estimated_goodput_kbps * 140) / 100)
                            .max(self.target_video_kbps + 60);
                        probed = probed.min(safe_cap);
                    }
                    self.target_video_kbps = probed.min(2_800);
                    self.clean_since = Some(now);
                }
                _ => {}
            }
        } else {
            self.clean_since = None;
        }

        QualityTier::from_available_kbps(self.target_video_kbps)
    }

    fn learn_usual_loss(&mut self, only_loss: bool, now: Instant) {
        if !only_loss {
            self.loss_when_reducing = None;
            return;
        }
        let (first, times) = self
            .loss_when_reducing
            .get_or_insert((self.line_loss_bps, 0));
        *times += 1;
        if *times >= REDUCTIONS_BEFORE_ACCEPTING {
            if self.line_loss_bps >= *first * 0.6 {
                let loss = (self.line_loss_bps * 2.0 + 300.0).min(MOST_USUAL_LOSS_BPS);
                self.usual_loss = Some((loss as u16, now));
            }
            self.loss_when_reducing = None;
        }
    }

    pub fn on_quiet_telemetry(&mut self, now: Instant, report: ReceiverTelemetry) -> QualityTier {
        self.last_loss_bps = 0;
        self.last_jitter_ms = report.jitter_ms;
        self.bad_streak = 0;
        match self.clean_since {
            None => self.clean_since = Some(now),
            Some(since) if now.duration_since(since) >= Duration::from_millis(1_500) => {
                if self.target_video_kbps < QUIET_RECOVERY_KBPS {
                    self.target_video_kbps =
                        (self.target_video_kbps * 2).clamp(60, QUIET_RECOVERY_KBPS);
                }
                self.clean_since = Some(now);
            }
            _ => {}
        }
        QualityTier::from_available_kbps(self.target_video_kbps)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetProfile {
    Gprs2G,
    Edge275G,
    Weak3G,
    Strong3G,
}

impl NetProfile {
    pub fn from_name(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "gprs" | "2g-gprs" => Some(Self::Gprs2G),
            "2g" | "edge" | "2.75g" => Some(Self::Edge275G),
            "3g" | "weak3g" | "3g-weak" => Some(Self::Weak3G),
            "strong3g" | "hspa" | "3g-strong" => Some(Self::Strong3G),
            _ => None,
        }
    }

    pub fn from_env() -> Option<Self> {
        std::env::var("HUSH_NET_SIM")
            .ok()
            .and_then(|s| Self::from_name(&s))
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Gprs2G => "GPRS 2G",
            Self::Edge275G => "EDGE 2G",
            Self::Weak3G => "Weak 3G",
            Self::Strong3G => "Strong 3G",
        }
    }

    pub fn bitrate_bps(self) -> u32 {
        match self {
            Self::Gprs2G => 24_000,
            Self::Edge275G => 48_000,
            Self::Weak3G => 220_000,
            Self::Strong3G => 900_000,
        }
    }

    pub fn one_way_delay_ms(self) -> u64 {
        match self {
            Self::Gprs2G => 320,
            Self::Edge275G => 175,
            Self::Weak3G => 90,
            Self::Strong3G => 40,
        }
    }

    pub fn jitter_ms(self) -> u64 {
        match self {
            Self::Gprs2G => 90,
            Self::Edge275G => 65,
            Self::Weak3G => 35,
            Self::Strong3G => 15,
        }
    }

    fn loss_params(self) -> (f64, f64) {
        match self {
            Self::Gprs2G => (0.065, 0.58),
            Self::Edge275G => (0.105, 0.58),
            Self::Weak3G => (0.050, 0.60),
            Self::Strong3G => (0.015, 0.70),
        }
    }
}

pub struct NetworkImpairment {
    profile: NetProfile,
    rng: u64,
    in_bad_state: bool,
    next_tx_free: Option<Instant>,
    queue: Vec<(Instant, SocketAddr, Vec<u8>)>,
    pub packets_submitted: u64,
    pub packets_delivered: u64,
    pub packets_dropped_loss: u64,
    pub packets_dropped_queue: u64,
    pub wire_bytes_transmitted: u64,
}

impl NetworkImpairment {
    pub fn new(profile: NetProfile, seed: u64) -> Self {
        Self {
            profile,
            rng: seed.max(1),
            in_bad_state: false,
            next_tx_free: None,
            queue: Vec::new(),
            packets_submitted: 0,
            packets_delivered: 0,
            packets_dropped_loss: 0,
            packets_dropped_queue: 0,
            wire_bytes_transmitted: 0,
        }
    }

    pub fn profile(&self) -> NetProfile {
        self.profile
    }

    pub fn set_profile(&mut self, profile: NetProfile) {
        self.profile = profile;
        self.in_bad_state = false;
    }

    fn next_f64(&mut self) -> f64 {
        let mut x = self.rng;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng = x;
        (x as f64) / (u64::MAX as f64)
    }

    pub fn enqueue(&mut self, pkt: Vec<u8>, dst: SocketAddr, now: Instant) -> bool {
        self.packets_submitted += 1;
        let wire_bytes = pkt.len() + UDP_IP_OVERHEAD_BYTES;
        let ser_secs = (wire_bytes as f64 * 8.0) / self.profile.bitrate_bps() as f64;
        let ser_dur = Duration::from_secs_f64(ser_secs);

        let base_free = self.next_tx_free.unwrap_or(now).max(now);
        let finish_tx = base_free + ser_dur;
        if finish_tx.duration_since(now) > Duration::from_millis(450) {
            self.packets_dropped_queue += 1;
            return false;
        }
        self.next_tx_free = Some(finish_tx);
        self.wire_bytes_transmitted += wire_bytes as u64;

        let (p_g2b, p_b2g) = self.profile.loss_params();
        let u = self.next_f64();
        self.in_bad_state = if self.in_bad_state {
            u >= p_b2g
        } else {
            u < p_g2b
        };
        if self.in_bad_state {
            self.packets_dropped_loss += 1;
            return false;
        }

        let jitter = (self.next_f64() * self.profile.jitter_ms() as f64) as u64;
        let deliver_at =
            finish_tx + Duration::from_millis(self.profile.one_way_delay_ms() + jitter);
        self.queue.push((deliver_at, dst, pkt));
        true
    }

    pub fn pop_ready(&mut self, now: Instant) -> Vec<(SocketAddr, Vec<u8>)> {
        let ready: Vec<_> = self
            .queue
            .extract_if(.., |item| item.0 <= now)
            .map(|(_, dst, pkt)| (dst, pkt))
            .collect();
        self.packets_delivered += ready.len() as u64;
        ready
    }
}
pub struct TwoLanePriorityQueue {
    audio_lane: VecDeque<Vec<u8>>,
    video_lane: VecDeque<Vec<u8>>,
    max_video_packets: usize,
    video_bytes: usize,
    video_peak: usize,
    video_credit: f64,
    video_sent_at: Option<Instant>,
}

impl TwoLanePriorityQueue {
    pub fn new(max_video_packets: usize) -> Self {
        let max_video_packets = max_video_packets.max(64);
        Self {
            audio_lane: VecDeque::with_capacity(32),
            video_lane: VecDeque::with_capacity(max_video_packets),
            max_video_packets,
            video_bytes: 0,
            video_peak: 0,
            video_credit: 0.0,
            video_sent_at: None,
        }
    }

    pub fn push_audio(&mut self, packet: Vec<u8>) {
        self.audio_lane.push_back(packet);
    }

    pub fn push_video(&mut self, packet: Vec<u8>) {
        if self.video_lane.len() >= self.max_video_packets {
            self.pop_video();
        }
        self.video_bytes += packet.len();
        self.video_lane.push_back(packet);
    }

    pub fn push_video_first(&mut self, packet: Vec<u8>) {
        self.video_bytes += packet.len();
        self.video_lane.push_front(packet);
    }

    pub fn clear_video(&mut self) {
        self.video_lane.clear();
        self.video_bytes = 0;
    }

    fn pop_video(&mut self) -> Option<Vec<u8>> {
        let packet = self.video_lane.pop_front()?;
        self.video_bytes -= packet.len();
        Some(packet)
    }

    pub fn pop_next(&mut self) -> Option<Vec<u8>> {
        self.audio_lane.pop_front().or_else(|| self.pop_video())
    }

    pub fn pop_due(&mut self, usual_kbps: u32, now: Instant) -> Option<Vec<u8>> {
        if let Some(packet) = self.audio_lane.pop_front() {
            return Some(packet);
        }
        self.video_peak = match self.video_bytes {
            0 => 0,
            bytes => self.video_peak.max(bytes),
        };
        let since = self
            .video_sent_at
            .replace(now)
            .map_or(Duration::ZERO, |at| now.saturating_duration_since(at));
        let usual = f64::from(usual_kbps.max(200)) * 125.0 * VIDEO_HURRY;
        let rate = usual.max(self.video_peak as f64 / VIDEO_SPREAD.as_secs_f64());
        let most = rate * VIDEO_STEP.as_secs_f64() + VIDEO_PIECE;
        let earned = rate * since.as_secs_f64();
        self.video_credit = (self.video_credit + earned).min(most);
        if self.video_lane.is_empty() || self.video_credit <= 0.0 {
            return None;
        }
        let packet = self.pop_video()?;
        self.video_credit -= packet.len() as f64;
        Some(packet)
    }
}

#[derive(Default)]
pub struct ActiveSpeakerTracker {
    ema_energy: f32,
    sustained_ms: u32,
    hold_remaining_ms: u32,
    active: bool,
}

impl ActiveSpeakerTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn update_20ms(&mut self, frame_rms: f32, voice_threshold: f32) -> bool {
        let alpha = 20.0 / 150.0;
        self.ema_energy = self.ema_energy * (1.0 - alpha) + frame_rms * alpha;

        if self.ema_energy >= voice_threshold {
            self.sustained_ms = self.sustained_ms.saturating_add(20);
            if self.sustained_ms > 200 {
                self.active = true;
                self.hold_remaining_ms = 1_200;
            }
        } else {
            self.sustained_ms = 0;
            if self.hold_remaining_ms > 20 {
                self.hold_remaining_ms -= 20;
            } else {
                self.hold_remaining_ms = 0;
                self.active = false;
            }
        }
        self.active
    }

    pub fn is_active(&self) -> bool {
        self.active
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlSignal {
    RegisterSlot {
        slot_id: [u8; 8],
        room_id: u32,
        sender_id: u16,
        version: u8,
    },
    JoinSlot {
        slot_id: [u8; 8],
        sender_id: u16,
        spake2_share: [u8; SPAKE2_SHARE_LEN],
        version: u8,
    },
    Spake2Reply {
        slot_id: [u8; 8],
        sender_id: u16,
        spake2_share: [u8; SPAKE2_SHARE_LEN],
    },
    KeyConfirm {
        slot_id: [u8; 8],
        sender_id: u16,
        mac: [u8; CONFIRM_MAC_LEN],
    },
    BurnSlot {
        slot_id: [u8; 8],
    },
    SlotLocked {
        slot_id: [u8; 8],
    },
    PunchProbe {
        room_id: u32,
        sender_id: u16,
    },
    PunchAck {
        room_id: u32,
        sender_id: u16,
    },
    HostConfirm {
        slot_id: [u8; 8],
        target_sender_id: u16,
        host_sender_id: u16,
        room_id: u32,
        epoch: u64,
        participant_count: u16,
        host_mac: [u8; CONFIRM_MAC_LEN],
        wrapped_room_key: [u8; WRAPPED_KEY_LEN],
    },
    SlotExpired {
        slot_id: [u8; 8],
    },
    AuthFailed {
        slot_id: [u8; 8],
        sender_id: u16,
    },
    SlotTaken {
        slot_id: [u8; 8],
    },
    UpdateNeeded {
        slot_id: [u8; 8],
        sender_id: u16,
        version: u8,
    },
    PakeInit {
        slot_id: [u8; 8],
        room_id: u32,
        sender_id: u16,
        target_sender_id: u16,
        payload: Vec<u8>,
    },
    PakeResp {
        slot_id: [u8; 8],
        room_id: u32,
        sender_id: u16,
        target_sender_id: u16,
        payload: Vec<u8>,
    },
    PakeFin {
        slot_id: [u8; 8],
        room_id: u32,
        sender_id: u16,
        target_sender_id: u16,
        payload: Vec<u8>,
    },
    KeyPackage {
        slot_id: [u8; 8],
        room_id: u32,
        sender_id: u16,
        target_sender_id: u16,
        payload: Vec<u8>,
    },
    Welcome {
        slot_id: [u8; 8],
        room_id: u32,
        sender_id: u16,
        target_sender_id: u16,
        payload: Vec<u8>,
    },
    Commit {
        slot_id: [u8; 8],
        room_id: u32,
        sender_id: u16,
        target_sender_id: u16,
        payload: Vec<u8>,
    },
    SfuSubscribe {
        room_id: u32,
        sender_id: u16,
        flags: u8,
        max_tier: u8,
        focus_peers: [u16; 9],
    },
    RelaySessionInit {
        slot_id: [u8; 8],
        sender_id: u16,
        client_pk: [u8; RELAY_ECDH_PK_LEN],
        version: u8,
    },
    RelaySessionAck {
        slot_id: [u8; 8],
        sender_id: u16,
        relay_pk: [u8; RELAY_ECDH_PK_LEN],
        tag: [u8; CONFIRM_MAC_LEN],
        version: u8,
    },
    HopForward {
        next_hop: SocketAddr,
        inner: Vec<u8>,
    },
}

impl ControlSignal {
    pub fn encode(&self) -> Vec<u8> {
        if let Some(frame_type) = self.v3_kind() {
            let (Self::PakeInit {
                slot_id,
                room_id,
                sender_id,
                target_sender_id,
                payload,
            }
            | Self::PakeResp {
                slot_id,
                room_id,
                sender_id,
                target_sender_id,
                payload,
            }
            | Self::PakeFin {
                slot_id,
                room_id,
                sender_id,
                target_sender_id,
                payload,
            }
            | Self::KeyPackage {
                slot_id,
                room_id,
                sender_id,
                target_sender_id,
                payload,
            }
            | Self::Welcome {
                slot_id,
                room_id,
                sender_id,
                target_sender_id,
                payload,
            }
            | Self::Commit {
                slot_id,
                room_id,
                sender_id,
                target_sender_id,
                payload,
            }) = self
            else {
                unreachable!()
            };
            return hushv3::encode(
                frame_type,
                slot_id,
                *room_id,
                *sender_id,
                *target_sender_id,
                payload,
            );
        }
        let mut out = Vec::with_capacity(136);
        out.extend_from_slice(&CONTROL_MAGIC);
        match self {
            Self::RegisterSlot {
                slot_id,
                room_id,
                sender_id,
                version,
            } => {
                out.push(1);
                out.extend_from_slice(slot_id);
                out.extend_from_slice(&room_id.to_be_bytes());
                out.extend_from_slice(&sender_id.to_be_bytes());
                out.push(*version);
            }
            Self::JoinSlot {
                slot_id,
                sender_id,
                spake2_share,
                version,
            } => {
                out.push(2);
                out.extend_from_slice(slot_id);
                out.extend_from_slice(&sender_id.to_be_bytes());
                out.extend_from_slice(spake2_share);
                out.push(*version);
            }
            Self::Spake2Reply {
                slot_id,
                sender_id,
                spake2_share,
            } => {
                out.push(3);
                out.extend_from_slice(slot_id);
                out.extend_from_slice(&sender_id.to_be_bytes());
                out.extend_from_slice(spake2_share);
            }
            Self::KeyConfirm {
                slot_id,
                sender_id,
                mac,
            } => {
                out.push(4);
                out.extend_from_slice(slot_id);
                out.extend_from_slice(&sender_id.to_be_bytes());
                out.extend_from_slice(mac);
            }
            Self::BurnSlot { slot_id } => {
                out.push(5);
                out.extend_from_slice(slot_id);
            }
            Self::SlotLocked { slot_id } => {
                out.push(6);
                out.extend_from_slice(slot_id);
            }
            Self::PunchProbe { room_id, sender_id } => {
                out.push(7);
                out.extend_from_slice(&room_id.to_be_bytes());
                out.extend_from_slice(&sender_id.to_be_bytes());
            }
            Self::PunchAck { room_id, sender_id } => {
                out.push(8);
                out.extend_from_slice(&room_id.to_be_bytes());
                out.extend_from_slice(&sender_id.to_be_bytes());
            }
            Self::HostConfirm {
                slot_id,
                target_sender_id,
                host_sender_id,
                room_id,
                epoch,
                participant_count,
                host_mac,
                wrapped_room_key,
            } => {
                out.push(9);
                out.extend_from_slice(slot_id);
                out.extend_from_slice(&target_sender_id.to_be_bytes());
                out.extend_from_slice(&host_sender_id.to_be_bytes());
                out.extend_from_slice(&room_id.to_be_bytes());
                out.extend_from_slice(&epoch.to_be_bytes());
                out.extend_from_slice(&participant_count.to_be_bytes());
                out.extend_from_slice(host_mac);
                out.extend_from_slice(wrapped_room_key);
            }
            Self::SlotExpired { slot_id } => {
                out.push(10);
                out.extend_from_slice(slot_id);
            }
            Self::AuthFailed { slot_id, sender_id } => {
                out.push(11);
                out.extend_from_slice(slot_id);
                out.extend_from_slice(&sender_id.to_be_bytes());
            }
            Self::SlotTaken { slot_id } => {
                out.push(15);
                out.extend_from_slice(slot_id);
            }
            Self::UpdateNeeded {
                slot_id,
                sender_id,
                version,
            } => {
                out.push(16);
                out.extend_from_slice(slot_id);
                out.extend_from_slice(&sender_id.to_be_bytes());
                out.push(*version);
            }
            Self::SfuSubscribe {
                room_id,
                sender_id,
                flags,
                max_tier,
                focus_peers,
            } => {
                out.push(23);
                out.extend_from_slice(&room_id.to_be_bytes());
                out.extend_from_slice(&sender_id.to_be_bytes());
                out.push(*flags);
                out.push(*max_tier);
                for peer in focus_peers {
                    out.extend_from_slice(&peer.to_be_bytes());
                }
            }
            Self::RelaySessionInit {
                slot_id,
                sender_id,
                client_pk,
                version,
            } => {
                out.push(24);
                out.extend_from_slice(slot_id);
                out.extend_from_slice(&sender_id.to_be_bytes());
                out.extend_from_slice(client_pk);
                out.push(*version);
            }
            Self::RelaySessionAck {
                slot_id,
                sender_id,
                relay_pk,
                tag,
                version,
            } => {
                out.push(25);
                out.extend_from_slice(slot_id);
                out.extend_from_slice(&sender_id.to_be_bytes());
                out.extend_from_slice(relay_pk);
                out.extend_from_slice(tag);
                out.push(*version);
            }
            Self::HopForward { next_hop, inner } => {
                out.push(26);
                match next_hop {
                    SocketAddr::V4(v4) => {
                        out.push(4);
                        out.extend_from_slice(&v4.ip().octets());
                        out.extend_from_slice(&v4.port().to_be_bytes());
                    }
                    SocketAddr::V6(v6) => {
                        out.push(16);
                        out.extend_from_slice(&v6.ip().octets());
                        out.extend_from_slice(&v6.port().to_be_bytes());
                    }
                }
                let inner_len = u16::try_from(inner.len()).unwrap_or(u16::MAX);
                out.extend_from_slice(&inner_len.to_be_bytes());
                out.extend_from_slice(&inner[..usize::from(inner_len)]);
            }
            _ => unreachable!(),
        }
        out
    }

    fn v3_kind(&self) -> Option<u8> {
        Some(match self {
            Self::PakeInit { .. } => hushv3::HUSH_FRAME_PAKE_OFFER,
            Self::PakeResp { .. } => hushv3::HUSH_FRAME_PAKE_ANSWER,
            Self::PakeFin { .. } => hushv3::HUSH_FRAME_PAKE_SEAL,
            Self::KeyPackage { .. } => hushv3::HUSH_FRAME_KEY_PACKAGE,
            Self::Welcome { .. } => hushv3::HUSH_FRAME_WELCOME,
            Self::Commit { .. } => hushv3::HUSH_FRAME_COMMIT,
            _ => return None,
        })
    }
    pub fn decode(buf: &[u8]) -> Result<Self, NetError> {
        if buf.len() < 11 || buf[0..4] != CONTROL_MAGIC {
            return Err(NetError::InvalidControlFrame);
        }
        match buf[4] {
            1 if buf.len() >= 19 => {
                let slot_id = read_array(buf, 5);
                let room_id = read_u32(buf, 13);
                let sender_id = read_u16(buf, 17);
                let version = buf.get(19).copied().unwrap_or(LEGACY_PROTOCOL_VERSION);
                Ok(Self::RegisterSlot {
                    slot_id,
                    room_id,
                    sender_id,
                    version,
                })
            }
            2 | 3 if buf.len() >= 15 + SPAKE2_SHARE_LEN => {
                let slot_id = read_array(buf, 5);
                let spake2_share = read_array(buf, 15);
                let sender_id = read_u16(buf, 13);
                if buf[4] == 2 {
                    let version = buf
                        .get(15 + SPAKE2_SHARE_LEN)
                        .copied()
                        .unwrap_or(LEGACY_PROTOCOL_VERSION);
                    Ok(Self::JoinSlot {
                        slot_id,
                        sender_id,
                        spake2_share,
                        version,
                    })
                } else {
                    Ok(Self::Spake2Reply {
                        slot_id,
                        sender_id,
                        spake2_share,
                    })
                }
            }
            4 if buf.len() >= 15 + CONFIRM_MAC_LEN => {
                let slot_id = read_array(buf, 5);
                let mac = read_array(buf, 15);
                let sender_id = read_u16(buf, 13);
                Ok(Self::KeyConfirm {
                    slot_id,
                    sender_id,
                    mac,
                })
            }
            5 | 6 | 10 | 15 if buf.len() >= 13 => {
                let slot_id = read_array(buf, 5);
                Ok(match buf[4] {
                    5 => Self::BurnSlot { slot_id },
                    6 => Self::SlotLocked { slot_id },
                    10 => Self::SlotExpired { slot_id },
                    _ => Self::SlotTaken { slot_id },
                })
            }
            7 | 8 if buf.len() >= 11 => {
                let room_id = read_u32(buf, 5);
                let sender_id = read_u16(buf, 9);
                Ok(if buf[4] == 7 {
                    Self::PunchProbe { room_id, sender_id }
                } else {
                    Self::PunchAck { room_id, sender_id }
                })
            }
            9 if buf.len() >= 31 + CONFIRM_MAC_LEN + WRAPPED_KEY_LEN => {
                let slot_id = read_array(buf, 5);
                let target_sender_id = read_u16(buf, 13);
                let host_sender_id = read_u16(buf, 15);
                let room_id = read_u32(buf, 17);
                let epoch = read_u64(buf, 21);
                let participant_count = read_u16(buf, 29);
                let host_mac = read_array(buf, 31);
                let wrapped_room_key = read_array(buf, 31 + CONFIRM_MAC_LEN);
                Ok(Self::HostConfirm {
                    slot_id,
                    target_sender_id,
                    host_sender_id,
                    room_id,
                    epoch,
                    participant_count,
                    host_mac,
                    wrapped_room_key,
                })
            }
            11 if buf.len() >= 15 => {
                let slot_id = read_array(buf, 5);
                let sender_id = read_u16(buf, 13);
                Ok(Self::AuthFailed { slot_id, sender_id })
            }
            16 if buf.len() >= 16 => {
                let slot_id = read_array(buf, 5);
                let sender_id = read_u16(buf, 13);
                Ok(Self::UpdateNeeded {
                    slot_id,
                    sender_id,
                    version: buf[15],
                })
            }
            17..=22 => {
                let frame = hushv3::decode(buf).ok_or(NetError::InvalidControlFrame)?;
                let payload = frame.payload.to_vec();
                let slot_id = frame.slot_id;
                let room_id = frame.room_id;
                let sender_id = frame.sender_id;
                let target_sender_id = frame.target_sender_id;
                Ok(match frame.frame_type {
                    hushv3::HUSH_FRAME_PAKE_OFFER => Self::PakeInit {
                        slot_id,
                        room_id,
                        sender_id,
                        target_sender_id,
                        payload,
                    },
                    hushv3::HUSH_FRAME_PAKE_ANSWER => Self::PakeResp {
                        slot_id,
                        room_id,
                        sender_id,
                        target_sender_id,
                        payload,
                    },
                    hushv3::HUSH_FRAME_PAKE_SEAL => Self::PakeFin {
                        slot_id,
                        room_id,
                        sender_id,
                        target_sender_id,
                        payload,
                    },
                    hushv3::HUSH_FRAME_KEY_PACKAGE => Self::KeyPackage {
                        slot_id,
                        room_id,
                        sender_id,
                        target_sender_id,
                        payload,
                    },
                    hushv3::HUSH_FRAME_WELCOME => Self::Welcome {
                        slot_id,
                        room_id,
                        sender_id,
                        target_sender_id,
                        payload,
                    },
                    hushv3::HUSH_FRAME_COMMIT => Self::Commit {
                        slot_id,
                        room_id,
                        sender_id,
                        target_sender_id,
                        payload,
                    },
                    _ => return Err(NetError::InvalidControlFrame),
                })
            }
            23 if buf.len() == 31 => {
                let room_id = read_u32(buf, 5);
                let sender_id = read_u16(buf, 9);
                let flags = buf[11];
                let max_tier = buf[12];
                let mut focus_peers = [0u16; 9];
                for (i, slot) in focus_peers.iter_mut().enumerate() {
                    *slot = read_u16(buf, 13 + i * 2);
                }
                Ok(Self::SfuSubscribe {
                    room_id,
                    sender_id,
                    flags,
                    max_tier,
                    focus_peers,
                })
            }
            24 if buf.len() == 65 => Ok(Self::RelaySessionInit {
                slot_id: read_array(buf, 5),
                sender_id: read_u16(buf, 13),
                client_pk: read_array(buf, 15),
                version: buf[64],
            }),
            25 if buf.len() == 113 => Ok(Self::RelaySessionAck {
                slot_id: read_array(buf, 5),
                sender_id: read_u16(buf, 13),
                relay_pk: read_array(buf, 15),
                tag: read_array(buf, 64),
                version: buf[112],
            }),
            26 if buf.len() >= 14 => {
                let (next_hop, off) = match buf[5] {
                    4 if buf.len() >= 14 => {
                        let ip = Ipv4Addr::from(read_array::<4>(buf, 6));
                        let port = read_u16(buf, 10);
                        (SocketAddr::new(IpAddr::V4(ip), port), 12usize)
                    }
                    16 if buf.len() >= 26 => {
                        let ip = Ipv6Addr::from(read_array::<16>(buf, 6));
                        let port = read_u16(buf, 22);
                        (SocketAddr::new(IpAddr::V6(ip), port), 24usize)
                    }
                    _ => return Err(NetError::InvalidControlFrame),
                };
                let inner_len = usize::from(read_u16(buf, off));
                if buf.len() != off + 2 + inner_len || inner_len > 1500 {
                    return Err(NetError::InvalidControlFrame);
                }
                Ok(Self::HopForward {
                    next_hop,
                    inner: buf[off + 2..].to_vec(),
                })
            }
            _ => Err(NetError::InvalidControlFrame),
        }
    }
}

pub const MAX_UNSCHEDULED_CODE_CHANGES: u8 = 8;
pub const RETURN_WINDOW: Duration = Duration::from_secs(300);
pub const MAX_RETURN_CODES: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WrongCode {
    NotACode,
    Counted,
    ReplaceCode,
    Retired,
}

struct ReturnCode {
    pin: PinCode,
    slot_id: [u8; 8],
    expires_at: Instant,
}

pub struct MeetingSession {
    pub room_id: u32,
    pub local_sender_id: u16,
    initial_pin: Option<PinCode>,
    organizer_rejoin_slot: Option<[u8; 8]>,
    organizer_rejoin_secret: Option<[u8; ORG_REJOIN_SECRET_LEN]>,
    live_key: Option<SessionKey>,
    second_pin: Option<PinCode>,
    epoch: u64,
    last_rotation: Instant,
    participant_count: usize,
    pub transport_path: TransportPath,
    punch_started_at: Option<Instant>,
    pub tx_queue: TwoLanePriorityQueue,
    pub rate_controller: GccRateController,
    pub speakers: HashMap<u16, ActiveSpeakerTracker>,
    wrong_codes: HashMap<[u8; 8], u8>,
    unscheduled_code_changes: u8,
    seen_sender_ids: HashSet<u16>,
    return_codes: VecDeque<ReturnCode>,
}

impl Drop for MeetingSession {
    fn drop(&mut self) {
        if let Some(ref mut sec) = self.organizer_rejoin_secret {
            sec.zeroize();
        }
    }
}

impl MeetingSession {
    pub fn new_waiting(room_id: u32, local_sender_id: u16, now: Instant) -> Result<Self, NetError> {
        let initial_pin = PinCode::generate()?;
        Ok(Self::new_waiting_with_pin(
            room_id,
            local_sender_id,
            initial_pin,
            now,
        ))
    }

    pub fn new_waiting_with_pin(
        room_id: u32,
        local_sender_id: u16,
        initial_pin: PinCode,
        now: Instant,
    ) -> Self {
        Self {
            room_id,
            local_sender_id,
            initial_pin: Some(initial_pin),
            organizer_rejoin_slot: None,
            organizer_rejoin_secret: None,
            live_key: None,
            second_pin: None,
            epoch: 0,
            last_rotation: now,
            participant_count: 1,
            transport_path: TransportPath::HolePunching,
            punch_started_at: None,
            tx_queue: TwoLanePriorityQueue::new(512),
            rate_controller: GccRateController::new(2_400),
            speakers: HashMap::new(),
            wrong_codes: HashMap::new(),
            unscheduled_code_changes: 0,
            seen_sender_ids: HashSet::new(),
            return_codes: VecDeque::new(),
        }
    }

    pub fn keep_code_for_return(&mut self, now: Instant) -> Vec<[u8; 8]> {
        let Some(pin) = self.second_pin().and_then(|pin| PinCode::parse(pin).ok()) else {
            return Vec::new();
        };
        self.keep_pin_for_return(pin, now)
    }

    pub fn keep_pin_for_return(&mut self, pin: PinCode, now: Instant) -> Vec<[u8; 8]> {
        let mut dropped = Vec::new();
        let slot_id = compute_slot_id(&pin);
        if !self.answers_code_slot(&slot_id) {
            return dropped;
        }
        self.return_codes.retain(|code| code.slot_id != slot_id);
        self.return_codes.push_back(ReturnCode {
            pin,
            slot_id,
            expires_at: now + RETURN_WINDOW,
        });
        while self.return_codes.len() > MAX_RETURN_CODES {
            if let Some(oldest) = self.return_codes.pop_front() {
                self.wrong_codes.remove(&oldest.slot_id);
                dropped.push(oldest.slot_id);
            }
        }
        dropped
    }

    pub fn return_pin(&self, slot_id: &[u8; 8]) -> Option<&str> {
        self.return_codes
            .iter()
            .find(|code| code.slot_id == *slot_id)
            .map(|code| code.pin.as_str())
    }

    pub fn return_slot_ids(&self) -> Vec<[u8; 8]> {
        self.return_codes
            .iter()
            .map(|code| code.slot_id)
            .filter(|slot_id| {
                self.answers_code_slot(slot_id) && self.second_slot_id() != Some(*slot_id)
            })
            .collect()
    }

    pub fn take_expired_return_slots(&mut self, now: Instant) -> Vec<[u8; 8]> {
        let mut expired = Vec::new();
        self.return_codes.retain(|code| {
            let keep = now < code.expires_at;
            if !keep {
                expired.push(code.slot_id);
            }
            keep
        });
        let current = self.second_slot_id();
        expired.retain(|slot_id| Some(*slot_id) != current);
        for slot_id in &expired {
            self.wrong_codes.remove(slot_id);
        }
        expired
    }

    pub fn set_organizer_rejoin(&mut self, slot: [u8; 8], secret: [u8; ORG_REJOIN_SECRET_LEN]) {
        self.organizer_rejoin_slot = Some(slot);
        self.organizer_rejoin_secret = Some(secret);
    }

    pub fn organizer_rejoin(&self) -> Option<([u8; 8], [u8; ORG_REJOIN_SECRET_LEN])> {
        Some((self.organizer_rejoin_slot?, self.organizer_rejoin_secret?))
    }

    pub fn organizer_rejoin_slot_id(&self) -> Option<[u8; 8]> {
        self.organizer_rejoin_slot
    }

    pub fn initial_pin(&self) -> Option<&str> {
        self.initial_pin.as_ref().map(|p| p.as_str())
    }

    pub fn initial_slot_id(&self) -> Option<[u8; 8]> {
        self.initial_pin.as_ref().map(compute_slot_id)
    }

    pub fn second_pin(&self) -> Option<&str> {
        self.second_pin.as_ref().map(|p| p.as_str())
    }

    pub fn second_slot_id(&self) -> Option<[u8; 8]> {
        self.second_pin.as_ref().map(compute_slot_id)
    }

    pub fn answers_code_slot(&self, slot_id: &[u8; 8]) -> bool {
        self.wrong_codes.get(slot_id).copied().unwrap_or(0) < MAX_AUTH_ATTEMPTS
    }

    pub fn accepts_code_attempt(&self, slot_id: &[u8; 8]) -> bool {
        let current = self.initial_slot_id() == Some(*slot_id)
            || self.second_slot_id() == Some(*slot_id)
            || self.organizer_rejoin_slot_id() == Some(*slot_id)
            || self.return_pin(slot_id).is_some();
        current && self.answers_code_slot(slot_id)
    }

    pub fn code_slot_to_register(&self) -> Option<[u8; 8]> {
        self.initial_slot_id()
            .or_else(|| self.second_slot_id())
            .filter(|slot| self.answers_code_slot(slot))
    }

    pub fn record_wrong_code(&mut self, slot_id: [u8; 8]) -> WrongCode {
        let is_initial = self.initial_slot_id() == Some(slot_id);
        if !is_initial
            && self.second_slot_id() != Some(slot_id)
            && self.return_pin(&slot_id).is_none()
        {
            return WrongCode::NotACode;
        }
        let tries = self.wrong_codes.entry(slot_id).or_insert(0);
        *tries = tries.saturating_add(1);
        if *tries < MAX_AUTH_ATTEMPTS {
            WrongCode::Counted
        } else if is_initial && self.unscheduled_code_changes < MAX_UNSCHEDULED_CODE_CHANGES {
            WrongCode::ReplaceCode
        } else {
            WrongCode::Retired
        }
    }

    pub fn replace_initial_code(&mut self) -> Result<Option<[u8; 8]>, NetError> {
        let Some(old_slot) = self.initial_slot_id() else {
            return Ok(None);
        };
        if self.unscheduled_code_changes >= MAX_UNSCHEDULED_CODE_CHANGES {
            self.wrong_codes.insert(old_slot, MAX_AUTH_ATTEMPTS);
            return Ok(None);
        }
        let mut fresh = PinCode::generate()?;
        for _ in 0..8 {
            if compute_slot_id(&fresh) != old_slot {
                break;
            }
            fresh = PinCode::generate()?;
        }
        self.initial_pin = Some(fresh);
        self.unscheduled_code_changes = self.unscheduled_code_changes.saturating_add(1);
        self.reset_code_tries(Some(old_slot));
        Ok(Some(old_slot))
    }

    pub fn replace_second_code(&mut self, now: Instant) -> Result<Option<[u8; 8]>, NetError> {
        if self.unscheduled_code_changes >= MAX_UNSCHEDULED_CODE_CHANGES {
            return Ok(None);
        }
        let rotated = self.rotate_second_pin(now)?;
        if rotated.is_some() {
            self.unscheduled_code_changes = self.unscheduled_code_changes.saturating_add(1);
        }
        Ok(rotated)
    }

    fn reset_code_tries(&mut self, old_slot: Option<[u8; 8]>) {
        let returning: Vec<[u8; 8]> = self.return_codes.iter().map(|code| code.slot_id).collect();
        if let Some(old) = old_slot
            && !returning.contains(&old)
        {
            self.wrong_codes.remove(&old);
        }
        let initial = self.initial_slot_id();
        let mutual = self.second_slot_id();
        self.wrong_codes.retain(|slot, _| {
            Some(*slot) == initial || Some(*slot) == mutual || returning.contains(slot)
        });
    }

    pub fn live_key(&self) -> Option<&SessionKey> {
        self.live_key.as_ref()
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn participant_count(&self) -> usize {
        self.participant_count
    }

    pub fn layout_mode(&self) -> LayoutMode {
        LayoutMode::for_participant_count(self.participant_count)
    }

    fn sync_transport_path(&mut self) {
        if self.participant_count >= 3 {
            self.transport_path = TransportPath::BlindMicroSfu;
        } else if self.participant_count == 2 && self.transport_path == TransportPath::BlindMicroSfu
        {
            self.transport_path = TransportPath::TurnRelay;
        }
    }

    pub fn sync_participant_count(&mut self, total_count: usize) {
        self.participant_count = total_count.max(1);
        self.sync_transport_path();
    }

    pub fn sync_epoch(
        &mut self,
        remote_epoch: u64,
        now: Instant,
    ) -> Result<Option<[u8; 8]>, NetError> {
        if remote_epoch <= self.epoch {
            return Ok(None);
        }
        self.advance_second_pin(remote_epoch, now)
    }

    fn advance_second_pin(
        &mut self,
        epoch: u64,
        now: Instant,
    ) -> Result<Option<[u8; 8]>, NetError> {
        let Some(ref key) = self.live_key else {
            return Ok(None);
        };
        let old_slot = self.second_pin.as_ref().map(compute_slot_id);
        self.epoch = epoch;
        self.second_pin = Some(derive_second_pin(key, epoch)?);
        self.last_rotation = now;
        self.reset_code_tries(old_slot);
        Ok(old_slot)
    }

    pub fn adopt_group_key(&mut self, live_key: SessionKey) -> Result<Option<[u8; 8]>, NetError> {
        let old_slot = self.second_pin.as_ref().map(compute_slot_id);
        let mutual = derive_second_pin(&live_key, self.epoch)?;
        self.live_key = Some(live_key);
        self.second_pin = Some(mutual);
        self.reset_code_tries(old_slot);
        Ok(old_slot)
    }

    pub fn open_live_session(
        &mut self,
        live_key: SessionKey,
        now: Instant,
    ) -> Result<Option<[u8; 8]>, NetError> {
        let burned_slot = self.initial_pin.take().map(|p| compute_slot_id(&p));
        let mutual = derive_second_pin(&live_key, 0)?;
        self.live_key = Some(live_key);
        self.second_pin = Some(mutual);
        self.epoch = 0;
        self.last_rotation = now;
        self.participant_count = 2;
        self.punch_started_at = Some(now);
        self.reset_code_tries(burned_slot);
        Ok(burned_slot)
    }

    pub fn join_live_session(
        &mut self,
        room_id: u32,
        live_key: SessionKey,
        epoch: u64,
        participant_count: usize,
        now: Instant,
    ) -> Result<(), NetError> {
        self.room_id = room_id;
        self.initial_pin = None;
        let mutual = derive_second_pin(&live_key, epoch)?;
        self.live_key = Some(live_key);
        self.second_pin = Some(mutual);
        self.epoch = epoch;
        self.last_rotation = now;
        self.participant_count = participant_count.max(2);
        self.punch_started_at = Some(now);
        self.transport_path = TransportPath::HolePunching;
        self.sync_transport_path();
        self.reset_code_tries(None);
        Ok(())
    }

    pub fn on_direct_punch_confirmed(&mut self) {
        if self.participant_count <= 2 {
            self.transport_path = TransportPath::DirectPeer;
        }
    }

    pub fn tick(&mut self, now: Instant, is_leader: bool) -> Result<Option<[u8; 8]>, NetError> {
        if self.transport_path == TransportPath::HolePunching
            && let Some(started) = self.punch_started_at
            && now.duration_since(started) >= TURN_FALLBACK_TIMEOUT
        {
            self.transport_path = TransportPath::TurnRelay;
        }

        if is_leader
            && self.live_key.is_some()
            && now.duration_since(self.last_rotation) >= SECOND_PIN_ROTATION_INTERVAL
        {
            return self.rotate_second_pin(now);
        }
        Ok(None)
    }

    pub fn on_participant_joined(&mut self, sender_id: u16) {
        self.participant_count = self.participant_count.saturating_add(1);
        self.speakers.insert(sender_id, ActiveSpeakerTracker::new());
        self.sync_transport_path();
    }

    pub fn on_participant_left(&mut self, sender_id: u16) {
        self.speakers.remove(&sender_id);
        self.participant_count = self.participant_count.saturating_sub(1).max(1);
        self.sync_transport_path();
    }

    pub fn rotate_second_pin(&mut self, now: Instant) -> Result<Option<[u8; 8]>, NetError> {
        self.advance_second_pin(self.epoch.saturating_add(1), now)
    }

    pub fn note_sender_id(&mut self, sender_id: u16) {
        self.seen_sender_ids.insert(sender_id);
    }

    pub fn sender_id_in_use(&self, sender_id: u16) -> bool {
        sender_id == self.local_sender_id || self.seen_sender_ids.contains(&sender_id)
    }
}

pub fn lan_announce_targets() -> Vec<SocketAddr> {
    let mut targets = vec![
        SocketAddr::from((LAN_MULTICAST_ADDR, LAN_DISCOVERY_PORT)),
        SocketAddr::from((Ipv4Addr::BROADCAST, LAN_DISCOVERY_PORT)),
    ];
    if let Some(local) = main_local_address() {
        let [a, b, c, _] = local.octets();
        targets.push(SocketAddr::from(([a, b, c, 255], LAN_DISCOVERY_PORT)));
    }
    targets
}

fn main_local_address() -> Option<Ipv4Addr> {
    let probe = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    probe.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
    match probe.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(local) if local.is_private() || local.is_link_local() => Some(local),
        _ => None,
    }
}

fn udp_socket(domain: Domain) -> Result<Socket, NetError> {
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    let _ = sock.set_send_buffer_size(UDP_SOCKET_BUF_BYTES);
    let _ = sock.set_recv_buffer_size(UDP_SOCKET_BUF_BYTES);
    Ok(sock)
}

pub fn bind_udp_for_target(target: SocketAddr, port: u16) -> Result<UdpSocket, NetError> {
    let (domain, bind_addr) = match target {
        SocketAddr::V4(_) => (Domain::IPV4, SocketAddr::from(([0, 0, 0, 0], port))),
        SocketAddr::V6(_) => (
            Domain::IPV6,
            SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 0], port)),
        ),
    };
    let sock = udp_socket(domain)?;
    sock.set_nonblocking(true)?;
    sock.bind(&bind_addr.into())?;
    let socket: UdpSocket = sock.into();
    if matches!(target, SocketAddr::V4(_)) {
        let _ = socket.set_broadcast(true);
        let _ = socket.set_multicast_loop_v4(true);
    }
    Ok(socket)
}

pub fn bind_relay_udp(bind_addr: &str) -> Result<UdpSocket, NetError> {
    let addr: SocketAddr = bind_addr.parse().map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid bind address")
    })?;
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = udp_socket(domain)?;
    sock.bind(&addr.into())?;
    let socket: UdpSocket = sock.into();
    socket.set_read_timeout(Some(Duration::from_millis(250)))?;
    Ok(socket)
}

pub fn bind_lan_discovery_udp() -> Result<UdpSocket, NetError> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    #[cfg(target_os = "macos")]
    sock.set_reuse_port(true)?;
    let _ = sock.set_recv_buffer_size(UDP_SOCKET_BUF_BYTES);
    sock.set_nonblocking(true)?;
    let addr: SocketAddr = ([0, 0, 0, 0], LAN_DISCOVERY_PORT).into();
    sock.bind(&addr.into())?;
    let udp: UdpSocket = sock.into();
    let _ = udp.set_broadcast(true);
    let _ = udp.set_multicast_loop_v4(true);
    let _ = udp.join_multicast_v4(&LAN_MULTICAST_ADDR, &Ipv4Addr::UNSPECIFIED);
    if let Some(local) = main_local_address() {
        let _ = udp.join_multicast_v4(&LAN_MULTICAST_ADDR, &local);
    }
    #[cfg(target_os = "macos")]
    ask_for_local_network_access();
    Ok(udp)
}

#[cfg(target_os = "macos")]
fn ask_for_local_network_access() {
    if let Ok(probe) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) {
        let _ = probe.connect((LAN_MULTICAST_ADDR, LAN_DISCOVERY_PORT));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_crypto::derive_organizer_rejoin;

    #[test]
    fn mutual_pin_persists_across_joins_and_rotates_only_after_10_minutes() {
        let t0 = Instant::now();
        let mut host = MeetingSession::new_waiting(101, 1, t0).unwrap();
        let mut peer2 = MeetingSession::new_waiting(999, 2, t0).unwrap();

        let init_pin = PinCode::parse(host.initial_pin().unwrap()).unwrap();
        let slot_id = compute_slot_id(&init_pin);
        let (org_slot, org_secret) = derive_organizer_rejoin(&[5u8; 32], &init_pin);
        host.set_organizer_rejoin(org_slot, org_secret);

        let context = core_group::v3::bind_public_context(PROTOCOL_VERSION, &slot_id, 2, 1);
        let mut rng = core_crypto::pq_mlkem1024::OsEntropy;
        let mut host_meeting = core_group::v3::HushHost::new(1).unwrap();
        let mut peer_meeting = core_group::v3::HushGuest::new(2).unwrap();
        let offer = peer_meeting
            .initiate(init_pin.as_str().as_bytes(), &context, b"", &mut rng)
            .unwrap();
        let answer = host_meeting
            .respond(
                init_pin.as_str().as_bytes(),
                &context,
                b"",
                &offer,
                &mut rng,
            )
            .unwrap();
        let (peer_key, seal) = peer_meeting
            .finish(init_pin.as_str().as_bytes(), &context, &answer, &mut rng)
            .unwrap();
        let host_key = host_meeting.finish(&seal, &mut rng).unwrap();
        assert!(peer_key.constant_time_eq(&host_key));

        let join_sig = ControlSignal::PakeInit {
            slot_id,
            room_id: 0,
            sender_id: 2,
            target_sender_id: 1,
            payload: offer,
        };
        assert_eq!(ControlSignal::decode(&join_sig.encode()).unwrap(), join_sig);

        let burned = host.open_live_session(host_key.clone(), t0).unwrap();
        assert_eq!(burned, Some(slot_id));
        assert_eq!(host.organizer_rejoin_slot_id(), Some(org_slot));

        peer2
            .join_live_session(101, host_key.clone(), 0, 2, t0)
            .unwrap();
        peer2.set_organizer_rejoin(org_slot, org_secret);
        assert_eq!(peer2.organizer_rejoin(), Some((org_slot, org_secret)));

        let m0 = host.second_pin().unwrap().to_owned();
        assert_eq!(host.second_pin(), peer2.second_pin());

        host.on_participant_joined(3);
        host.on_participant_joined(4);
        assert_eq!(host.second_pin().unwrap(), m0);
        assert_eq!(host.layout_mode(), LayoutMode::FourPeerGrid);
        assert!(
            host.tick(t0 + Duration::from_secs(599), true)
                .unwrap()
                .is_none()
        );

        let old_slot = host.tick(t0 + Duration::from_secs(600), true).unwrap();
        assert!(old_slot.is_some());
        assert_ne!(host.second_pin().unwrap(), m0);
    }

    #[test]
    fn lan_discovery_allows_multiple_listeners_on_same_machine() {
        let a = bind_lan_discovery_udp().unwrap();
        let b = bind_lan_discovery_udp().unwrap();
        drop(a);
        drop(b);
    }

    fn live_session(now: Instant) -> MeetingSession {
        let mut host = MeetingSession::new_waiting(7, 1, now).unwrap();
        host.open_live_session(SessionKey::from_bytes([1; 32]), now)
            .unwrap();
        host
    }

    #[test]
    fn the_code_showing_when_someone_leaves_lets_them_return_for_a_while() {
        let start = Instant::now();
        let mut host = live_session(start);
        let shown = host.second_pin().unwrap().to_owned();
        let slot = host.second_slot_id().unwrap();
        host.keep_code_for_return(start);
        host.adopt_group_key(SessionKey::from_bytes([2; 32]))
            .unwrap();
        assert_ne!(host.second_pin().unwrap(), shown);
        assert!(host.accepts_code_attempt(&slot));
        assert_eq!(host.return_pin(&slot), Some(shown.as_str()));
        assert_eq!(host.return_slot_ids(), vec![slot]);

        let almost = start + RETURN_WINDOW - Duration::from_secs(1);
        assert!(host.take_expired_return_slots(almost).is_empty());
        assert_eq!(
            host.take_expired_return_slots(start + RETURN_WINDOW),
            vec![slot]
        );
        assert!(!host.accepts_code_attempt(&slot));
        assert_eq!(host.return_pin(&slot), None);
    }

    #[test]
    fn a_code_that_changed_for_another_reason_stops_working_at_once() {
        let now = Instant::now();
        let mut host = live_session(now);
        let slot = host.second_slot_id().unwrap();
        host.adopt_group_key(SessionKey::from_bytes([3; 32]))
            .unwrap();
        assert!(!host.accepts_code_attempt(&slot));
        assert!(host.return_slot_ids().is_empty());
    }

    #[test]
    fn a_returning_code_allows_three_wrong_tries_and_keeps_the_count() {
        let now = Instant::now();
        let mut host = live_session(now);
        let slot = host.second_slot_id().unwrap();
        assert_eq!(host.record_wrong_code(slot), WrongCode::Counted);
        host.keep_code_for_return(now);
        host.adopt_group_key(SessionKey::from_bytes([4; 32]))
            .unwrap();
        assert_eq!(host.record_wrong_code(slot), WrongCode::Counted);
        assert!(host.accepts_code_attempt(&slot));
        assert_eq!(host.record_wrong_code(slot), WrongCode::Retired);
        assert!(!host.accepts_code_attempt(&slot));
        assert!(host.return_slot_ids().is_empty());
    }

    #[test]
    fn only_the_latest_few_returning_codes_are_kept() {
        let now = Instant::now();
        let mut host = live_session(now);
        let mut slots = Vec::new();
        let mut dropped = Vec::new();
        for key in 10..20u8 {
            slots.push(host.second_slot_id().unwrap());
            dropped.extend(host.keep_code_for_return(now));
            host.adopt_group_key(SessionKey::from_bytes([key; 32]))
                .unwrap();
        }
        let kept = host.return_slot_ids();
        assert!(kept.len() <= MAX_RETURN_CODES);
        assert!(kept.iter().all(|slot| slots[5..].contains(slot)));
        assert!(dropped.contains(&slots[0]) || kept.contains(&slots[0]));
        assert!(dropped.len() + kept.len() >= slots.len() - 1);
    }

    #[test]
    fn a_line_that_always_loses_keeps_its_quality_and_a_full_one_does_not() {
        let mut dice = 0x2545_f491_4f6c_dd1du64;
        for (lost, capacity, least, most) in [
            (0.05, 9_000.0, 900, 2_800),
            (0.15, 9_000.0, 700, 2_800),
            (0.0, 500.0, 100, 560),
        ] {
            let mut rate = GccRateController::new(1_500);
            let begin = Instant::now();
            let mut sum = 0;
            for step in 0..480u32 {
                let sent = f64::from(rate.target_video_kbps()) + 60.0;
                let packets = (sent * 250.0 / 8.0 / 1_100.0).ceil().max(12.0) as u32;
                let gone = (0..packets)
                    .filter(|_| {
                        dice ^= dice << 13;
                        dice ^= dice >> 7;
                        dice ^= dice << 17;
                        (dice % 10_000) as f64 / 10_000.0 < lost
                    })
                    .count() as f64;
                let through = (sent * (1.0 - gone / f64::from(packets))).min(capacity);
                let loss = 1.0 - through / sent;
                let report = ReceiverTelemetry {
                    highest_seq: step,
                    packet_loss_bps: (loss * 10_000.0) as u16,
                    jitter_ms: if sent > capacity { 60 } else { 10 },
                    estimated_goodput_kbps: through as u32,
                    flags: 1,
                };
                let now = begin + Duration::from_millis(250) * step;
                rate.on_telemetry_with_tx(now, report, sent as u32);
                if step >= 240 {
                    sum += rate.target_video_kbps() / 240;
                }
            }
            println!("{lost} lost, room for {capacity}: {sum} kbit/s");
            assert!((least..=most).contains(&sum), "{lost} {capacity}: {sum}");
        }
    }

    #[test]
    fn a_big_picture_leaves_evenly_and_voice_goes_first() {
        let mut queue = TwoLanePriorityQueue::new(512);
        let begin = Instant::now();
        for _ in 0..40 {
            queue.push_video(vec![1; 1_160]);
        }
        let mut left = 0;
        let mut most_at_once = 0;
        let mut finished = None;
        for step in 0..40u32 {
            let now = begin + Duration::from_millis(3) * step;
            queue.push_audio(vec![0; 100]);
            let mut at_once = 0;
            let mut voice_first = true;
            while let Some(packet) = queue.pop_due(1_000, now) {
                assert_eq!(packet[0] == 0, voice_first);
                voice_first = false;
                at_once += usize::from(packet[0] == 1);
            }
            left += at_once;
            most_at_once = most_at_once.max(at_once);
            if left == 40 {
                finished.get_or_insert(step * 3);
            }
        }
        println!("40 pieces: {most_at_once} at once, done after {finished:?} ms");
        assert!(most_at_once <= 12);
        assert!(finished.unwrap() <= 60);
        queue.push_video(vec![1; 500]);
        let later = begin + Duration::from_secs(1);
        assert!(queue.pop_due(1_000, later).is_some());
    }

    #[test]
    fn a_silent_muted_person_is_not_reported_as_lost() {
        let start = Instant::now();
        let mut monitor = RxLinkMonitor::new(start);
        let mut now = start;
        for seq in 1..40 {
            now += Duration::from_millis(250);
            monitor.on_packet(2, 4, seq, 60, now);
            monitor.on_packet(2, 2, seq, 60, now);
            assert_eq!(monitor.snapshot_and_reset(now).packet_loss_bps, 0);
        }
        monitor.on_packet(2, 0, 1, 100, now);
        monitor.on_packet(2, 0, 11, 100, now);
        assert!(monitor.snapshot_and_reset(now).packet_loss_bps > 7_000);
    }

    #[test]
    fn the_shaky_connection_of_someone_who_went_quiet_is_forgotten() {
        for keepalives in [false, true] {
            let start = Instant::now();
            let mut monitor = RxLinkMonitor::new(start);
            let mut now = start;
            for seq in 1..200 {
                now += Duration::from_millis(if seq % 2 == 0 { 5 } else { 205 });
                monitor.on_packet(2, 0, seq, 100, now);
                monitor.on_packet(3, 0, seq, 100, start + Duration::from_millis(20) * seq);
            }
            assert!(monitor.snapshot_and_reset(now).jitter_ms > 150);
            for seq in 200..400 {
                now += Duration::from_millis(20);
                monitor.on_packet(3, 0, seq, 100, now);
                if keepalives && seq % 30 == 0 {
                    monitor.on_packet(2, 0, seq, 100, now);
                }
                monitor.snapshot_and_reset(now);
            }
            assert!(monitor.snapshot_and_reset(now).jitter_ms < 20);
        }
    }

    #[test]
    fn quality_survives_silence_and_recovers_from_a_bad_spell() {
        let lost = ReceiverTelemetry {
            highest_seq: 1,
            packet_loss_bps: 10_000,
            jitter_ms: 8,
            estimated_goodput_kbps: 4,
            flags: 0,
        };
        let mut now = Instant::now();
        let mut rate = GccRateController::new(2_400);
        for _ in 0..80 {
            now += Duration::from_millis(250);
            rate.on_quiet_telemetry(now, lost);
        }
        assert_eq!(rate.target_video_kbps(), 2_400);
        assert_eq!(rate.last_loss_bps(), 0);

        for _ in 0..80 {
            now += Duration::from_millis(250);
            rate.on_telemetry_with_tx(now, lost, 700);
        }
        assert_eq!(
            QualityTier::from_available_kbps(rate.target_video_kbps()),
            QualityTier::Tier0AudioOnly
        );
        for _ in 0..60 {
            now += Duration::from_millis(250);
            rate.on_quiet_telemetry(now, lost);
        }
        assert_eq!(rate.target_video_kbps(), QUIET_RECOVERY_KBPS);
    }

    #[test]
    fn a_link_that_delivers_nothing_lowers_the_quality() {
        let mut now = Instant::now();
        let mut rate = GccRateController::new(2_400);
        for _ in 0..40 {
            now += Duration::from_millis(250);
            rate.on_telemetry_with_tx(
                now,
                ReceiverTelemetry {
                    highest_seq: 1,
                    packet_loss_bps: 0,
                    jitter_ms: 8,
                    estimated_goodput_kbps: 4,
                    flags: 0,
                },
                700,
            );
        }
        assert_eq!(
            QualityTier::from_available_kbps(rate.target_video_kbps()),
            QualityTier::Tier0AudioOnly
        );
    }

    #[test]
    fn several_people_talking_do_not_look_like_a_shaky_connection() {
        let start = Instant::now();
        let mut monitor = RxLinkMonitor::new(start);
        for step in 0..400u32 {
            let base = start + Duration::from_millis(20 * u64::from(step));
            monitor.on_packet(2, 0, step, 100, base);
            monitor.on_packet(3, 0, step, 100, base + Duration::from_millis(3));
            monitor.on_packet(4, 0, step, 100, base + Duration::from_millis(11));
        }
        assert!(monitor.jitter_ms() <= 1, "{}", monitor.jitter_ms());
    }

    #[test]
    fn each_new_meeting_generates_distinct_initial_code() {
        let now = Instant::now();
        let s1 = MeetingSession::new_waiting(1, 1, now).unwrap();
        let s2 = MeetingSession::new_waiting(2, 1, now).unwrap();
        assert_ne!(s1.initial_pin(), s2.initial_pin());
    }
}
