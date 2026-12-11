pub mod chunk;
pub mod cookie;
pub mod hushv3;
pub mod relay_link;

use core_crypto::{
    CONFIRM_MAC_LEN, MAX_AUTH_ATTEMPTS, MICRO_SFU_HEADER_LEN, MediaCipher, MicroSfuHeader,
    ORG_REJOIN_SECRET_LEN, PinCode, SPAKE2_SHARE_LEN, SessionKey, WRAPPED_KEY_LEN, compute_slot_id,
    derive_mutual_pin,
};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};
use thiserror::Error;
use zeroize::Zeroize;

pub const TURN_FALLBACK_TIMEOUT: Duration = Duration::from_millis(800);
pub const MUTUAL_PIN_ROTATION_INTERVAL: Duration = Duration::from_secs(600);
pub const TELEMETRY_INTERVAL: Duration = Duration::from_millis(250);
pub const TELEMETRY_PACKET_LEN: usize = 20;
pub const CONTROL_MAGIC: [u8; 4] = *b"P2C3";
pub const PROTOCOL_VERSION: u8 = 3;
pub const LEGACY_PROTOCOL_VERSION: u8 = 0;
pub const LAN_DISCOVERY_PORT: u16 = 3479;
pub const LAN_MULTICAST_ADDR: Ipv4Addr = Ipv4Addr::new(239, 255, 77, 88);
const UDP_SOCKET_BUF_BYTES: usize = 2 * 1024 * 1024;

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
    DirectP2p,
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
            highest_seq: u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]),
            packet_loss_bps: u16::from_be_bytes([buf[4], buf[5]]),
            jitter_ms: u16::from_be_bytes([buf[6], buf[7]]),
            estimated_goodput_kbps: u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]),
            flags: u16::from_be_bytes([buf[12], buf[13]]),
        })
    }
}

struct StreamSeqTracker {
    highest_seq: u32,
    seen_mask: u64,
    initialized: bool,
    window_received: u32,
    window_expected: u32,
}

impl StreamSeqTracker {
    fn new() -> Self {
        Self {
            highest_seq: 0,
            seen_mask: 0,
            initialized: false,
            window_received: 0,
            window_expected: 0,
        }
    }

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

pub struct RxLinkMonitor {
    streams: HashMap<(u16, u8), StreamSeqTracker>,
    window_start: Instant,
    rx_wire_bytes: u64,
    highest_seq: u32,
    last_arrival: Option<Instant>,
    last_gap_ms: Option<f32>,
    jitter_ms: f32,
    video_observed: bool,
}

impl RxLinkMonitor {
    pub fn new(now: Instant) -> Self {
        Self {
            streams: HashMap::new(),
            window_start: now,
            rx_wire_bytes: 0,
            highest_seq: 0,
            last_arrival: None,
            last_gap_ms: None,
            jitter_ms: 8.0,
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
            .saturating_add((udp_payload_len + 28) as u64);
        self.highest_seq = self.highest_seq.max(seq_num);
        if media_kind == 1 || media_kind == 7 {
            self.video_observed = true;
        }
        if media_kind == 0 || media_kind == 1 || media_kind == 6 || media_kind == 7 {
            self.streams
                .entry((sender_id, media_kind))
                .or_insert_with(StreamSeqTracker::new)
                .observe(seq_num);
        }
        if media_kind == 0 {
            if let Some(prev) = self.last_arrival {
                let gap = now.duration_since(prev).as_secs_f32() * 1000.0;
                if (2.0..220.0).contains(&gap) {
                    if let Some(prev_gap) = self.last_gap_ms {
                        let d = (gap - prev_gap).abs();
                        self.jitter_ms += (d - self.jitter_ms) / 16.0;
                    }
                    self.last_gap_ms = Some(gap);
                } else if gap >= 220.0 {
                    self.last_gap_ms = None;
                }
            }
            self.last_arrival = Some(now);
        }
    }

    pub fn remove_peer(&mut self, sender_id: u16) {
        self.streams.retain(|&(id, _), _| id != sender_id);
    }

    pub fn jitter_ms(&self) -> u16 {
        self.jitter_ms.round().clamp(0.0, 2000.0) as u16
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
            .map_or(10_000, |v| v.min(10_000)) as u16;
        let flags = if self.video_observed { 1 } else { 0 };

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

        if report.jitter_ms < self.baseline_jitter_ms {
            self.baseline_jitter_ms = report.jitter_ms;
        }
        let jitter_spike = report.jitter_ms.saturating_sub(self.baseline_jitter_ms);
        let severe_loss = report.packet_loss_bps >= 450;
        let heavy_jitter = jitter_spike >= 80 || report.jitter_ms >= 130;
        let throughput_capped = report.packet_loss_bps >= 200
            && tx_kbps >= 100
            && report.estimated_goodput_kbps > 0
            && report.estimated_goodput_kbps * 100 < tx_kbps * 72;

        if severe_loss || heavy_jitter || throughput_capped {
            self.bad_streak = self.bad_streak.saturating_add(1);
            self.clean_since = None;
        } else {
            self.bad_streak = 0;
        }

        let should_backoff = (severe_loss && self.bad_streak >= 2) || self.bad_streak >= 3;

        if should_backoff {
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
        } else if report.packet_loss_bps < 150 && jitter_spike < 45 && report.jitter_ms < 90 {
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
        std::env::var("P2P_NET_SIM")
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
        let wire_bytes = pkt.len() + 28;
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
        if self.in_bad_state {
            if u < p_b2g {
                self.in_bad_state = false;
            }
        } else if u < p_g2b {
            self.in_bad_state = true;
        }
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
        let mut ready = Vec::new();
        let mut remaining = Vec::with_capacity(self.queue.len());
        for item in self.queue.drain(..) {
            if item.0 <= now {
                self.packets_delivered += 1;
                ready.push((item.1, item.2));
            } else {
                remaining.push(item);
            }
        }
        self.queue = remaining;
        ready
    }
}
pub struct TwoLanePriorityQueue {
    audio_lane: VecDeque<Vec<u8>>,
    video_lane: VecDeque<Vec<u8>>,
    max_video_packets: usize,
}

impl TwoLanePriorityQueue {
    pub fn new(max_video_packets: usize) -> Self {
        Self {
            audio_lane: VecDeque::with_capacity(32),
            video_lane: VecDeque::with_capacity(max_video_packets.max(64)),
            max_video_packets: max_video_packets.max(64),
        }
    }

    pub fn push_audio(&mut self, packet: Vec<u8>) {
        self.audio_lane.push_back(packet);
    }

    pub fn push_video(&mut self, packet: Vec<u8>) {
        while self.video_lane.len() >= self.max_video_packets {
            self.video_lane.pop_front();
        }
        self.video_lane.push_back(packet);
    }

    pub fn clear_video(&mut self) {
        self.video_lane.clear();
    }

    pub fn pop_next(&mut self) -> Option<Vec<u8>> {
        self.audio_lane
            .pop_front()
            .or_else(|| self.video_lane.pop_front())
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
        Self {
            ema_energy: 0.0,
            sustained_ms: 0,
            hold_remaining_ms: 0,
            active: false,
        }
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
}

impl ControlSignal {
    pub fn encode(&self) -> Vec<u8> {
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
            Self::PakeInit {
                slot_id,
                room_id,
                sender_id,
                target_sender_id,
                payload,
            } => {
                return hushv3::encode(
                    hushv3::HUSH_FRAME_PAKE_OFFER,
                    slot_id,
                    *room_id,
                    *sender_id,
                    *target_sender_id,
                    payload,
                );
            }
            Self::PakeResp {
                slot_id,
                room_id,
                sender_id,
                target_sender_id,
                payload,
            } => {
                return hushv3::encode(
                    hushv3::HUSH_FRAME_PAKE_ANSWER,
                    slot_id,
                    *room_id,
                    *sender_id,
                    *target_sender_id,
                    payload,
                );
            }
            Self::PakeFin {
                slot_id,
                room_id,
                sender_id,
                target_sender_id,
                payload,
            } => {
                return hushv3::encode(
                    hushv3::HUSH_FRAME_PAKE_SEAL,
                    slot_id,
                    *room_id,
                    *sender_id,
                    *target_sender_id,
                    payload,
                );
            }
            Self::KeyPackage {
                slot_id,
                room_id,
                sender_id,
                target_sender_id,
                payload,
            } => {
                return hushv3::encode(
                    hushv3::HUSH_FRAME_KEY_PACKAGE,
                    slot_id,
                    *room_id,
                    *sender_id,
                    *target_sender_id,
                    payload,
                );
            }
            Self::Welcome {
                slot_id,
                room_id,
                sender_id,
                target_sender_id,
                payload,
            } => {
                return hushv3::encode(
                    hushv3::HUSH_FRAME_WELCOME,
                    slot_id,
                    *room_id,
                    *sender_id,
                    *target_sender_id,
                    payload,
                );
            }
            Self::Commit {
                slot_id,
                room_id,
                sender_id,
                target_sender_id,
                payload,
            } => {
                return hushv3::encode(
                    hushv3::HUSH_FRAME_COMMIT,
                    slot_id,
                    *room_id,
                    *sender_id,
                    *target_sender_id,
                    payload,
                );
            }
        }
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, NetError> {
        if buf.len() < 11 || buf[0..4] != CONTROL_MAGIC {
            return Err(NetError::InvalidControlFrame);
        }
        match buf[4] {
            1 if buf.len() >= 19 => {
                let mut slot_id = [0u8; 8];
                slot_id.copy_from_slice(&buf[5..13]);
                let room_id = u32::from_be_bytes([buf[13], buf[14], buf[15], buf[16]]);
                let sender_id = u16::from_be_bytes([buf[17], buf[18]]);
                let version = buf.get(19).copied().unwrap_or(LEGACY_PROTOCOL_VERSION);
                Ok(Self::RegisterSlot {
                    slot_id,
                    room_id,
                    sender_id,
                    version,
                })
            }
            2 if buf.len() >= 15 + SPAKE2_SHARE_LEN => {
                let mut slot_id = [0u8; 8];
                let mut spake2_share = [0u8; SPAKE2_SHARE_LEN];
                slot_id.copy_from_slice(&buf[5..13]);
                let sender_id = u16::from_be_bytes([buf[13], buf[14]]);
                spake2_share.copy_from_slice(&buf[15..15 + SPAKE2_SHARE_LEN]);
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
            }
            3 if buf.len() >= 15 + SPAKE2_SHARE_LEN => {
                let mut slot_id = [0u8; 8];
                let mut spake2_share = [0u8; SPAKE2_SHARE_LEN];
                slot_id.copy_from_slice(&buf[5..13]);
                let sender_id = u16::from_be_bytes([buf[13], buf[14]]);
                spake2_share.copy_from_slice(&buf[15..15 + SPAKE2_SHARE_LEN]);
                Ok(Self::Spake2Reply {
                    slot_id,
                    sender_id,
                    spake2_share,
                })
            }
            4 if buf.len() >= 15 + CONFIRM_MAC_LEN => {
                let mut slot_id = [0u8; 8];
                let mut mac = [0u8; CONFIRM_MAC_LEN];
                slot_id.copy_from_slice(&buf[5..13]);
                let sender_id = u16::from_be_bytes([buf[13], buf[14]]);
                mac.copy_from_slice(&buf[15..15 + CONFIRM_MAC_LEN]);
                Ok(Self::KeyConfirm {
                    slot_id,
                    sender_id,
                    mac,
                })
            }
            5 if buf.len() >= 13 => {
                let mut slot_id = [0u8; 8];
                slot_id.copy_from_slice(&buf[5..13]);
                Ok(Self::BurnSlot { slot_id })
            }
            6 if buf.len() >= 13 => {
                let mut slot_id = [0u8; 8];
                slot_id.copy_from_slice(&buf[5..13]);
                Ok(Self::SlotLocked { slot_id })
            }
            7 if buf.len() >= 11 => {
                let room_id = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]);
                let sender_id = u16::from_be_bytes([buf[9], buf[10]]);
                Ok(Self::PunchProbe { room_id, sender_id })
            }
            8 if buf.len() >= 11 => {
                let room_id = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]);
                let sender_id = u16::from_be_bytes([buf[9], buf[10]]);
                Ok(Self::PunchAck { room_id, sender_id })
            }
            9 if buf.len() >= 31 + CONFIRM_MAC_LEN + WRAPPED_KEY_LEN => {
                let mut slot_id = [0u8; 8];
                slot_id.copy_from_slice(&buf[5..13]);
                let target_sender_id = u16::from_be_bytes([buf[13], buf[14]]);
                let host_sender_id = u16::from_be_bytes([buf[15], buf[16]]);
                let room_id = u32::from_be_bytes([buf[17], buf[18], buf[19], buf[20]]);
                let epoch = u64::from_be_bytes([
                    buf[21], buf[22], buf[23], buf[24], buf[25], buf[26], buf[27], buf[28],
                ]);
                let participant_count = u16::from_be_bytes([buf[29], buf[30]]);
                let mut host_mac = [0u8; CONFIRM_MAC_LEN];
                let mac_end = 31 + CONFIRM_MAC_LEN;
                host_mac.copy_from_slice(&buf[31..mac_end]);
                let mut wrapped_room_key = [0u8; WRAPPED_KEY_LEN];
                wrapped_room_key.copy_from_slice(&buf[mac_end..mac_end + WRAPPED_KEY_LEN]);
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
            10 if buf.len() >= 13 => {
                let mut slot_id = [0u8; 8];
                slot_id.copy_from_slice(&buf[5..13]);
                Ok(Self::SlotExpired { slot_id })
            }
            11 if buf.len() >= 15 => {
                let mut slot_id = [0u8; 8];
                slot_id.copy_from_slice(&buf[5..13]);
                let sender_id = u16::from_be_bytes([buf[13], buf[14]]);
                Ok(Self::AuthFailed { slot_id, sender_id })
            }
            15 if buf.len() >= 13 => {
                let mut slot_id = [0u8; 8];
                slot_id.copy_from_slice(&buf[5..13]);
                Ok(Self::SlotTaken { slot_id })
            }
            16 if buf.len() >= 16 => {
                let mut slot_id = [0u8; 8];
                slot_id.copy_from_slice(&buf[5..13]);
                let sender_id = u16::from_be_bytes([buf[13], buf[14]]);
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
            _ => Err(NetError::InvalidControlFrame),
        }
    }
}

pub const MAX_UNSCHEDULED_CODE_CHANGES: u8 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WrongCode {
    NotACode,
    Counted,
    ReplaceCode,
    Retired,
}

pub struct MeetingSession {
    pub room_id: u32,
    pub local_sender_id: u16,
    initial_pin: Option<PinCode>,
    organizer_rejoin_slot: Option<[u8; 8]>,
    organizer_rejoin_secret: Option<[u8; ORG_REJOIN_SECRET_LEN]>,
    session_key: Option<SessionKey>,
    cipher: Option<MediaCipher>,
    mutual_pin: Option<PinCode>,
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
            session_key: None,
            cipher: None,
            mutual_pin: None,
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
        }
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

    pub fn mutual_pin(&self) -> Option<&str> {
        self.mutual_pin.as_ref().map(|p| p.as_str())
    }

    pub fn mutual_slot_id(&self) -> Option<[u8; 8]> {
        self.mutual_pin.as_ref().map(compute_slot_id)
    }

    pub fn answers_code_slot(&self, slot_id: &[u8; 8]) -> bool {
        self.wrong_codes.get(slot_id).copied().unwrap_or(0) < MAX_AUTH_ATTEMPTS
    }

    pub fn accepts_code_attempt(&self, slot_id: &[u8; 8]) -> bool {
        let current = self.initial_slot_id() == Some(*slot_id)
            || self.mutual_slot_id() == Some(*slot_id)
            || self.organizer_rejoin_slot_id() == Some(*slot_id);
        current && self.answers_code_slot(slot_id)
    }

    pub fn code_slot_to_register(&self) -> Option<[u8; 8]> {
        self.initial_slot_id()
            .or_else(|| self.mutual_slot_id())
            .filter(|slot| self.answers_code_slot(slot))
    }

    pub fn record_wrong_code(&mut self, slot_id: [u8; 8]) -> WrongCode {
        let is_initial = self.initial_slot_id() == Some(slot_id);
        if !is_initial && self.mutual_slot_id() != Some(slot_id) {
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

    pub fn replace_mutual_code(&mut self, now: Instant) -> Result<Option<[u8; 8]>, NetError> {
        if self.unscheduled_code_changes >= MAX_UNSCHEDULED_CODE_CHANGES {
            return Ok(None);
        }
        let rotated = self.rotate_mutual_pin(now)?;
        if rotated.is_some() {
            self.unscheduled_code_changes = self.unscheduled_code_changes.saturating_add(1);
        }
        Ok(rotated)
    }

    fn reset_code_tries(&mut self, old_slot: Option<[u8; 8]>) {
        if let Some(old) = old_slot {
            self.wrong_codes.remove(&old);
        }
        let initial = self.initial_slot_id();
        let mutual = self.mutual_slot_id();
        self.wrong_codes
            .retain(|slot, _| Some(*slot) == initial || Some(*slot) == mutual);
    }

    pub fn session_key(&self) -> Option<&SessionKey> {
        self.session_key.as_ref()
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

    pub fn sync_participant_count(&mut self, total_count: usize) {
        self.participant_count = total_count.max(1);
        if self.participant_count >= 3 {
            self.transport_path = TransportPath::BlindMicroSfu;
        } else if self.participant_count == 2 && self.transport_path == TransportPath::BlindMicroSfu
        {
            self.transport_path = TransportPath::TurnRelay;
        }
    }

    pub fn sync_epoch(
        &mut self,
        remote_epoch: u64,
        now: Instant,
    ) -> Result<Option<[u8; 8]>, NetError> {
        if remote_epoch <= self.epoch {
            return Ok(None);
        }
        let Some(ref key) = self.session_key else {
            return Ok(None);
        };
        let old_slot = self.mutual_pin.as_ref().map(compute_slot_id);
        self.epoch = remote_epoch;
        self.mutual_pin = Some(derive_mutual_pin(key, self.epoch)?);
        self.last_rotation = now;
        self.reset_code_tries(old_slot);
        Ok(old_slot)
    }

    pub fn refresh_group_key(
        &mut self,
        session_key: SessionKey,
    ) -> Result<Option<[u8; 8]>, NetError> {
        let old_slot = self.mutual_pin.as_ref().map(compute_slot_id);
        let mutual = derive_mutual_pin(&session_key, self.epoch)?;
        self.cipher = Some(MediaCipher::new(&session_key));
        self.session_key = Some(session_key);
        self.mutual_pin = Some(mutual);
        self.reset_code_tries(old_slot);
        Ok(old_slot)
    }

    pub fn activate_session(
        &mut self,
        session_key: SessionKey,
        now: Instant,
    ) -> Result<Option<[u8; 8]>, NetError> {
        let burned_slot = self.initial_pin.take().map(|p| compute_slot_id(&p));
        let mutual = derive_mutual_pin(&session_key, 0)?;
        self.cipher = Some(MediaCipher::new(&session_key));
        self.session_key = Some(session_key);
        self.mutual_pin = Some(mutual);
        self.epoch = 0;
        self.last_rotation = now;
        self.participant_count = 2;
        self.punch_started_at = Some(now);
        self.reset_code_tries(burned_slot);
        Ok(burned_slot)
    }

    pub fn join_active_session(
        &mut self,
        room_id: u32,
        session_key: SessionKey,
        epoch: u64,
        participant_count: usize,
        now: Instant,
    ) -> Result<(), NetError> {
        self.room_id = room_id;
        self.initial_pin = None;
        let mutual = derive_mutual_pin(&session_key, epoch)?;
        self.cipher = Some(MediaCipher::new(&session_key));
        self.session_key = Some(session_key);
        self.mutual_pin = Some(mutual);
        self.epoch = epoch;
        self.last_rotation = now;
        self.participant_count = participant_count.max(2);
        self.punch_started_at = Some(now);
        self.transport_path = if self.participant_count >= 3 {
            TransportPath::BlindMicroSfu
        } else {
            TransportPath::HolePunching
        };
        self.reset_code_tries(None);
        Ok(())
    }

    pub fn on_direct_punch_confirmed(&mut self) {
        if self.participant_count <= 2 {
            self.transport_path = TransportPath::DirectP2p;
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
            && self.session_key.is_some()
            && now.duration_since(self.last_rotation) >= MUTUAL_PIN_ROTATION_INTERVAL
        {
            return self.rotate_mutual_pin(now);
        }
        Ok(None)
    }

    pub fn on_participant_joined(&mut self, sender_id: u16) {
        self.participant_count = self.participant_count.saturating_add(1);
        self.speakers.insert(sender_id, ActiveSpeakerTracker::new());
        if self.participant_count >= 3 {
            self.transport_path = TransportPath::BlindMicroSfu;
        }
    }

    pub fn on_participant_left(&mut self, sender_id: u16) {
        self.speakers.remove(&sender_id);
        self.participant_count = self.participant_count.saturating_sub(1).max(1);
        if self.participant_count == 2 && self.transport_path == TransportPath::BlindMicroSfu {
            self.transport_path = TransportPath::TurnRelay;
        }
    }

    pub fn rotate_mutual_pin(&mut self, now: Instant) -> Result<Option<[u8; 8]>, NetError> {
        let Some(ref key) = self.session_key else {
            return Ok(None);
        };
        let old_slot = self.mutual_pin.as_ref().map(compute_slot_id);
        self.epoch = self.epoch.saturating_add(1);
        self.mutual_pin = Some(derive_mutual_pin(key, self.epoch)?);
        self.last_rotation = now;
        self.reset_code_tries(old_slot);
        Ok(old_slot)
    }

    pub fn seal_direct(
        &self,
        media_kind: u8,
        stream_tier: u8,
        seq_num: u32,
        plaintext: &[u8],
    ) -> Result<Option<Vec<u8>>, NetError> {
        let Some(ref cipher) = self.cipher else {
            return Ok(None);
        };
        let header = MicroSfuHeader {
            room_id: self.room_id,
            sender_id: self.local_sender_id,
            stream_tier,
            media_kind,
            seq_num,
        };
        Ok(Some(cipher.seal_packet(header, plaintext)?))
    }

    pub fn enqueue_media(
        &mut self,
        media_kind: u8,
        stream_tier: u8,
        seq_num: u32,
        plaintext: &[u8],
    ) -> Result<(), NetError> {
        let Some(sealed) = self.seal_direct(media_kind, stream_tier, seq_num, plaintext)? else {
            return Ok(());
        };
        if media_kind != 1 && media_kind != 7 {
            self.tx_queue.push_audio(sealed);
        } else {
            self.tx_queue.push_video(sealed);
        }
        Ok(())
    }

    pub fn decrypt_incoming(
        &mut self,
        packet: &[u8],
    ) -> Result<Option<(MicroSfuHeader, Vec<u8>)>, NetError> {
        if packet.len() < MICRO_SFU_HEADER_LEN {
            return Ok(None);
        }
        let Some(ref cipher) = self.cipher else {
            return Ok(None);
        };
        let (header, plain) = cipher.open_packet(packet)?;
        self.seen_sender_ids.insert(header.sender_id);
        Ok(Some((header, plain)))
    }

    pub fn note_sender_id(&mut self, sender_id: u16) {
        self.seen_sender_ids.insert(sender_id);
    }

    pub fn sender_id_in_use(&self, sender_id: u16) -> bool {
        sender_id == self.local_sender_id || self.seen_sender_ids.contains(&sender_id)
    }
}

pub fn bind_udp_for_target(target: SocketAddr, port: u16) -> Result<UdpSocket, NetError> {
    let (domain, bind_addr) = match target {
        SocketAddr::V4(_) => (Domain::IPV4, SocketAddr::from(([0, 0, 0, 0], port))),
        SocketAddr::V6(_) => (
            Domain::IPV6,
            SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 0], port)),
        ),
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    let _ = sock.set_send_buffer_size(UDP_SOCKET_BUF_BYTES);
    let _ = sock.set_recv_buffer_size(UDP_SOCKET_BUF_BYTES);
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
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    let _ = sock.set_send_buffer_size(UDP_SOCKET_BUF_BYTES);
    let _ = sock.set_recv_buffer_size(UDP_SOCKET_BUF_BYTES);
    sock.bind(&addr.into())?;
    let socket: UdpSocket = sock.into();
    socket.set_read_timeout(Some(Duration::from_millis(250)))?;
    Ok(socket)
}

pub fn bind_lan_discovery_udp() -> Result<UdpSocket, NetError> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    let _ = sock.set_recv_buffer_size(UDP_SOCKET_BUF_BYTES);
    sock.set_nonblocking(true)?;
    let addr: SocketAddr = ([0, 0, 0, 0], LAN_DISCOVERY_PORT).into();
    sock.bind(&addr.into())?;
    let udp: UdpSocket = sock.into();
    let _ = udp.set_broadcast(true);
    let _ = udp.set_multicast_loop_v4(true);
    let _ = udp.join_multicast_v4(&LAN_MULTICAST_ADDR, &Ipv4Addr::UNSPECIFIED);
    Ok(udp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_crypto::{
        Spake2Handshake, Spake2Role, derive_organizer_rejoin, unwrap_room_key, wrap_room_key,
    };

    #[test]
    fn mutual_pin_persists_across_joins_and_rotates_only_after_10_minutes() {
        let t0 = Instant::now();
        let mut host = MeetingSession::new_waiting(101, 1, t0).unwrap();
        let mut peer2 = MeetingSession::new_waiting(999, 2, t0).unwrap();

        let init_pin = PinCode::parse(host.initial_pin().unwrap()).unwrap();
        let slot_id = compute_slot_id(&init_pin);
        let (org_slot, org_secret) = derive_organizer_rejoin(&[5u8; 32], &init_pin);
        host.set_organizer_rejoin(org_slot, org_secret);

        let (mut h, h_share) = Spake2Handshake::start(Spake2Role::Host, &init_pin).unwrap();
        let (mut j, j_share) = Spake2Handshake::start(Spake2Role::Joiner, &init_pin).unwrap();

        let join_sig = ControlSignal::JoinSlot {
            slot_id,
            sender_id: 2,
            spake2_share: j_share,
            version: PROTOCOL_VERSION,
        };
        assert_eq!(ControlSignal::decode(&join_sig.encode()).unwrap(), join_sig);

        let h_mac = h.process_peer_share(&j_share).unwrap();
        let j_mac = j.process_peer_share(&h_share).unwrap();

        let kc_sig = ControlSignal::KeyConfirm {
            slot_id,
            sender_id: 2,
            mac: j_mac,
        };
        assert_eq!(ControlSignal::decode(&kc_sig.encode()).unwrap(), kc_sig);

        let host_spake_key = h.verify_peer_confirmation(&j_mac).unwrap();

        let burned = host.activate_session(host_spake_key.clone(), t0).unwrap();
        assert_eq!(burned, Some(slot_id));
        assert_eq!(host.organizer_rejoin_slot_id(), Some(org_slot));

        let wrapped = wrap_room_key(
            &host_spake_key,
            host.session_key().unwrap(),
            host.room_id,
            host.epoch(),
        )
        .unwrap();

        let hc_sig = ControlSignal::HostConfirm {
            slot_id,
            target_sender_id: 2,
            host_sender_id: 1,
            room_id: 101,
            epoch: 0,
            participant_count: 2,
            host_mac: h_mac,
            wrapped_room_key: wrapped,
        };
        assert_eq!(ControlSignal::decode(&hc_sig.encode()).unwrap(), hc_sig);

        let peer2_spake_key = j.verify_peer_confirmation(&h_mac).unwrap();
        let unwrapped_room_key = unwrap_room_key(&peer2_spake_key, &wrapped, 101, 0).unwrap();
        peer2
            .join_active_session(101, unwrapped_room_key, 0, 2, t0)
            .unwrap();
        peer2.set_organizer_rejoin(org_slot, org_secret);
        assert_eq!(peer2.organizer_rejoin(), Some((org_slot, org_secret)));

        let m0 = host.mutual_pin().unwrap().to_owned();
        assert_eq!(host.mutual_pin(), peer2.mutual_pin());

        host.on_participant_joined(3);
        host.on_participant_joined(4);
        assert_eq!(host.mutual_pin().unwrap(), m0);
        assert_eq!(host.layout_mode(), LayoutMode::FourPeerGrid);
        assert!(
            host.tick(t0 + Duration::from_secs(599), true)
                .unwrap()
                .is_none()
        );

        let old_slot = host.tick(t0 + Duration::from_secs(600), true).unwrap();
        assert!(old_slot.is_some());
        assert_ne!(host.mutual_pin().unwrap(), m0);
    }

    #[test]
    fn lan_discovery_allows_multiple_listeners_on_same_machine() {
        let a = bind_lan_discovery_udp().unwrap();
        let b = bind_lan_discovery_udp().unwrap();
        drop(a);
        drop(b);
    }

    #[test]
    fn each_new_meeting_generates_distinct_initial_code() {
        let now = Instant::now();
        let s1 = MeetingSession::new_waiting(1, 1, now).unwrap();
        let s2 = MeetingSession::new_waiting(2, 1, now).unwrap();
        assert_ne!(s1.initial_pin(), s2.initial_pin());
    }
}
