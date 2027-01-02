#![forbid(unsafe_code)]

pub mod limits;

use core_crypto::{
    AttemptGuard, CONFIRM_MAC_LEN, MICRO_SFU_HEADER_LEN, MicroSfuHeader, RELAY_ECDH_PK_LEN,
    RelayEphemeralKeypair, hex_nibble, sign_relay_handshake,
};
use core_net::chunk::{CHUNK_FRAME_TYPE, Chunk, MAX_DATAGRAM_BYTES, Reassembler, split_frame};
use core_net::cookie::{COOKIE_FRAME_LEN, COOKIE_REQUEST_TYPE, CookieFrame, CookieJar};
use core_net::hushv3::{self, decode_v3_probe, encode_v3_update_needed};
use core_net::relay_link::{RELAY_COOKIE_SCOPE, relay_open_in_place, relay_seal};
use core_net::{
    CONTROL_MAGIC, CONTROL_MAGIC_V3, ControlSignal, PROTOCOL_VERSION, SHAPE_BUCKET_MAGIC,
    pad_to_bucket, unpad_from_bucket,
};
use limits::{Limits, SourceGuards};
use std::borrow::Cow;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

pub const MEMBER_ALIVE_WINDOW: Duration = Duration::from_secs(12);
pub const ROOM_IDLE_TTL: Duration = Duration::from_secs(18);
pub const SPEAKS_HERE_FOR: Duration = Duration::from_secs(5);
pub const MEMBER_FORWARD_WINDOW: Duration = Duration::from_secs(15);
pub const MAX_LIVE_SLOTS: usize = 4_096;
pub const MAX_ROOM_MEMBERS: usize = 32;
pub const MAX_SLOT_REGISTRANTS: usize = 256;
pub const MAX_PENDING_JOINERS: usize = 256;
pub const MAX_SESSIONS: usize = 16_384;
pub const MAX_HOP_ROUTES: usize = 4_096;
pub const RELAY_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const RELAY_KEY_LEN: usize = 32;

pub fn read_relay_key() -> Result<Option<[u8; RELAY_KEY_LEN]>, String> {
    match std::env::var("HUSH_RELAY_KEY") {
        Ok(value) => {
            let value = Zeroizing::new(value);
            parse_relay_key(&value)
        }
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err("HUSH_RELAY_KEY must be valid Unicode text".to_string())
        }
    }
}

pub fn parse_relay_key(value: &str) -> Result<Option<[u8; RELAY_KEY_LEN]>, String> {
    let bytes = value.trim().as_bytes();
    if bytes.is_empty() {
        return Ok(None);
    }
    if bytes.len() != RELAY_KEY_LEN * 2 {
        return Err("HUSH_RELAY_KEY must be exactly 64 hexadecimal characters".to_string());
    }
    let nibble = |byte: u8| {
        hex_nibble(byte)
            .ok_or_else(|| "HUSH_RELAY_KEY must contain only hexadecimal characters".to_string())
    };
    let mut key = [0u8; RELAY_KEY_LEN];
    for (byte, pair) in key.iter_mut().zip(bytes.as_chunks::<2>().0) {
        *byte = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Ok(Some(key))
}

#[derive(Clone, Copy, Debug)]
struct SfuSub {
    filter_focus: bool,
    max_tier: u8,
    focus_peers: [u16; 9],
}

pub struct MemberEntry {
    pub addr: SocketAddr,
    pub last_seen: Instant,
    pub spoke_at: Option<Instant>,
    sfu_sub: Option<SfuSub>,
}

impl MemberEntry {
    pub fn speaks_here(&self, now: Instant) -> bool {
        self.spoke_at
            .is_some_and(|at| now.duration_since(at) < SPEAKS_HERE_FOR)
    }

    fn accepts_media(&self, sender_id: u16, media_kind: u8, stream_tier: u8) -> bool {
        if !matches!(media_kind, 1 | 9) {
            return true;
        }
        let Some(sub) = self.sfu_sub else {
            return true;
        };
        if stream_tier > sub.max_tier {
            return false;
        }
        !sub.filter_focus || sub.focus_peers.contains(&sender_id)
    }
}

struct ClientSession {
    key: Zeroizing<[u8; 32]>,
    last_seen: Instant,
    padded: bool,
}

pub struct SlotEntry {
    host_addr: SocketAddr,
    registrants: HashMap<u16, (SocketAddr, Instant)>,
    pending_joiners: HashMap<u16, PendingJoiner>,
    room_id: u32,
    guard: AttemptGuard,
    last_refreshed: Instant,
    version: u8,
}

struct PendingJoiner {
    joiner_addr: SocketAddr,
    broker_addr: SocketAddr,
    broker_answered: bool,
    seen_at: Instant,
}

pub struct RoomState {
    pub members: HashMap<u16, MemberEntry>,
    pub last_active: Instant,
}

pub struct RelayServer {
    relay_key: Option<[u8; RELAY_KEY_LEN]>,
    slots: HashMap<[u8; 8], SlotEntry>,
    rooms: HashMap<u32, RoomState>,
    sessions: HashMap<SocketAddr, ClientSession>,
    hop_routes: HashMap<SocketAddr, (SocketAddr, Instant)>,
    guards: SourceGuards,
    jar: CookieJar,
    reassembler: Reassembler,
    slot_cap: usize,
}

impl Drop for RelayServer {
    fn drop(&mut self) {
        if let Some(ref mut k) = self.relay_key {
            k.zeroize();
        }
    }
}

impl RelayServer {
    pub fn new(
        relay_key: Option<[u8; RELAY_KEY_LEN]>,
        limits: Limits,
        slot_cap: usize,
        now: Instant,
    ) -> Result<Self, String> {
        let jar = CookieJar::new(now).map_err(|e| e.to_string())?;
        Ok(Self {
            relay_key,
            slots: HashMap::new(),
            rooms: HashMap::new(),
            sessions: HashMap::new(),
            hop_routes: HashMap::new(),
            guards: SourceGuards::new(limits),
            jar,
            reassembler: Reassembler::default(),
            slot_cap: slot_cap.max(1),
        })
    }

    pub fn gc(&mut self, now: Instant) {
        for room in self.rooms.values_mut() {
            room.members
                .retain(|_, m| now.duration_since(m.last_seen) < ROOM_IDLE_TTL);
        }
        self.rooms.retain(|_, r| {
            !r.members.is_empty() && now.duration_since(r.last_active) < ROOM_IDLE_TTL
        });
        for slot in self.slots.values_mut() {
            slot.registrants
                .retain(|_, &mut (_, seen)| now.duration_since(seen) < ROOM_IDLE_TTL);
            slot.pending_joiners
                .retain(|_, p| now.duration_since(p.seen_at) < ROOM_IDLE_TTL);
        }
        self.slots.retain(|_, s| {
            let room_alive = self.rooms.get(&s.room_id).is_some_and(|r| {
                r.members
                    .values()
                    .any(|m| now.duration_since(m.last_seen) < ROOM_IDLE_TTL)
            });
            room_alive || !s.registrants.is_empty()
        });
        self.sessions
            .retain(|_, s| now.duration_since(s.last_seen) < ROOM_IDLE_TTL);
        self.hop_routes
            .retain(|_, &mut (_, seen)| now.duration_since(seen) < ROOM_IDLE_TTL);
        self.guards
            .recount(self.slots.values().map(|s| s.host_addr), now);
        self.reassembler.expire(now);
    }

    pub fn process_packet(
        &mut self,
        src: SocketAddr,
        buf: &mut [u8],
        now: Instant,
        send: &mut impl FnMut(SocketAddr, &[u8]),
    ) {
        let len = buf.len();
        let (opened_len, used_session_key) = if let Some(sess) = self.sessions.get_mut(&src) {
            if let Some(n) = relay_open_in_place(&sess.key, buf) {
                sess.last_seen = now;
                (n, true)
            } else if let Some(key) = &self.relay_key
                && let Some(n) = relay_open_in_place(key, buf)
            {
                (n, false)
            } else {
                return;
            }
        } else if let Some(key) = &self.relay_key {
            let Some(n) = relay_open_in_place(key, buf) else {
                return;
            };
            (n, false)
        } else {
            (len, false)
        };

        let mut raw_packet = &buf[..opened_len];
        let mut was_padded = false;
        if raw_packet.first().copied() == Some(SHAPE_BUCKET_MAGIC)
            && let Some(unpadded) = unpad_from_bucket(raw_packet)
        {
            raw_packet = unpadded;
            was_padded = true;
            if let Some(sess) = self.sessions.get_mut(&src) {
                sess.padded = true;
            }
        }

        if raw_packet.len() >= 11 && raw_packet[..4] == CONTROL_MAGIC_V3 {
            if self.guards.allow_admit(src, now)
                && let Some(probe) = decode_v3_probe(raw_packet)
            {
                let reply =
                    encode_v3_update_needed(&probe.slot_id, probe.sender_id, PROTOCOL_VERSION);
                send_for_dst(
                    send,
                    &self.relay_key,
                    self.sessions.get(&src),
                    src,
                    &reply,
                    was_padded,
                );
            }
            return;
        }

        if raw_packet.len() >= 5 && raw_packet[0..4] == CONTROL_MAGIC {
            if !self.guards.allow_admit(src, now) {
                return;
            }
            if let Some(message) = admit(
                send,
                &self.relay_key,
                self.sessions.get(&src),
                &self.jar,
                &mut self.reassembler,
                src,
                raw_packet,
                now,
                was_padded,
            ) && let Ok(sig) = ControlSignal::decode(&message)
            {
                let frame_version = hushv3::decode(&message).map(|f| f.version);
                let canonical = sig.encode();
                self.handle_control(
                    send,
                    src,
                    sig,
                    frame_version,
                    &canonical,
                    now,
                    used_session_key,
                    was_padded,
                );
            }
            return;
        }

        if raw_packet.len() >= MICRO_SFU_HEADER_LEN
            && let Ok(hdr) = MicroSfuHeader::from_bytes(raw_packet)
            && let Some(room) = self.rooms.get_mut(&hdr.room_id)
            && let Some(carrier) = room.members.values_mut().find(|m| m.addr == src)
        {
            carrier.last_seen = now;
            room.last_active = now;
            let known_other = room
                .members
                .get(&hdr.sender_id)
                .is_some_and(|s| s.addr != src);
            let is_own = room
                .members
                .get(&hdr.sender_id)
                .is_some_and(|s| s.addr == src);
            if let Some(sender) = room.members.get_mut(&hdr.sender_id).filter(|_| is_own) {
                sender.spoke_at = Some(now);
            }
            if is_own || !known_other {
                broadcast_to_members(room, hdr.sender_id, now, |member| {
                    if member.addr != src
                        && (is_own || member.speaks_here(now))
                        && member.accepts_media(hdr.sender_id, hdr.media_kind, hdr.stream_tier)
                    {
                        send_for_dst(
                            send,
                            &self.relay_key,
                            self.sessions.get(&member.addr),
                            member.addr,
                            raw_packet,
                            false,
                        );
                    }
                });
            }
            return;
        }

        if let Some(&(origin, seen)) = self.hop_routes.get(&src)
            && now.duration_since(seen) < ROOM_IDLE_TTL
        {
            send_for_dst(
                send,
                &self.relay_key,
                self.sessions.get(&origin),
                origin,
                raw_packet,
                false,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_control(
        &mut self,
        send: &mut impl FnMut(SocketAddr, &[u8]),
        src: SocketAddr,
        sig: ControlSignal,
        frame_version: Option<u8>,
        raw: &[u8],
        now: Instant,
        _used_session_key: bool,
        was_padded: bool,
    ) {
        let send_dst = |relay: &Self,
                        send: &mut dyn FnMut(SocketAddr, &[u8]),
                        dst: SocketAddr,
                        bytes: &[u8]| {
            if bytes.len() > MAX_DATAGRAM_BYTES
                && let Ok(parts) = split_frame(bytes)
            {
                for part in parts {
                    send_for_dst(
                        send,
                        &relay.relay_key,
                        relay.sessions.get(&dst),
                        dst,
                        &part,
                        was_padded,
                    );
                }
            } else {
                send_for_dst(
                    send,
                    &relay.relay_key,
                    relay.sessions.get(&dst),
                    dst,
                    bytes,
                    was_padded,
                );
            }
        };

        match sig {
            ControlSignal::RelaySessionInit {
                slot_id,
                sender_id,
                client_pk,
                version,
            } => {
                if version != PROTOCOL_VERSION {
                    let sig = ControlSignal::UpdateNeeded {
                        slot_id,
                        sender_id,
                        version: PROTOCOL_VERSION,
                    };
                    send_for_dst(send, &self.relay_key, None, src, &sig.encode(), was_padded);
                    return;
                }
                if !self.guards.allow_join(src, now)
                    || (self.sessions.len() >= MAX_SESSIONS && !self.sessions.contains_key(&src))
                {
                    return;
                }
                let Ok(kp) = RelayEphemeralKeypair::generate() else {
                    return;
                };
                let relay_pk: [u8; RELAY_ECDH_PK_LEN] = kp.public_bytes();
                let Ok(session_key) =
                    kp.derive_session_key(&client_pk, self.relay_key.as_ref(), &slot_id)
                else {
                    return;
                };
                let tag: [u8; CONFIRM_MAC_LEN] = match &self.relay_key {
                    Some(psk) => sign_relay_handshake(
                        psk, &slot_id, sender_id, &client_pk, &relay_pk, version,
                    ),
                    None => [0u8; CONFIRM_MAC_LEN],
                };
                self.sessions.insert(
                    src,
                    ClientSession {
                        key: Zeroizing::new(session_key),
                        last_seen: now,
                        padded: was_padded,
                    },
                );
                let ack = ControlSignal::RelaySessionAck {
                    slot_id,
                    sender_id,
                    relay_pk,
                    tag,
                    version: PROTOCOL_VERSION,
                }
                .encode();
                send_for_dst(send, &self.relay_key, None, src, &ack, was_padded);
            }
            ControlSignal::HopForward { next_hop, inner } => {
                if !self.guards.allow_join(src, now)
                    || !is_safe_hop_target(next_hop)
                    || inner.len() > 1500
                    || (self.hop_routes.len() >= MAX_HOP_ROUTES
                        && !self.hop_routes.contains_key(&next_hop))
                {
                    return;
                }
                self.hop_routes.insert(next_hop, (src, now));
                send(next_hop, &inner);
            }
            ControlSignal::SfuSubscribe {
                room_id,
                sender_id,
                flags,
                max_tier,
                focus_peers,
            } => {
                if let Some(room) = self.rooms.get_mut(&room_id)
                    && let Some(member) = room.members.get_mut(&sender_id)
                    && member.addr == src
                {
                    member.last_seen = now;
                    member.sfu_sub = Some(SfuSub {
                        filter_focus: (flags & 1) != 0,
                        max_tier,
                        focus_peers,
                    });
                }
            }
            ControlSignal::RegisterSlot {
                slot_id,
                room_id,
                sender_id,
                version,
            } => {
                if !room_has_capacity(&self.rooms, room_id, sender_id) {
                    let msg = ControlSignal::SlotLocked { slot_id }.encode();
                    send_dst(self, send, src, &msg);
                    return;
                }
                match self.slots.get_mut(&slot_id) {
                    Some(existing)
                        if existing.room_id == room_id
                            && (existing
                                .registrants
                                .get(&sender_id)
                                .is_some_and(|&(addr, _)| addr == src)
                                || room_member_at(&self.rooms, room_id, sender_id, src))
                            && (existing.registrants.contains_key(&sender_id)
                                || existing.registrants.len() < MAX_SLOT_REGISTRANTS) =>
                    {
                        existing.host_addr = src;
                        existing.last_refreshed = now;
                        existing.version = version;
                        existing.registrants.insert(sender_id, (src, now));
                    }
                    Some(existing) if existing.room_id == room_id => {
                        let msg = ControlSignal::SlotTaken { slot_id }.encode();
                        send_dst(self, send, src, &msg);
                        return;
                    }
                    Some(existing)
                        if slot_is_alive(existing, self.rooms.get(&existing.room_id), now) =>
                    {
                        let msg = ControlSignal::SlotTaken { slot_id }.encode();
                        send_dst(self, send, src, &msg);
                        return;
                    }
                    _ => {
                        if self.slots.len() >= self.slot_cap {
                            return;
                        }
                        if self.rooms.contains_key(&room_id)
                            && !room_member_at(&self.rooms, room_id, sender_id, src)
                        {
                            let msg = ControlSignal::SlotTaken { slot_id }.encode();
                            send_dst(self, send, src, &msg);
                            return;
                        }
                        if !self.guards.allow_new_slot(src, now) {
                            return;
                        }
                        let mut registrants = HashMap::new();
                        registrants.insert(sender_id, (src, now));
                        self.slots.insert(
                            slot_id,
                            SlotEntry {
                                host_addr: src,
                                registrants,
                                pending_joiners: HashMap::new(),
                                room_id,
                                guard: AttemptGuard::new(),
                                last_refreshed: now,
                                version,
                            },
                        );
                    }
                }
                let room = room_mut(&mut self.rooms, room_id, now);
                let _ = add_member(room, sender_id, src, now);
            }
            ControlSignal::JoinSlot {
                slot_id,
                sender_id,
                version,
                ..
            } => {
                if !self.guards.allow_join(src, now) {
                    return;
                }
                if let Some(entry) = self.slots.get_mut(&slot_id) {
                    if version != entry.version {
                        let msg = ControlSignal::UpdateNeeded {
                            slot_id,
                            sender_id,
                            version: entry.version,
                        }
                        .encode();
                        send_dst(self, send, src, &msg);
                        return;
                    }
                    if entry.guard.check().is_err()
                        || !room_has_capacity(&self.rooms, entry.room_id, sender_id)
                        || (!entry.pending_joiners.contains_key(&sender_id)
                            && entry.pending_joiners.len() >= MAX_PENDING_JOINERS)
                    {
                        let msg = ControlSignal::SlotLocked { slot_id }.encode();
                        send_dst(self, send, src, &msg);
                        return;
                    }
                    match forward_join_target(src, sender_id, entry, &self.rooms, now) {
                        JoinForward::Target(broker_addr) => send_dst(self, send, broker_addr, raw),
                        JoinForward::PendingConflict => {}
                        JoinForward::NoBroker => {
                            let msg = ControlSignal::SlotExpired { slot_id }.encode();
                            send_dst(self, send, src, &msg);
                            self.slots.remove(&slot_id);
                        }
                    }
                } else {
                    let msg = ControlSignal::SlotExpired { slot_id }.encode();
                    send_dst(self, send, src, &msg);
                }
            }
            ControlSignal::PakeInit {
                slot_id, sender_id, ..
            } => {
                if !self.guards.allow_join(src, now) {
                    return;
                }
                let Some(entry) = self.slots.get_mut(&slot_id) else {
                    let msg = ControlSignal::SlotExpired { slot_id }.encode();
                    send_dst(self, send, src, &msg);
                    return;
                };
                if let Some(ver) = frame_version
                    && ver != entry.version
                {
                    let msg = ControlSignal::UpdateNeeded {
                        slot_id,
                        sender_id,
                        version: entry.version,
                    }
                    .encode();
                    send_dst(self, send, src, &msg);
                    return;
                }
                if entry.guard.check().is_err()
                    || !room_has_capacity(&self.rooms, entry.room_id, sender_id)
                    || (!entry.pending_joiners.contains_key(&sender_id)
                        && entry.pending_joiners.len() >= MAX_PENDING_JOINERS)
                {
                    let msg = ControlSignal::SlotLocked { slot_id }.encode();
                    send_dst(self, send, src, &msg);
                    return;
                }
                match forward_join_target(src, sender_id, entry, &self.rooms, now) {
                    JoinForward::Target(broker_addr) => send_dst(self, send, broker_addr, raw),
                    JoinForward::PendingConflict => {}
                    JoinForward::NoBroker => {
                        let msg = ControlSignal::SlotExpired { slot_id }.encode();
                        send_dst(self, send, src, &msg);
                        self.slots.remove(&slot_id);
                    }
                }
            }
            ControlSignal::Spake2Reply {
                slot_id, sender_id, ..
            }
            | ControlSignal::PakeResp {
                slot_id,
                target_sender_id: sender_id,
                ..
            } => {
                if let Some(entry) = self.slots.get_mut(&slot_id)
                    && let Some(pending) = entry.pending_joiners.get_mut(&sender_id)
                    && src == pending.broker_addr
                {
                    pending.broker_answered = true;
                    let dst = pending.joiner_addr;
                    send_dst(self, send, dst, raw);
                }
            }
            ControlSignal::KeyConfirm {
                slot_id, sender_id, ..
            }
            | ControlSignal::PakeFin {
                slot_id, sender_id, ..
            }
            | ControlSignal::KeyPackage {
                slot_id, sender_id, ..
            } => {
                if let Some(entry) = self.slots.get(&slot_id)
                    && let Some(pending) = entry.pending_joiners.get(&sender_id)
                    && pending.broker_answered
                    && src == pending.joiner_addr
                {
                    let dst = pending.broker_addr;
                    send_dst(self, send, dst, raw);
                }
            }
            ControlSignal::HostConfirm {
                slot_id,
                target_sender_id,
                room_id,
                ..
            }
            | ControlSignal::Welcome {
                slot_id,
                target_sender_id,
                room_id,
                ..
            } => {
                if let Some(entry) = self.slots.get_mut(&slot_id)
                    && entry.room_id == room_id
                    && let Some(pending) = entry.pending_joiners.get_mut(&target_sender_id)
                    && pending.broker_answered
                    && src == pending.broker_addr
                {
                    let joiner_addr = pending.joiner_addr;
                    if !room_has_capacity(&self.rooms, room_id, target_sender_id) {
                        entry.pending_joiners.remove(&target_sender_id);
                        let msg = ControlSignal::SlotLocked { slot_id }.encode();
                        send_dst(self, send, joiner_addr, &msg);
                        return;
                    }
                    pending.seen_at = now;
                    entry.guard = AttemptGuard::new();
                    let room = room_mut(&mut self.rooms, room_id, now);
                    if !add_member(room, target_sender_id, joiner_addr, now) {
                        return;
                    }
                    send_dst(self, send, joiner_addr, raw);
                }
            }
            ControlSignal::AuthFailed { slot_id, sender_id } => {
                if let Some(entry) = self.slots.get_mut(&slot_id)
                    && let Some(pending) = entry.pending_joiners.get(&sender_id)
                    && pending.broker_answered
                    && src == pending.broker_addr
                {
                    let joiner_addr = pending.joiner_addr;
                    entry.pending_joiners.remove(&sender_id);
                    if entry.guard.record_failure().is_err() {
                        let msg = ControlSignal::SlotLocked { slot_id }.encode();
                        send_dst(self, send, joiner_addr, &msg);
                    }
                }
            }
            ControlSignal::UpdateNeeded {
                slot_id, sender_id, ..
            } => {
                if let Some(entry) = self.slots.get_mut(&slot_id)
                    && let Some(pending) = entry.pending_joiners.get(&sender_id)
                    && src == pending.broker_addr
                {
                    let joiner_addr = pending.joiner_addr;
                    entry.pending_joiners.remove(&sender_id);
                    send_dst(self, send, joiner_addr, raw);
                }
            }
            ControlSignal::BurnSlot { slot_id } => {
                if self
                    .slots
                    .get(&slot_id)
                    .is_some_and(|entry| entry.registrants.values().any(|&(addr, _)| addr == src))
                {
                    self.slots.remove(&slot_id);
                }
            }
            ControlSignal::Commit {
                room_id, sender_id, ..
            }
            | ControlSignal::PunchProbe { room_id, sender_id }
            | ControlSignal::PunchAck { room_id, sender_id } => {
                if let Some(room) = self.rooms.get_mut(&room_id)
                    && let Some(sender) = room.members.get_mut(&sender_id)
                    && sender.addr == src
                {
                    sender.last_seen = now;
                    room.last_active = now;
                    let targets: Vec<SocketAddr> = room
                        .members
                        .iter()
                        .filter(|&(id, m)| {
                            *id != sender_id
                                && now.duration_since(m.last_seen) < MEMBER_FORWARD_WINDOW
                        })
                        .map(|(_, m)| m.addr)
                        .collect();
                    for dst in targets {
                        send_dst(self, send, dst, raw);
                    }
                }
            }
            ControlSignal::SlotLocked { .. }
            | ControlSignal::SlotExpired { .. }
            | ControlSignal::SlotTaken { .. }
            | ControlSignal::RelaySessionAck { .. } => {}
        }
    }
}

fn is_safe_hop_target(addr: SocketAddr) -> bool {
    if addr.port() < 1024 {
        return false;
    }
    match addr.ip() {
        IpAddr::V4(v4) => !v4.is_unspecified() && !v4.is_multicast() && !v4.is_broadcast(),
        IpAddr::V6(v6) => !v6.is_unspecified() && !v6.is_multicast(),
    }
}

fn send_for_dst(
    send: &mut dyn FnMut(SocketAddr, &[u8]),
    psk: &Option<[u8; 32]>,
    session: Option<&ClientSession>,
    dst: SocketAddr,
    bytes: &[u8],
    force_pad: bool,
) {
    let padded = session.is_some_and(|s| s.padded) || force_pad;
    let body: Cow<'_, [u8]> = if padded {
        Cow::Owned(pad_to_bucket(bytes))
    } else {
        Cow::Borrowed(bytes)
    };
    if let Some(s) = session {
        let sealed = relay_seal(&s.key, body.as_ref());
        send(dst, &sealed);
    } else if let Some(key) = psk {
        let sealed = relay_seal(key, body.as_ref());
        send(dst, &sealed);
    } else {
        send(dst, body.as_ref());
    }
}

#[allow(clippy::too_many_arguments)]
fn admit(
    send: &mut dyn FnMut(SocketAddr, &[u8]),
    key: &Option<[u8; 32]>,
    session: Option<&ClientSession>,
    jar: &CookieJar,
    reassembler: &mut Reassembler,
    src: SocketAddr,
    packet: &[u8],
    now: Instant,
    force_pad: bool,
) -> Option<Vec<u8>> {
    match packet[4] {
        CHUNK_FRAME_TYPE => {
            let chunk = Chunk::decode(packet).ok()?;
            if chunk
                .cookie
                .is_some_and(|cookie| jar.verify(&cookie, src, &RELAY_COOKIE_SCOPE, now))
            {
                return reassembler.accept(src, chunk, now);
            }
            if packet.len() >= COOKIE_FRAME_LEN {
                let challenge = CookieFrame::Challenge {
                    slot_id: chunk.route.slot_id,
                    sender_id: chunk.route.sender_id,
                    cookie: jar.issue(src, &RELAY_COOKIE_SCOPE, now),
                }
                .encode();
                send_for_dst(send, key, session, src, &challenge, force_pad);
            }
            None
        }
        COOKIE_REQUEST_TYPE => {
            if let Ok(CookieFrame::Request { slot_id, sender_id }) = CookieFrame::decode(packet) {
                let challenge = CookieFrame::Challenge {
                    slot_id,
                    sender_id,
                    cookie: jar.issue(src, &RELAY_COOKIE_SCOPE, now),
                }
                .encode();
                send_for_dst(send, key, session, src, &challenge, force_pad);
            }
            None
        }
        _ => {
            if let Ok(ControlSignal::JoinSlot {
                slot_id,
                sender_id,
                version,
                ..
            }) = ControlSignal::decode(packet)
                && version != PROTOCOL_VERSION
            {
                let sig = ControlSignal::UpdateNeeded {
                    slot_id,
                    sender_id,
                    version: PROTOCOL_VERSION,
                }
                .encode();
                send_for_dst(send, key, session, src, &sig, force_pad);
                return None;
            }
            if let Ok(sig @ ControlSignal::RelaySessionInit { .. }) = ControlSignal::decode(packet)
            {
                return Some(sig.encode());
            }
            None
        }
    }
}

pub fn room_mut(rooms: &mut HashMap<u32, RoomState>, room_id: u32, now: Instant) -> &mut RoomState {
    rooms.entry(room_id).or_insert_with(|| RoomState {
        members: HashMap::new(),
        last_active: now,
    })
}

pub fn room_has_capacity(rooms: &HashMap<u32, RoomState>, room_id: u32, member_id: u16) -> bool {
    rooms.get(&room_id).is_none_or(|room| {
        room.members.contains_key(&member_id) || room.members.len() < MAX_ROOM_MEMBERS
    })
}

pub fn room_member_at(
    rooms: &HashMap<u32, RoomState>,
    room_id: u32,
    member_id: u16,
    addr: SocketAddr,
) -> bool {
    rooms
        .get(&room_id)
        .and_then(|room| room.members.get(&member_id))
        .is_some_and(|member| member.addr == addr)
}

pub fn add_member(room: &mut RoomState, member_id: u16, addr: SocketAddr, now: Instant) -> bool {
    if !room.members.contains_key(&member_id) && room.members.len() >= MAX_ROOM_MEMBERS {
        return false;
    }
    let before = room.members.get(&member_id).filter(|m| m.addr == addr);
    let spoke_at = before.and_then(|m| m.spoke_at);
    let sfu_sub = before.and_then(|m| m.sfu_sub);
    room.members.insert(
        member_id,
        MemberEntry {
            addr,
            last_seen: now,
            spoke_at,
            sfu_sub,
        },
    );
    room.last_active = now;
    true
}

fn best_addr(
    candidates: impl Iterator<Item = (SocketAddr, Instant)>,
    joiner_addr: SocketAddr,
    avoid_broker: Option<SocketAddr>,
    now: Instant,
) -> Option<SocketAddr> {
    let mut best_any: Option<(SocketAddr, Instant)> = None;
    let mut best_alt: Option<(SocketAddr, Instant)> = None;
    for (addr, seen) in candidates {
        if addr == joiner_addr || now.duration_since(seen) >= MEMBER_ALIVE_WINDOW {
            continue;
        }
        if best_any.is_none_or(|(_, t)| seen > t) {
            best_any = Some((addr, seen));
        }
        if avoid_broker != Some(addr) && best_alt.is_none_or(|(_, t)| seen > t) {
            best_alt = Some((addr, seen));
        }
    }
    best_alt.or(best_any).map(|(addr, _)| addr)
}

fn pick_alive_broker(
    entry: &SlotEntry,
    room: Option<&RoomState>,
    joiner_addr: SocketAddr,
    avoid_broker: Option<SocketAddr>,
    now: Instant,
) -> Option<SocketAddr> {
    if let Some(addr) = best_addr(
        entry.registrants.values().copied(),
        joiner_addr,
        avoid_broker,
        now,
    ) {
        return Some(addr);
    }
    if let Some(r) = room {
        return best_addr(
            r.members.values().map(|m| (m.addr, m.last_seen)),
            joiner_addr,
            avoid_broker,
            now,
        );
    }
    (entry.host_addr != joiner_addr
        && now.duration_since(entry.last_refreshed) < MEMBER_ALIVE_WINDOW)
        .then_some(entry.host_addr)
}

fn slot_is_alive(entry: &SlotEntry, room: Option<&RoomState>, now: Instant) -> bool {
    entry
        .registrants
        .values()
        .any(|&(_, seen)| now.duration_since(seen) < MEMBER_ALIVE_WINDOW)
        || room.is_some_and(|r| {
            r.members
                .values()
                .any(|m| now.duration_since(m.last_seen) < MEMBER_ALIVE_WINDOW)
        })
}

enum JoinForward {
    Target(SocketAddr),
    PendingConflict,
    NoBroker,
}

fn forward_join_target(
    src: SocketAddr,
    sender_id: u16,
    entry: &mut SlotEntry,
    rooms: &HashMap<u32, RoomState>,
    now: Instant,
) -> JoinForward {
    let mut prev_broker = None;
    if let Some(pending) = entry.pending_joiners.get_mut(&sender_id) {
        if pending.broker_answered {
            if pending.joiner_addr == src {
                pending.seen_at = now;
                return JoinForward::Target(pending.broker_addr);
            }
            return JoinForward::PendingConflict;
        }
        if pending.joiner_addr != src {
            return JoinForward::PendingConflict;
        }
        prev_broker = Some(pending.broker_addr);
    }
    let Some(broker_addr) =
        pick_alive_broker(entry, rooms.get(&entry.room_id), src, prev_broker, now)
    else {
        return JoinForward::NoBroker;
    };
    entry.pending_joiners.insert(
        sender_id,
        PendingJoiner {
            joiner_addr: src,
            broker_addr,
            broker_answered: false,
            seen_at: now,
        },
    );
    JoinForward::Target(broker_addr)
}

fn broadcast_to_members(
    room: &RoomState,
    sender_id: u16,
    now: Instant,
    mut send: impl FnMut(&MemberEntry),
) {
    for (&member_id, member) in &room.members {
        if member_id != sender_id && now.duration_since(member.last_seen) < MEMBER_FORWARD_WINDOW {
            send(member);
        }
    }
}

#[cfg(test)]
mod sfu_filter_tests {
    use super::*;

    #[test]
    fn sfu_only_filters_camera_video_and_fec_preserving_control_and_screen() {
        let now = Instant::now();
        let entry = MemberEntry {
            addr: "127.0.0.1:4000".parse().unwrap(),
            last_seen: now,
            spoke_at: None,
            sfu_sub: Some(SfuSub {
                filter_focus: true,
                max_tier: 1,
                focus_peers: [7, 0, 0, 0, 0, 0, 0, 0, 0],
            }),
        };
        for kind in [0u8, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 250] {
            assert!(entry.accepts_media(99, kind, 3), "kind {kind} must pass");
        }
        assert!(entry.accepts_media(7, 1, 1));
        assert!(!entry.accepts_media(7, 1, 2));
        assert!(!entry.accepts_media(99, 1, 0));
        assert!(!entry.accepts_media(99, 9, 0));
    }
}