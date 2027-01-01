mod limits;

use core_crypto::{AttemptGuard, MICRO_SFU_HEADER_LEN, MicroSfuHeader};
use core_net::chunk::{CHUNK_FRAME_TYPE, Chunk, MAX_DATAGRAM_BYTES, Reassembler, split_frame};
use core_net::cookie::{COOKIE_FRAME_LEN, COOKIE_REQUEST_TYPE, CookieFrame, CookieJar};
use core_net::relay_link::{RELAY_COOKIE_SCOPE, relay_open_in_place, relay_seal};
use core_net::{CONTROL_MAGIC, ControlSignal, PROTOCOL_VERSION, bind_relay_udp};
use limits::{Limits, SourceGuards};
use std::borrow::Cow;
use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

const MEMBER_ALIVE_WINDOW: Duration = Duration::from_secs(12);
const ROOM_IDLE_TTL: Duration = Duration::from_secs(18);
const SPEAKS_HERE_FOR: Duration = Duration::from_secs(5);
const MEMBER_FORWARD_WINDOW: Duration = Duration::from_secs(15);
const MAX_LIVE_SLOTS: usize = 4_096;
const MAX_ROOM_MEMBERS: usize = 256;
const MAX_SLOT_REGISTRANTS: usize = 256;
const MAX_PENDING_JOINERS: usize = 256;
const RELAY_VERSION: &str = env!("CARGO_PKG_VERSION");
const RELAY_KEY_LEN: usize = 32;

fn read_relay_key() -> Result<Option<[u8; RELAY_KEY_LEN]>, String> {
    match std::env::var("HUSH_RELAY_KEY") {
        Ok(value) => parse_relay_key(&value),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err("HUSH_RELAY_KEY must be valid Unicode text".to_string())
        }
    }
}

fn parse_relay_key(value: &str) -> Result<Option<[u8; RELAY_KEY_LEN]>, String> {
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

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

struct MemberEntry {
    addr: SocketAddr,
    last_seen: Instant,
    spoke_at: Option<Instant>,
}

impl MemberEntry {
    fn speaks_here(&self, now: Instant) -> bool {
        self.spoke_at
            .is_some_and(|at| now.duration_since(at) < SPEAKS_HERE_FOR)
    }
}

struct SlotEntry {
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

struct RoomState {
    members: HashMap<u16, MemberEntry>,
    last_active: Instant,
}

fn room_mut(rooms: &mut HashMap<u32, RoomState>, room_id: u32, now: Instant) -> &mut RoomState {
    rooms.entry(room_id).or_insert_with(|| RoomState {
        members: HashMap::new(),
        last_active: now,
    })
}

fn room_has_capacity(rooms: &HashMap<u32, RoomState>, room_id: u32, member_id: u16) -> bool {
    rooms.get(&room_id).is_none_or(|room| {
        room.members.contains_key(&member_id) || room.members.len() < MAX_ROOM_MEMBERS
    })
}

fn room_member_at(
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

fn add_member(room: &mut RoomState, member_id: u16, addr: SocketAddr, now: Instant) -> bool {
    if !room.members.contains_key(&member_id) && room.members.len() >= MAX_ROOM_MEMBERS {
        return false;
    }
    let before = room.members.get(&member_id).filter(|m| m.addr == addr);
    let spoke_at = before.and_then(|m| m.spoke_at);
    room.members.insert(
        member_id,
        MemberEntry {
            addr,
            last_seen: now,
            spoke_at,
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

fn main() -> std::io::Result<()> {
    let flags: Vec<String> = std::env::args().skip(1).collect();
    if flags
        .iter()
        .any(|value| value == "--version" || value == "-V")
    {
        println!("hush-relay {RELAY_VERSION} protocol {PROTOCOL_VERSION}");
        return Ok(());
    }
    if flags.iter().any(|value| value == "--help" || value == "-h") {
        println!("hush-relay {RELAY_VERSION}");
        println!("usage: hush-relay [bind-address]");
        println!("  --version   show version");
        println!("  --help      show this text");
        println!("env HUSH_RELAY_JOIN_BURST       join requests per burst");
        println!("env HUSH_RELAY_JOIN_REFILL_MS   join refill period");
        println!("env HUSH_RELAY_SLOT_BURST       new slot requests per burst");
        println!("env HUSH_RELAY_SLOT_REFILL_MS   slot refill period");
        println!("env HUSH_RELAY_MAX_LIVE_SLOTS   live slots per source");
        println!("env HUSH_RELAY_MAX_SLOTS       live slots overall");
        return Ok(());
    }
    let bind_addr = flags
        .iter()
        .find(|value| !value.starts_with('-'))
        .cloned()
        .or_else(|| std::env::var("HUSH_RELAY_BIND").ok())
        .unwrap_or_else(|| "0.0.0.0:3478".to_string());
    let relay_key = match read_relay_key() {
        Ok(key) => key,
        Err(message) => {
            eprintln!("hush-relay: {message}");
            std::process::exit(2);
        }
    };
    let socket = bind_relay_udp(&bind_addr).map_err(|e| std::io::Error::other(e.to_string()))?;
    let slot_cap = std::env::var("HUSH_RELAY_MAX_SLOTS")
        .ok()
        .and_then(|value| value.trim().parse::<usize>().ok())
        .filter(|&value| value > 0)
        .unwrap_or(MAX_LIVE_SLOTS);
    eprintln!(
        "hush-relay {RELAY_VERSION} protocol {PROTOCOL_VERSION} listening on {}",
        socket
            .local_addr()
            .map(|addr| addr.to_string())
            .unwrap_or(bind_addr)
    );
    if relay_key.is_some() {
        eprintln!("hush-relay: authenticated control frames enabled");
    }

    let mut slots: HashMap<[u8; 8], SlotEntry> = HashMap::new();
    let mut rooms: HashMap<u32, RoomState> = HashMap::new();
    let mut guards = SourceGuards::new(Limits::from_env());
    let jar = CookieJar::new(Instant::now()).map_err(|e| std::io::Error::other(e.to_string()))?;

    let mut reassembler = Reassembler::default();
    let mut buf = [0u8; 2048];
    let mut last_gc = Instant::now();

    loop {
        if let Ok((len, src)) = socket.recv_from(&mut buf) {
            let now = Instant::now();
            let len = if let Some(key) = &relay_key {
                let Some(len) = relay_open_in_place(key, &mut buf[..len]) else {
                    continue;
                };
                len
            } else {
                len
            };
            let packet = &buf[..len];
            if len >= 5 && packet[0..4] == CONTROL_MAGIC {
                if let Some(message) = admit(
                    &socket,
                    &relay_key,
                    &jar,
                    &mut reassembler,
                    src,
                    packet,
                    now,
                ) && let Ok(sig) = ControlSignal::decode(&message)
                {
                    let canonical = sig.encode();
                    handle_control(
                        &socket,
                        &relay_key,
                        src,
                        sig,
                        &mut slots,
                        &mut rooms,
                        &mut guards,
                        &canonical,
                        now,
                        slot_cap,
                    );
                }
            } else if len >= MICRO_SFU_HEADER_LEN
                && let Ok(hdr) = MicroSfuHeader::from_bytes(packet)
                && let Some(room) = rooms.get_mut(&hdr.room_id)
                && let Some(carrier) = room.members.values_mut().find(|m| m.addr == src)
            {
                carrier.last_seen = now;
                room.last_active = now;
                let sender = room.members.get_mut(&hdr.sender_id);
                let is_own = sender.as_ref().is_some_and(|sender| sender.addr == src);
                let speaks_here = sender
                    .as_ref()
                    .is_some_and(|sender| sender.speaks_here(now));
                if let Some(sender) = sender.filter(|_| is_own) {
                    sender.spoke_at = Some(now);
                }
                if is_own || !speaks_here {
                    broadcast_to_members(room, hdr.sender_id, now, |member| {
                        if member.addr != src && (is_own || member.speaks_here(now)) {
                            send_authenticated(&socket, &relay_key, member.addr, packet);
                        }
                    });
                }
            }
        }

        let now = Instant::now();
        if now.duration_since(last_gc) >= Duration::from_secs(5) {
            for room in rooms.values_mut() {
                room.members
                    .retain(|_, m| now.duration_since(m.last_seen) < ROOM_IDLE_TTL);
            }
            rooms.retain(|_, r| {
                !r.members.is_empty() && now.duration_since(r.last_active) < ROOM_IDLE_TTL
            });
            for slot in slots.values_mut() {
                slot.registrants
                    .retain(|_, &mut (_, seen)| now.duration_since(seen) < ROOM_IDLE_TTL);
                slot.pending_joiners
                    .retain(|_, pending| now.duration_since(pending.seen_at) < ROOM_IDLE_TTL);
            }
            slots.retain(|_, s| {
                let room_alive = rooms.get(&s.room_id).is_some_and(|r| {
                    r.members
                        .values()
                        .any(|m| now.duration_since(m.last_seen) < ROOM_IDLE_TTL)
                });
                room_alive || !s.registrants.is_empty()
            });
            guards.recount(slots.values().map(|s| s.host_addr), now);
            reassembler.expire(now);
            last_gc = now;
        }
    }
}

fn admit(
    socket: &UdpSocket,
    key: &Option<[u8; 32]>,
    jar: &CookieJar,
    reassembler: &mut Reassembler,
    src: SocketAddr,
    packet: &[u8],
    now: Instant,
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
                send_challenge(
                    socket,
                    key,
                    jar,
                    src,
                    chunk.route.slot_id,
                    chunk.route.sender_id,
                    now,
                );
            }
            None
        }
        COOKIE_REQUEST_TYPE => {
            if let Ok(CookieFrame::Request { slot_id, sender_id }) = CookieFrame::decode(packet) {
                send_challenge(socket, key, jar, src, slot_id, sender_id, now);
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
                send_signal(
                    socket,
                    key,
                    src,
                    ControlSignal::UpdateNeeded {
                        slot_id,
                        sender_id,
                        version: PROTOCOL_VERSION,
                    },
                );
            }
            None
        }
    }
}

fn send_authenticated(socket: &UdpSocket, key: &Option<[u8; 32]>, dst: SocketAddr, bytes: &[u8]) {
    let payload = match key {
        Some(key) => Cow::Owned(relay_seal(key, bytes)),
        None => Cow::Borrowed(bytes),
    };
    let _ = socket.send_to(payload.as_ref(), dst);
}

fn send_message(socket: &UdpSocket, key: &Option<[u8; 32]>, dst: SocketAddr, message: &[u8]) {
    if message.len() > MAX_DATAGRAM_BYTES
        && let Ok(parts) = split_frame(message)
    {
        for part in parts {
            send_authenticated(socket, key, dst, &part);
        }
    } else {
        send_authenticated(socket, key, dst, message);
    }
}

fn send_signal(socket: &UdpSocket, key: &Option<[u8; 32]>, dst: SocketAddr, signal: ControlSignal) {
    let bytes = signal.encode();
    send_authenticated(socket, key, dst, &bytes);
}

fn send_challenge(
    socket: &UdpSocket,
    key: &Option<[u8; 32]>,
    jar: &CookieJar,
    src: SocketAddr,
    slot_id: [u8; 8],
    sender_id: u16,
    now: Instant,
) {
    let challenge = CookieFrame::Challenge {
        slot_id,
        sender_id,
        cookie: jar.issue(src, &RELAY_COOKIE_SCOPE, now),
    }
    .encode();
    send_authenticated(socket, key, src, &challenge);
}

#[allow(clippy::too_many_arguments)]
fn forward_join(
    socket: &UdpSocket,
    key: &Option<[u8; 32]>,
    src: SocketAddr,
    sender_id: u16,
    raw: &[u8],
    entry: &mut SlotEntry,
    rooms: &HashMap<u32, RoomState>,
    now: Instant,
) -> bool {
    let mut prev_broker = None;
    if let Some(pending) = entry.pending_joiners.get_mut(&sender_id) {
        if pending.broker_answered {
            if pending.joiner_addr == src {
                pending.seen_at = now;
                send_message(socket, key, pending.broker_addr, raw);
            }
            return true;
        }
        if pending.joiner_addr != src {
            return true;
        }
        prev_broker = Some(pending.broker_addr);
    }
    let Some(broker_addr) =
        pick_alive_broker(entry, rooms.get(&entry.room_id), src, prev_broker, now)
    else {
        return false;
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
    send_message(socket, key, broker_addr, raw);
    true
}

#[allow(clippy::too_many_arguments)]
fn handle_control(
    socket: &UdpSocket,
    key: &Option<[u8; 32]>,
    src: SocketAddr,
    sig: ControlSignal,
    slots: &mut HashMap<[u8; 8], SlotEntry>,
    rooms: &mut HashMap<u32, RoomState>,
    guards: &mut SourceGuards,
    raw: &[u8],
    now: Instant,
    slot_cap: usize,
) {
    match sig {
        ControlSignal::RegisterSlot {
            slot_id,
            room_id,
            sender_id,
            version,
        } => {
            if !room_has_capacity(rooms, room_id, sender_id) {
                send_signal(socket, key, src, ControlSignal::SlotLocked { slot_id });
                return;
            }
            match slots.get_mut(&slot_id) {
                Some(existing)
                    if existing.room_id == room_id
                        && (existing
                            .registrants
                            .get(&sender_id)
                            .is_some_and(|&(addr, _)| addr == src)
                            || room_member_at(rooms, room_id, sender_id, src))
                        && (existing.registrants.contains_key(&sender_id)
                            || existing.registrants.len() < MAX_SLOT_REGISTRANTS) =>
                {
                    existing.host_addr = src;
                    existing.last_refreshed = now;
                    existing.version = version;
                    existing.registrants.insert(sender_id, (src, now));
                }
                Some(existing) if existing.room_id == room_id => {
                    send_signal(socket, key, src, ControlSignal::SlotTaken { slot_id });
                    return;
                }
                Some(existing) if slot_is_alive(existing, rooms.get(&existing.room_id), now) => {
                    send_signal(socket, key, src, ControlSignal::SlotTaken { slot_id });
                    return;
                }
                _ => {
                    if slots.len() >= slot_cap {
                        return;
                    }
                    if rooms.contains_key(&room_id)
                        && !room_member_at(rooms, room_id, sender_id, src)
                    {
                        send_signal(socket, key, src, ControlSignal::SlotTaken { slot_id });
                        return;
                    }
                    if !guards.allow_new_slot(src, now) {
                        return;
                    }
                    let mut registrants = HashMap::new();
                    registrants.insert(sender_id, (src, now));
                    slots.insert(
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
            let room = room_mut(rooms, room_id, now);
            let _ = add_member(room, sender_id, src, now);
        }
        ControlSignal::JoinSlot {
            slot_id,
            sender_id,
            version,
            ..
        } => {
            if !guards.allow_join(src, now) {
                return;
            }
            if let Some(entry) = slots.get_mut(&slot_id) {
                if version != entry.version {
                    send_signal(
                        socket,
                        key,
                        src,
                        ControlSignal::UpdateNeeded {
                            slot_id,
                            sender_id,
                            version: entry.version,
                        },
                    );
                    return;
                }
                if entry.guard.check().is_err() {
                    send_signal(socket, key, src, ControlSignal::SlotLocked { slot_id });
                    return;
                }
                if !room_has_capacity(rooms, entry.room_id, sender_id)
                    || (!entry.pending_joiners.contains_key(&sender_id)
                        && entry.pending_joiners.len() >= MAX_PENDING_JOINERS)
                {
                    send_signal(socket, key, src, ControlSignal::SlotLocked { slot_id });
                    return;
                }
                if !forward_join(socket, key, src, sender_id, raw, entry, rooms, now) {
                    send_signal(socket, key, src, ControlSignal::SlotExpired { slot_id });
                    slots.remove(&slot_id);
                }
            } else {
                send_signal(socket, key, src, ControlSignal::SlotExpired { slot_id });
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
            if let Some(entry) = slots.get_mut(&slot_id)
                && let Some(pending) = entry.pending_joiners.get_mut(&sender_id)
                && src == pending.broker_addr
            {
                pending.broker_answered = true;
                send_message(socket, key, pending.joiner_addr, raw);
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
            if let Some(entry) = slots.get(&slot_id)
                && let Some(pending) = entry.pending_joiners.get(&sender_id)
                && pending.broker_answered
                && src == pending.joiner_addr
            {
                send_message(socket, key, pending.broker_addr, raw);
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
            if let Some(entry) = slots.get_mut(&slot_id)
                && entry.room_id == room_id
                && let Some(pending) = entry.pending_joiners.get_mut(&target_sender_id)
                && pending.broker_answered
                && src == pending.broker_addr
            {
                let joiner_addr = pending.joiner_addr;
                if !room_has_capacity(rooms, room_id, target_sender_id) {
                    entry.pending_joiners.remove(&target_sender_id);
                    send_signal(
                        socket,
                        key,
                        joiner_addr,
                        ControlSignal::SlotLocked { slot_id },
                    );
                    return;
                }
                pending.seen_at = now;
                entry.guard = AttemptGuard::new();
                let room = room_mut(rooms, room_id, now);
                if !add_member(room, target_sender_id, joiner_addr, now) {
                    return;
                }
                send_message(socket, key, joiner_addr, raw);
            }
        }
        ControlSignal::AuthFailed { slot_id, sender_id } => {
            if let Some(entry) = slots.get_mut(&slot_id)
                && let Some(pending) = entry.pending_joiners.get(&sender_id)
                && pending.broker_answered
                && src == pending.broker_addr
            {
                let joiner_addr = pending.joiner_addr;
                entry.pending_joiners.remove(&sender_id);
                if entry.guard.record_failure().is_err() {
                    send_signal(
                        socket,
                        key,
                        joiner_addr,
                        ControlSignal::SlotLocked { slot_id },
                    );
                }
            }
        }
        ControlSignal::UpdateNeeded {
            slot_id, sender_id, ..
        } => {
            if let Some(entry) = slots.get_mut(&slot_id)
                && let Some(pending) = entry.pending_joiners.get(&sender_id)
                && src == pending.broker_addr
            {
                let joiner_addr = pending.joiner_addr;
                entry.pending_joiners.remove(&sender_id);
                send_message(socket, key, joiner_addr, raw);
            }
        }
        ControlSignal::BurnSlot { slot_id } => {
            if slots
                .get(&slot_id)
                .is_some_and(|entry| entry.registrants.values().any(|&(addr, _)| addr == src))
            {
                slots.remove(&slot_id);
            }
        }
        ControlSignal::PakeInit {
            slot_id, sender_id, ..
        } => {
            if !guards.allow_join(src, now) {
                return;
            }
            let Some(entry) = slots.get_mut(&slot_id) else {
                send_signal(socket, key, src, ControlSignal::SlotExpired { slot_id });
                return;
            };
            if entry.guard.check().is_err() {
                send_signal(socket, key, src, ControlSignal::SlotLocked { slot_id });
                return;
            }
            if !room_has_capacity(rooms, entry.room_id, sender_id)
                || (!entry.pending_joiners.contains_key(&sender_id)
                    && entry.pending_joiners.len() >= MAX_PENDING_JOINERS)
            {
                send_signal(socket, key, src, ControlSignal::SlotLocked { slot_id });
                return;
            }
            if !forward_join(socket, key, src, sender_id, raw, entry, rooms, now) {
                send_signal(socket, key, src, ControlSignal::SlotExpired { slot_id });
                slots.remove(&slot_id);
            }
        }
        ControlSignal::Commit {
            room_id, sender_id, ..
        }
        | ControlSignal::PunchProbe { room_id, sender_id }
        | ControlSignal::PunchAck { room_id, sender_id } => {
            if let Some(room) = rooms.get_mut(&room_id)
                && let Some(sender) = room.members.get_mut(&sender_id)
                && sender.addr == src
            {
                sender.last_seen = now;
                room.last_active = now;
                broadcast_to_members(room, sender_id, now, |member| {
                    send_message(socket, key, member.addr, raw);
                });
            }
        }
        ControlSignal::SlotLocked { .. }
        | ControlSignal::SlotExpired { .. }
        | ControlSignal::SlotTaken { .. } => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_key(key: &[u8; RELAY_KEY_LEN]) -> String {
        key.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn relay_key_parser_is_strict_about_malformed_values() {
        let key = [0x5a; RELAY_KEY_LEN];
        let hex = hex_key(&key);
        assert_eq!(parse_relay_key(&hex), Ok(Some(key)));
        assert_eq!(parse_relay_key(&hex.to_uppercase()), Ok(Some(key)));
        assert_eq!(parse_relay_key(&format!("  {hex}\n")), Ok(Some(key)));
        assert_eq!(parse_relay_key(""), Ok(None));
        assert_eq!(parse_relay_key(" \t\r\n"), Ok(None));

        let malformed = [
            "0".to_string(),
            "zz".to_string(),
            hex[..63].to_string(),
            format!("{hex}00"),
            format!("{}zz", &hex[..62]),
            "g".repeat(64),
        ];
        for bad in malformed {
            let error = parse_relay_key(&bad).expect_err("malformed key must fail closed");
            assert!(error.starts_with("HUSH_RELAY_KEY"), "{error}");
            assert!(
                !error.contains(&bad),
                "error leaked the configured value: {error}"
            );
        }
    }

    #[test]
    fn punch_requires_authenticated_room_member_and_source() {
        let relay = UdpSocket::bind("127.0.0.1:0").unwrap();
        let host = UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let outsider = UdpSocket::bind("127.0.0.1:0").unwrap();
        host.set_read_timeout(Some(Duration::from_millis(60)))
            .unwrap();
        peer.set_read_timeout(Some(Duration::from_millis(60)))
            .unwrap();
        let host_addr = host.local_addr().unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let outsider_addr = outsider.local_addr().unwrap();

        let mut slots = HashMap::new();
        let mut rooms = HashMap::new();
        let mut guards = SourceGuards::new(Limits::from_env());
        let now = Instant::now();

        let mut members = HashMap::new();
        members.insert(
            1,
            MemberEntry {
                addr: host_addr,
                last_seen: now,
                spoke_at: None,
            },
        );
        members.insert(
            2,
            MemberEntry {
                addr: peer_addr,
                last_seen: now,
                spoke_at: None,
            },
        );
        rooms.insert(
            77,
            RoomState {
                members,
                last_active: now,
            },
        );

        for sig in [
            ControlSignal::PunchProbe {
                room_id: 77,
                sender_id: 3,
            },
            ControlSignal::PunchAck {
                room_id: 77,
                sender_id: 3,
            },
            ControlSignal::PunchProbe {
                room_id: 77,
                sender_id: 1,
            },
        ] {
            let raw = sig.encode();
            handle_control(
                &relay,
                &None,
                outsider_addr,
                sig,
                &mut slots,
                &mut rooms,
                &mut guards,
                &raw,
                now,
                MAX_LIVE_SLOTS,
            );
        }

        assert_eq!(rooms[&77].members.len(), 2);
        assert_eq!(rooms[&77].members[&1].addr, host_addr);
        let mut buf = [0u8; 64];
        assert!(host.recv_from(&mut buf).is_err());
        assert!(peer.recv_from(&mut buf).is_err());

        let valid = ControlSignal::PunchProbe {
            room_id: 77,
            sender_id: 1,
        };
        let raw = valid.encode();
        handle_control(
            &relay,
            &None,
            host_addr,
            valid,
            &mut slots,
            &mut rooms,
            &mut guards,
            &raw,
            now,
            MAX_LIVE_SLOTS,
        );
        let (n, _) = peer.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], raw.as_slice());
    }

    #[test]
    fn room_member_limit_is_enforced() {
        let now = Instant::now();
        let mut room = RoomState {
            members: HashMap::new(),
            last_active: now,
        };
        let addr = "127.0.0.1:3478".parse().unwrap();
        for id in 0..MAX_ROOM_MEMBERS as u16 {
            assert!(add_member(&mut room, id, addr, now));
        }
        assert!(!add_member(&mut room, MAX_ROOM_MEMBERS as u16, addr, now));
        assert_eq!(room.members.len(), MAX_ROOM_MEMBERS);
    }
}
