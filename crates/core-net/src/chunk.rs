#![forbid(unsafe_code)]

use crate::{CONTROL_MAGIC, NetError};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

pub const CHUNK_FRAME_TYPE: u8 = 12;
pub const MAX_DATAGRAM_BYTES: usize = 1200;
pub const COOKIE_LEN: usize = 16;
pub const CHUNK_HEADER_BYTES: usize = 25;
pub const MAX_CHUNK_PAYLOAD: usize = MAX_DATAGRAM_BYTES - CHUNK_HEADER_BYTES - COOKIE_LEN;
pub const MAX_CHUNKS: usize = 16;
pub const MAX_MESSAGE_BYTES: usize = MAX_CHUNKS * MAX_CHUNK_PAYLOAD;
pub const UDP_IP_OVERHEAD_BYTES: usize = 28;
pub const SLOWEST_LINK_BPS: u32 = 24_000;
pub const RELAY_SLOW_HOPS: u32 = 2;
pub const REASSEMBLY_MAX_AGE: Duration = Duration::from_secs(30);
pub const REASSEMBLY_MAX_PENDING: usize = 64;
pub const REASSEMBLY_MAX_PER_SOURCE: usize = 4;

const FLAG_COOKIE: u8 = 0x01;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Route {
    pub slot_id: [u8; 8],
    pub sender_id: u16,
    pub kind: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chunk {
    pub route: Route,
    pub message_id: u32,
    pub index: u8,
    pub count: u8,
    pub total_len: u16,
    pub cookie: Option<[u8; COOKIE_LEN]>,
    pub payload: Vec<u8>,
}

fn chunk_count(total_len: usize) -> usize {
    total_len.div_ceil(MAX_CHUNK_PAYLOAD).max(1)
}

fn part_len(total_len: usize, count: usize, index: usize) -> usize {
    let base = total_len.div_ceil(count);
    if index + 1 < count {
        base
    } else {
        total_len - base * (count - 1)
    }
}

fn encode_header(
    out: &mut Vec<u8>,
    route: Route,
    message_id: u32,
    index: u8,
    count: u8,
    total_len: u16,
    cookie: Option<&[u8; COOKIE_LEN]>,
) {
    out.extend_from_slice(&CONTROL_MAGIC);
    out.push(CHUNK_FRAME_TYPE);
    out.extend_from_slice(&route.slot_id);
    out.extend_from_slice(&route.sender_id.to_be_bytes());
    out.push(route.kind);
    out.extend_from_slice(&message_id.to_be_bytes());
    out.push(index);
    out.push(count);
    out.extend_from_slice(&total_len.to_be_bytes());
    match cookie {
        Some(cookie) => {
            out.push(FLAG_COOKIE);
            out.extend_from_slice(cookie);
        }
        None => out.push(0),
    }
}

pub fn split_message(
    route: Route,
    message_id: u32,
    cookie: Option<[u8; COOKIE_LEN]>,
    message: &[u8],
) -> Result<Vec<Vec<u8>>, NetError> {
    if message.is_empty() || message.len() > MAX_MESSAGE_BYTES {
        return Err(NetError::InvalidControlFrame);
    }
    let count = chunk_count(message.len());
    let base = message.len().div_ceil(count);
    let cookie_bytes = if cookie.is_some() { COOKIE_LEN } else { 0 };
    let mut datagrams = Vec::with_capacity(count);
    let mut offset = 0;
    for index in 0..count {
        let len = if index + 1 < count {
            base
        } else {
            message.len() - base * (count - 1)
        };
        let mut datagram = Vec::with_capacity(CHUNK_HEADER_BYTES + cookie_bytes + len);
        encode_header(
            &mut datagram,
            route,
            message_id,
            index as u8,
            count as u8,
            message.len() as u16,
            cookie.as_ref(),
        );
        datagram.extend_from_slice(&message[offset..offset + len]);
        datagrams.push(datagram);
        offset += len;
    }
    Ok(datagrams)
}

impl Chunk {
    pub fn is_well_formed(&self) -> bool {
        let total = usize::from(self.total_len);
        let count = usize::from(self.count);
        let index = usize::from(self.index);
        total > 0
            && total <= MAX_MESSAGE_BYTES
            && (1..=MAX_CHUNKS).contains(&count)
            && count == chunk_count(total)
            && index < count
            && self.payload.len() == part_len(total, count, index)
    }

    pub fn encode(&self) -> Vec<u8> {
        let cookie_bytes = if self.cookie.is_some() { COOKIE_LEN } else { 0 };
        let mut out = Vec::with_capacity(CHUNK_HEADER_BYTES + cookie_bytes + self.payload.len());
        encode_header(
            &mut out,
            self.route,
            self.message_id,
            self.index,
            self.count,
            self.total_len,
            self.cookie.as_ref(),
        );
        out.extend_from_slice(&self.payload);
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, NetError> {
        if buf.len() < CHUNK_HEADER_BYTES
            || buf.len() > MAX_DATAGRAM_BYTES
            || buf[0..4] != CONTROL_MAGIC
            || buf[4] != CHUNK_FRAME_TYPE
        {
            return Err(NetError::InvalidControlFrame);
        }
        let (cookie, payload) = match buf[24] {
            0 => (None, &buf[CHUNK_HEADER_BYTES..]),
            FLAG_COOKIE if buf.len() >= CHUNK_HEADER_BYTES + COOKIE_LEN => (
                Some(crate::read_array(buf, CHUNK_HEADER_BYTES)),
                &buf[CHUNK_HEADER_BYTES + COOKIE_LEN..],
            ),
            _ => return Err(NetError::InvalidControlFrame),
        };
        let chunk = Self {
            route: Route {
                slot_id: crate::read_array(buf, 5),
                sender_id: u16::from_be_bytes([buf[13], buf[14]]),
                kind: buf[15],
            },
            message_id: u32::from_be_bytes([buf[16], buf[17], buf[18], buf[19]]),
            index: buf[20],
            count: buf[21],
            total_len: u16::from_be_bytes([buf[22], buf[23]]),
            cookie,
            payload: payload.to_vec(),
        };
        if chunk.is_well_formed() {
            Ok(chunk)
        } else {
            Err(NetError::InvalidControlFrame)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct PendingKey {
    source: SocketAddr,
    route: Route,
    message_id: u32,
}

struct Pending {
    started: Instant,
    last_progress: Instant,
    total_len: u16,
    parts: Vec<Option<Vec<u8>>>,
}

pub struct Reassembler {
    pending: HashMap<PendingKey, Pending>,
    max_pending: usize,
    max_per_source: usize,
    max_age: Duration,
}

impl Default for Reassembler {
    fn default() -> Self {
        Self::new(
            REASSEMBLY_MAX_PENDING,
            REASSEMBLY_MAX_PER_SOURCE,
            REASSEMBLY_MAX_AGE,
        )
    }
}

impl Reassembler {
    pub fn new(max_pending: usize, max_per_source: usize, max_age: Duration) -> Self {
        Self {
            pending: HashMap::new(),
            max_pending: max_pending.max(1),
            max_per_source: max_per_source.max(1),
            max_age,
        }
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    pub fn pending_bytes(&self) -> usize {
        self.pending
            .values()
            .flat_map(|pending| pending.parts.iter().flatten())
            .map(Vec::len)
            .sum()
    }

    pub fn expire(&mut self, now: Instant) {
        let max_age = self.max_age;
        self.pending
            .retain(|_, pending| now.saturating_duration_since(pending.last_progress) < max_age);
    }

    pub fn accept(&mut self, source: SocketAddr, chunk: Chunk, now: Instant) -> Option<Vec<u8>> {
        if !chunk.is_well_formed() {
            return None;
        }
        if chunk.count == 1 {
            return Some(chunk.payload);
        }
        self.expire(now);
        let key = PendingKey {
            source,
            route: chunk.route,
            message_id: chunk.message_id,
        };
        if !self.pending.contains_key(&key) {
            self.make_room(source);
            self.pending.insert(
                key,
                Pending {
                    started: now,
                    last_progress: now,
                    total_len: chunk.total_len,
                    parts: vec![None; usize::from(chunk.count)],
                },
            );
        }
        let entry = self.pending.get_mut(&key)?;
        if entry.total_len != chunk.total_len {
            return None;
        }
        let part = &mut entry.parts[usize::from(chunk.index)];
        if part.is_none() {
            *part = Some(chunk.payload);
            entry.last_progress = now;
        }
        if entry.parts.iter().any(Option::is_none) {
            return None;
        }
        let done = self.pending.remove(&key)?;
        let mut message = Vec::with_capacity(usize::from(done.total_len));
        for part in done.parts.into_iter().flatten() {
            message.extend_from_slice(&part);
        }
        Some(message)
    }

    fn make_room(&mut self, source: SocketAddr) {
        let from_source = self
            .pending
            .keys()
            .filter(|key| key.source == source)
            .count();
        if from_source >= self.max_per_source {
            self.evict_oldest(|key| key.source == source);
        }
        if self.pending.len() >= self.max_pending {
            self.evict_oldest(|_| true);
        }
    }

    fn evict_oldest(&mut self, matches: impl Fn(&PendingKey) -> bool) {
        let oldest = self
            .pending
            .iter()
            .filter(|(key, _)| matches(key))
            .min_by_key(|(_, pending)| pending.started)
            .map(|(key, _)| *key);
        if let Some(key) = oldest {
            self.pending.remove(&key);
        }
    }
}

fn bits_time(bytes: usize, link_bps: u32) -> Duration {
    let bits = (bytes as u64).saturating_mul(8);
    Duration::from_nanos(bits.saturating_mul(1_000_000_000) / u64::from(link_bps.max(1)))
}

pub fn wire_time(datagram_len: usize, link_bps: u32) -> Duration {
    bits_time(datagram_len.saturating_add(UDP_IP_OVERHEAD_BYTES), link_bps)
}

pub fn message_wire_time(message_len: usize, link_bps: u32) -> Duration {
    let datagrams = message_len.div_ceil(MAX_CHUNK_PAYLOAD).max(1);
    let per_datagram = CHUNK_HEADER_BYTES + COOKIE_LEN + UDP_IP_OVERHEAD_BYTES;
    bits_time(
        message_len.saturating_add(datagrams.saturating_mul(per_datagram)),
        link_bps,
    )
}

pub fn retry_after(
    base: Duration,
    request_len: usize,
    reply_len: usize,
    link_floor_bps: u32,
) -> Duration {
    let one_way = message_wire_time(request_len, link_floor_bps)
        .saturating_add(message_wire_time(reply_len, link_floor_bps));
    base.saturating_add(one_way.saturating_mul(RELAY_SLOW_HOPS))
}

pub struct PacedQueue {
    link_floor_bps: u32,
    next_free: Option<Instant>,
    queue: VecDeque<(Instant, SocketAddr, Vec<u8>)>,
}

impl PacedQueue {
    pub fn new(link_floor_bps: u32) -> Self {
        Self {
            link_floor_bps: link_floor_bps.max(1),
            next_free: None,
            queue: VecDeque::new(),
        }
    }

    pub fn link_floor_bps(&self) -> u32 {
        self.link_floor_bps
    }

    pub fn set_link_floor(&mut self, link_floor_bps: u32) {
        self.link_floor_bps = link_floor_bps.max(1);
    }

    pub fn push(&mut self, destination: SocketAddr, datagram: Vec<u8>, now: Instant) {
        let send_at = self.next_free.map_or(now, |free| free.max(now));
        self.next_free = Some(send_at + wire_time(datagram.len(), self.link_floor_bps));
        self.queue.push_back((send_at, destination, datagram));
    }

    pub fn pop_due(&mut self, now: Instant) -> Vec<(SocketAddr, Vec<u8>)> {
        let count = self
            .queue
            .iter()
            .take_while(|(send_at, _, _)| *send_at <= now)
            .count();
        self.queue
            .drain(..count)
            .map(|(_, destination, datagram)| (destination, datagram))
            .collect()
    }

    pub fn len(&self) -> usize {
        self.queue.len()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }
}
