use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

pub(crate) const KEY_LEN: usize = 20;
pub(crate) type Key = [u8; KEY_LEN];

const MOST_DEPTH: u8 = 5;
const LONGEST_PACKET: usize = 2_048;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    pub fn of(addr: SocketAddr) -> Self {
        match addr {
            SocketAddr::V4(_) => Self::V4,
            SocketAddr::V6(_) => Self::V6,
        }
    }

    fn address_len(self) -> usize {
        match self {
            Self::V4 => 6,
            Self::V6 => 18,
        }
    }

    fn nodes_name(self) -> &'static [u8] {
        match self {
            Self::V4 => b"nodes",
            Self::V6 => b"nodes6",
        }
    }
}

enum Item<'a> {
    Number,
    Text(&'a [u8]),
    List(Vec<Item<'a>>),
    Book(Vec<(&'a [u8], Item<'a>)>),
}

impl<'a> Item<'a> {
    fn get(&self, name: &[u8]) -> Option<&Item<'a>> {
        match self {
            Self::Book(pages) => pages
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    fn text(&self, name: &[u8]) -> Option<&'a [u8]> {
        match self.get(name)? {
            Self::Text(text) => Some(text),
            _ => None,
        }
    }
}

struct Reader<'a> {
    left: &'a [u8],
}

impl<'a> Reader<'a> {
    fn whole(packet: &'a [u8]) -> Option<Item<'a>> {
        if packet.len() > LONGEST_PACKET {
            return None;
        }
        Self { left: packet }.item(MOST_DEPTH)
    }

    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let (taken, left) = self.left.split_at_checked(count)?;
        self.left = left;
        Some(taken)
    }

    fn until(&mut self, end: u8, longest: usize) -> Option<&'a [u8]> {
        let at = self
            .left
            .iter()
            .take(longest + 1)
            .position(|&byte| byte == end)?;
        let taken = self.take(at)?;
        self.take(1)?;
        Some(taken)
    }

    fn text(&mut self) -> Option<&'a [u8]> {
        let digits = self.until(b':', 4)?;
        let len: usize = std::str::from_utf8(digits).ok()?.parse().ok()?;
        self.take(len)
    }

    fn item(&mut self, depth: u8) -> Option<Item<'a>> {
        let depth = depth.checked_sub(1)?;
        match *self.left.first()? {
            b'i' => {
                self.take(1)?;
                self.until(b'e', 20)?;
                Some(Item::Number)
            }
            b'l' => {
                self.take(1)?;
                let mut items = Vec::new();
                while *self.left.first()? != b'e' {
                    items.push(self.item(depth)?);
                }
                self.take(1)?;
                Some(Item::List(items))
            }
            b'd' => {
                self.take(1)?;
                let mut pages = Vec::new();
                while *self.left.first()? != b'e' {
                    pages.push((self.text()?, self.item(depth)?));
                }
                self.take(1)?;
                Some(Item::Book(pages))
            }
            b'0'..=b'9' => self.text().map(Item::Text),
            _ => None,
        }
    }
}

fn put_text(out: &mut Vec<u8>, text: &[u8]) {
    out.extend_from_slice(text.len().to_string().as_bytes());
    out.push(b':');
    out.extend_from_slice(text);
}

fn question(name: &str, id: &Key, more: &[(&[u8], &[u8])], tag: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(160);
    out.extend_from_slice(b"d1:ad2:id");
    put_text(&mut out, id);
    for (key, value) in more {
        put_text(&mut out, key);
        out.extend_from_slice(value);
    }
    out.extend_from_slice(b"e1:q");
    put_text(&mut out, name.as_bytes());
    out.extend_from_slice(b"2:roi1e1:t");
    put_text(&mut out, tag);
    out.extend_from_slice(b"1:y1:qe");
    out
}

fn as_text(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 4);
    put_text(&mut out, value);
    out
}

pub fn read_address(bytes: &[u8]) -> Option<SocketAddr> {
    let (ip, port) = bytes.split_at_checked(bytes.len().checked_sub(2)?)?;
    let ip: IpAddr = match ip.len() {
        4 => Ipv4Addr::from(<[u8; 4]>::try_from(ip).ok()?).into(),
        16 => Ipv6Addr::from(<[u8; 16]>::try_from(ip).ok()?).into(),
        _ => return None,
    };
    Some(SocketAddr::new(ip, u16::from_be_bytes([port[0], port[1]])))
}

pub fn write_address(addr: SocketAddr) -> Vec<u8> {
    let mut out = match addr.ip() {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    };
    out.extend(addr.port().to_be_bytes());
    out
}

pub fn is_public(addr: SocketAddr) -> bool {
    let outside = match addr.ip() {
        IpAddr::V4(ip) => {
            let [a, b, ..] = ip.octets();
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.is_broadcast()
                || a == 0
                || a >= 240
                || a == 100 && (64..128).contains(&b))
        }
        IpAddr::V6(ip) => ip.segments()[0] & 0xe000 == 0x2000,
    };
    outside && addr.port() != 0
}

const INVITATION: &str = "hush:";
const REPLY: &str = "hush-reply:";
const VERSION: u8 = 1;
const MOST_ADDRESSES: usize = 5;
const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const DRAWERS_V4: usize = 3;
const DRAWERS_V6: usize = 2;
const SEARCH_LIMIT: Duration = Duration::from_secs(10);
const SETTLE_LIMIT: Duration = Duration::from_millis(700);
const MOST_TESTS: u8 = 4;
const TEST_AGAIN: Duration = Duration::from_millis(700);
const VIEWS_IN_DOUBT: usize = 5;
const DOUBT_LIMIT: Duration = Duration::from_millis(1_500);
const STRICT_MARKS: std::ops::RangeInclusive<u16> = 1_025..=1_280;
const NEW_MARK_AFTER: Duration = Duration::from_secs(8);
const STRICT_AFTER: Duration = Duration::from_millis(700);
const MOST_TRIES: u32 = 3_000;
const TRIES_AT_ONCE: u32 = 8;
const TRIED_TOGETHER: usize = 4;
const TRY_EVERY: Duration = Duration::from_millis(2);
const FAN_EVERY: Duration = Duration::from_secs(5);
const FAN_SLOWER: Duration = Duration::from_secs(15);
const FAN_GAP: Duration = Duration::from_millis(40);
const MOST_GREETED: usize = 256;
const MOST_ALONE: usize = 64;
const MOST_HOSTS_ALONE: usize = 3;
const MOST_KNOWN_EACH: usize = 256;
const MOST_SPENT: usize = 2;
const DOUBTED_WAY_WAITS: Duration = Duration::from_secs(2);
const SPENT_FOR: Duration = Duration::from_secs(300);
const SILENT_FOR: Duration = Duration::from_secs(10);
const MOST_ENTRIES: usize = 48;
const MOST_FROM_ONE_ADDRESS: usize = 40;
const GREETINGS_EACH: u8 = 2;
const TELL_EVERY: Duration = Duration::from_secs(20);
const ASK_FOR_HOST: Duration = Duration::from_secs(1);
const MOST_DOORS: usize = 6;
const UNKNOWN_FOR: Duration = Duration::from_millis(400);
const DOUBTED_FOR: Duration = Duration::from_millis(1_500);
const ANSWER_WAIT: Duration = Duration::from_secs(2);
const GREET_FOR: Duration = Duration::from_secs(15);
const TRIED_AT_ONCE: usize = 8;
const ANSWER_LIMIT: Duration = Duration::from_millis(1_500);
const HURRY_EVERY: Duration = Duration::from_millis(300);
const LOOK_EVERY: Duration = Duration::from_millis(500);
const LOOK_EVERY_LATER: Duration = Duration::from_millis(2_000);
const LEAVE_EVERY: Duration = Duration::from_millis(1_000);
const KNOCKS_MS: [u64; 6] = [0, 60, 150, 300, 600, 1_000];
const KNOCK_FOR: Duration = Duration::from_secs(330);
const NOTE_LEN: usize = 7;
const KNOCK_LEN: usize = 12 + NOTE_LEN + 16;

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).expect("os csprng failure");
    bytes
}

fn to_text(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 4 / 3 + 2);
    for part in bytes.chunks(3) {
        let word = part
            .iter()
            .fold(0u32, |word, &byte| word << 8 | u32::from(byte))
            << (8 * (3 - part.len()));
        for i in 0..=part.len() {
            out.push(char::from(LETTERS[(word >> (18 - 6 * i) & 63) as usize]));
        }
    }
    out
}

fn from_text(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    for part in text.as_bytes().chunks(4) {
        let mut word = 0u32;
        for i in 0..4 {
            let value = match part.get(i) {
                Some(letter) => LETTERS.iter().position(|known| known == letter)?,
                None => 0,
            };
            word = word << 6 | value as u32;
        }
        out.extend(&word.to_be_bytes()[1..part.len().max(1)]);
    }
    Some(out)
}

fn after<T>(text: &str, marks: &[&str], read: impl Fn(&str) -> Option<T>) -> Option<T> {
    marks.iter().find_map(|mark| {
        text.match_indices(mark).find_map(|(at, _)| {
            let rest = &text[at + mark.len()..];
            let end = rest
                .bytes()
                .position(|byte| !LETTERS.contains(&byte))
                .unwrap_or(rest.len());
            read(&rest[..end])
        })
    })
}

fn put_addresses(out: &mut Vec<u8>, addresses: &[SocketAddr]) {
    let addresses = &addresses[..addresses.len().min(MOST_ADDRESSES)];
    out.push(addresses.len() as u8);
    for &addr in addresses {
        let bytes = write_address(addr);
        out.push(bytes.len() as u8);
        out.extend(bytes);
    }
}

fn take_addresses(bytes: &mut &[u8]) -> Option<Vec<SocketAddr>> {
    let (&count, mut left) = bytes.split_first()?;
    let mut out = Vec::new();
    for _ in 0..usize::from(count).min(MOST_ADDRESSES) {
        let (&len, rest) = left.split_first()?;
        let (address, rest) = rest.split_at_checked(usize::from(len))?;
        out.push(read_address(address).filter(|&addr| is_welcome(addr))?);
        left = rest;
    }
    *bytes = left;
    Some(out)
}

fn is_welcome(addr: SocketAddr) -> bool {
    is_public(addr) && addr.port() >= 1_024
}

struct Note {
    is_answer: bool,
    meant_for: [u8; 4],
    label: u16,
}

fn short_ip(ip: IpAddr) -> [u8; 4] {
    match ip {
        IpAddr::V4(ip) => ip.octets(),
        IpAddr::V6(ip) => {
            let ip = ip.octets();
            std::array::from_fn(|i| ip[i] ^ ip[i + 4] ^ ip[i + 8] ^ ip[i + 12])
        }
    }
}

#[derive(Clone)]
pub struct Invitation {
    secret: [u8; 32],
    pub ends_at: u32,
    pub host: Vec<SocketAddr>,
    pub drawers: Vec<SocketAddr>,
}

impl Invitation {
    pub fn new(ends_at: u32) -> Self {
        Self {
            secret: random(),
            ends_at,
            host: Vec::new(),
            drawers: Vec::new(),
        }
    }

    pub fn pack(&self) -> Vec<u8> {
        let mut out = vec![VERSION];
        out.extend(self.secret);
        out.extend(self.ends_at.to_be_bytes());
        put_addresses(&mut out, &self.host);
        put_addresses(&mut out, &self.drawers);
        out
    }

    pub fn unpack(bytes: &[u8]) -> Option<Self> {
        let (head, mut left) = bytes.split_first_chunk::<37>()?;
        if head[0] != VERSION {
            return None;
        }
        Some(Self {
            secret: head[1..33].try_into().ok()?,
            ends_at: u32::from_be_bytes(head[33..].try_into().ok()?),
            host: take_addresses(&mut left)?,
            drawers: take_addresses(&mut left)?,
        })
    }

    pub fn write(&self) -> String {
        format!("{INVITATION}{}", to_text(&self.pack()))
    }

    pub fn read(text: &str) -> Option<Self> {
        after(text, &[INVITATION, "/hush/join/#"], |text| {
            Self::unpack(&from_text(text)?)
        })
    }

    fn derive<const N: usize>(&self, use_of: &str) -> [u8; N] {
        let mut out = [0u8; N];
        hkdf::Hkdf::<sha2::Sha384>::new(Some(b"hush-far-call-1"), &self.secret)
            .expand(use_of.as_bytes(), &mut out)
            .expect("short output");
        out
    }

    pub fn slot_id(&self) -> [u8; 8] {
        self.derive("slot")
    }

    pub fn join_secret(&self) -> [u8; 32] {
        self.derive("join")
    }

    fn seal(&self, use_of: &str, plain: &[u8]) -> Vec<u8> {
        let nonce: [u8; 12] = random();
        let sealed = ChaCha20Poly1305::new(&self.derive::<32>(use_of).into())
            .encrypt(&nonce.into(), plain)
            .expect("short message");
        [&nonce[..], &sealed].concat()
    }

    fn open(&self, use_of: &str, sealed: &[u8]) -> Option<Vec<u8>> {
        let (nonce, sealed) = sealed.split_first_chunk::<12>()?;
        ChaCha20Poly1305::new(&self.derive::<32>(use_of).into())
            .decrypt(&(*nonce).into(), sealed)
            .ok()
    }

    fn knock(&self, use_of: &str, is_answer: bool, label: u16, to: SocketAddr) -> Vec<u8> {
        let [a, b, c, d] = short_ip(to.ip());
        let [high, low] = label.to_be_bytes();
        self.seal(use_of, &[u8::from(is_answer), a, b, c, d, high, low])
    }

    fn read_knock(&self, use_of: &str, packet: &[u8]) -> Option<Note> {
        let note: [u8; NOTE_LEN] = self.open(use_of, packet)?.try_into().ok()?;
        let [is_answer, a, b, c, d, high, low] = note;
        Some(Note {
            is_answer: is_answer == 1,
            meant_for: [a, b, c, d],
            label: u16::from_be_bytes([high, low]),
        })
    }

    pub fn write_reply(&self, guest: &[SocketAddr]) -> String {
        let mut plain = Vec::new();
        put_addresses(&mut plain, guest);
        format!("{REPLY}{}", to_text(&self.seal("reply", &plain)))
    }

    fn read_reply(&self, text: &str) -> Option<Vec<SocketAddr>> {
        after(text, &[REPLY], |text| {
            let plain = self.open("reply", &from_text(text)?)?;
            take_addresses(&mut plain.as_slice())
        })
    }
}

fn is_mark(addr: SocketAddr) -> bool {
    addr.is_ipv4() && STRICT_MARKS.contains(&addr.port())
}

fn strict_mark() -> u16 {
    let [byte] = random::<1>();
    STRICT_MARKS.start() + u16::from(byte)
}

struct Knocks {
    addr: SocketAddr,
    began: Instant,
    lasts: Duration,
    sent: usize,
    tried: u32,
    first_try: u16,
    fanned: u32,
    answered: bool,
    named_by: u32,
    is_sure: bool,
}

impl Knocks {
    fn new(addr: SocketAddr, now: Instant, lasts: Duration) -> Self {
        Self {
            addr,
            began: now,
            lasts,
            sent: 0,
            tried: 0,
            first_try: u16::from_be_bytes(random()),
            fanned: 0,
            answered: false,
            named_by: 0,
            is_sure: true,
        }
    }

    fn is_worth_it(&self, spent: &mut Vec<(u32, Instant)>, now: Instant) -> bool {
        if self.is_sure {
            return true;
        }
        spent.retain(|(_, at)| now.duration_since(*at) < SPENT_FOR);
        let by_them = spent.iter().filter(|(by, _)| *by == self.named_by).count();
        let may = by_them < MOST_SPENT && now.duration_since(self.began) >= DOUBTED_WAY_WAITS;
        if may {
            spent.push((self.named_by, now));
        }
        may
    }

    fn is_over(&self, now: Instant) -> bool {
        self.answered || now.duration_since(self.began) >= self.lasts
    }

    fn due(&mut self, now: Instant) -> bool {
        let wait = match (KNOCKS_MS.get(self.sent), self.sent) {
            (Some(&wait), _) => wait,
            (None, sent @ ..50) => 1_000 + (sent - KNOCKS_MS.len() + 1) as u64 * 700,
            (None, sent) => 32_500 + (sent - 50) as u64 * 5_000,
        };
        let since = now.duration_since(self.began);
        let due = !self.is_over(now) && since >= Duration::from_millis(wait);
        self.sent += usize::from(due);
        due
    }

    fn fan_due(&self, from: Duration, now: Instant) -> bool {
        self.addr.is_ipv4()
            && !is_mark(self.addr)
            && !self.is_over(now)
            && now.duration_since(self.began)
                >= from + FAN_EVERY * self.fanned + FAN_SLOWER * self.fanned.saturating_sub(2)
    }

    fn next_ports(&mut self, near: &[u16], from: Duration, now: Instant) -> Vec<u16> {
        let Some(since) = now.duration_since(self.began).checked_sub(from) else {
            return Vec::new();
        };
        let due = since.as_micros() / TRY_EVERY.as_micros() + 1;
        let due = (due as u32).min(MOST_TRIES).saturating_sub(self.tried);
        (0..due.min(TRIES_AT_ONCE))
            .map(|_| {
                let i = self.tried;
                self.tried += 1;
                if i % 4 == 3 && !near.is_empty() {
                    let (i, count) = (i / 4, near.len() as u32);
                    let away = (i / count / 2 + 1) as u16;
                    let near = near[(i % count) as usize];
                    let port = if i / count % 2 == 0 {
                        near.wrapping_add(away)
                    } else {
                        near.wrapping_sub(away)
                    };
                    port.max(1_024)
                } else {
                    1_024 + ((u32::from(self.first_try) + i * 40_505) % 64_512) as u16
                }
            })
            .collect()
    }
}

struct Known {
    named_by: u32,
    times: u8,
    since: Instant,
}

struct Naming {
    by: u32,
    needed: u32,
    most_alone: usize,
    lasts: Duration,
}

#[derive(Default)]
struct Circle {
    ways: Vec<Knocks>,
    known: HashMap<SocketAddr, Known>,
    spent: Vec<(u32, Instant)>,
    fanned_at: Option<Instant>,
    is_strict: bool,
    unknown_after: Option<Duration>,
}

impl Circle {
    fn expect(&mut self, addr: SocketAddr, lasts: Duration, now: Instant) {
        self.ways.retain(|way| way.addr != addr);
        self.ways.push(Knocks::new(addr, now, lasts));
    }

    fn name(&mut self, addr: SocketAddr, naming: &Naming, now: Instant) {
        self.ways
            .retain(|way| now.duration_since(way.began) < way.lasts * 2);
        let by = naming.by;
        if !self.known.contains_key(&addr) {
            let alone = self.known.iter().filter(|(_, known)| known.named_by == by);
            if alone.clone().count() >= MOST_KNOWN_EACH {
                let oldest = alone.min_by_key(|(_, known)| known.since);
                let oldest = oldest.map(|(addr, _)| *addr);
                oldest.and_then(|oldest| self.known.remove(&oldest));
            }
        }
        let known = self.known.entry(addr).or_insert(Known {
            named_by: 0,
            times: 0,
            since: now,
        });
        known.named_by |= by;
        let is_sure = known.named_by.count_ones() >= naming.needed;
        if let Some(way) = self.ways.iter_mut().find(|way| way.addr == addr) {
            way.is_sure |= is_sure;
            return;
        }
        let rivals: Vec<&Knocks> = self
            .ways
            .iter()
            .filter(|way| way.is_sure == is_sure && !way.is_over(now))
            .filter(|way| is_sure || way.named_by == by)
            .collect();
        let same_ip = |way: &&&Knocks| way.addr.ip() == addr.ip() && !is_mark(way.addr);
        let from_there = rivals.iter().filter(same_ip).count();
        if known.times >= GREETINGS_EACH
            || self.ways.len() >= MOST_GREETED
            || !is_sure && rivals.len() >= naming.most_alone
            || !is_mark(addr) && from_there >= MOST_FROM_ONE_ADDRESS
        {
            return;
        }
        known.times += 1;
        self.ways.push(Knocks {
            named_by: by,
            is_sure,
            ..Knocks::new(addr, now, naming.lasts)
        });
    }

    fn due(&mut self, now: Instant) -> Vec<SocketAddr> {
        let known: Vec<SocketAddr> = self.ways.iter().map(|way| way.addr).collect();
        let mut out = Vec::new();
        let mut trying = 0;
        for sure in [true, false] {
            for way in self.ways.iter_mut().filter(|way| way.is_sure == sure) {
                if way.due(now) {
                    out.push(way.addr);
                }
                let from = match self.unknown_after {
                    _ if is_mark(way.addr) => Duration::ZERO,
                    Some(after) if way.addr.is_ipv4() => after,
                    _ => continue,
                };
                if self.is_strict
                    || trying >= TRIED_TOGETHER
                    || way.is_over(now)
                    || way.tried >= MOST_TRIES
                    || way.tried == 0 && !way.is_worth_it(&mut self.spent, now)
                {
                    continue;
                }
                let ip = way.addr.ip();
                let near: Vec<u16> = known
                    .iter()
                    .filter(|&&addr| addr.ip() == ip && !is_mark(addr))
                    .map(SocketAddr::port)
                    .collect();
                let ports = way.next_ports(&near, from, now);
                trying += usize::from(way.tried > 0);
                out.extend(ports.into_iter().map(|port| SocketAddr::new(ip, port)));
            }
        }
        out
    }

    fn fan(&mut self, now: Instant) -> Option<SocketAddr> {
        let from = match self.unknown_after {
            _ if self.is_strict => Duration::ZERO,
            after => after?,
        };
        let soon = |at: Instant| now.duration_since(at) < FAN_GAP;
        if self.fanned_at.is_some_and(soon) {
            return None;
        }
        for sure in [true, false] {
            for way in self.ways.iter_mut().filter(|way| way.is_sure == sure) {
                if way.fan_due(from, now)
                    && (way.fanned > 0 || way.is_worth_it(&mut self.spent, now))
                {
                    way.fanned += 1;
                    self.fanned_at = Some(now);
                    return Some(way.addr);
                }
            }
        }
        None
    }

    fn answered(&mut self, src: SocketAddr, mark: u16) {
        let marked = SocketAddr::new(src.ip(), mark);
        for way in &mut self.ways {
            way.answered |= way.addr == src || mark != 0 && way.addr == marked;
        }
        for addr in [src, marked] {
            if let Some(known) = self.known.get_mut(&addr) {
                known.times = GREETINGS_EACH;
            }
        }
    }
}

pub struct Introductions {
    letter: Invitation,
    own_id: u16,
    people: Vec<(u16, SocketAddr)>,
    began: Instant,
    circle: Circle,
}

impl Introductions {
    pub fn new_secret() -> [u8; 32] {
        random()
    }

    pub fn new(
        secret: [u8; 32],
        own_id: u16,
        people: Vec<(u16, SocketAddr)>,
        is_strict: bool,
        now: Instant,
    ) -> Self {
        let mut circle = Circle {
            is_strict,
            unknown_after: Some(STRICT_AFTER),
            ..Circle::default()
        };
        for &(_, addr) in &people {
            circle.expect(addr, GREET_FOR, now);
        }
        let letter = Invitation {
            secret,
            ..Invitation::new(0)
        };
        Self {
            letter,
            own_id,
            people,
            began: now,
            circle,
        }
    }

    fn knock(&self, is_answer: bool, to: SocketAddr) -> Vec<u8> {
        self.letter.knock("introduced", is_answer, self.own_id, to)
    }

    pub fn speak(&mut self, now: Instant, send: Send) {
        for addr in self.circle.due(now) {
            send(&self.knock(false, addr), addr);
        }
    }

    pub fn fan(&mut self, now: Instant) -> Option<(Vec<u8>, SocketAddr)> {
        let addr = self.circle.fan(now)?;
        Some((self.knock(false, addr), addr))
    }

    pub fn hear(&mut self, packet: &[u8], src: SocketAddr, send: Send) -> Option<u16> {
        if !is_knock(packet) {
            return None;
        }
        let note = self.letter.read_knock("introduced", packet)?;
        let (id, addr) = *self.people.iter().find(|(id, _)| *id == note.label)?;
        if !note.is_answer {
            send(&self.knock(true, src), src);
        }
        self.circle.answered(addr, 0);
        Some(id)
    }

    pub fn is_over(&self, now: Instant) -> bool {
        now.duration_since(self.began) >= GREET_FOR
    }
}

#[derive(Default)]
struct Listeners {
    all: Vec<(SocketAddr, Instant)>,
}

impl Listeners {
    fn expect(&mut self, addr: SocketAddr, now: Instant) {
        if self.all.len() < 32 && self.all.iter().all(|(known, _)| *known != addr) {
            self.all.push((addr, now));
        }
    }

    fn heard(&mut self, addr: SocketAddr, now: Instant) -> Option<Naming> {
        let by = self.all.iter().position(|(known, _)| *known == addr)?;
        self.all[by].1 = now;
        let family = Family::of(addr);
        let speaks = |(other, at): &&(SocketAddr, Instant)| {
            Family::of(*other) == family && now.duration_since(*at) < SILENT_FOR
        };
        Some(Naming {
            by: 1 << by,
            needed: self.all.iter().filter(speaks).count().clamp(1, 2) as u32,
            most_alone: MOST_ALONE,
            lasts: GREET_FOR,
        })
    }
}

struct Machine {
    addr: SocketAddr,
    asked_at: Instant,
    tries: u8,
    is_good: bool,
    sees: Option<SocketAddr>,
}

impl Machine {
    fn new(addr: SocketAddr, now: Instant) -> Self {
        Self {
            addr,
            asked_at: now,
            tries: 0,
            is_good: false,
            sees: None,
        }
    }

    fn hear(&mut self, answer: &Answer, strangers: &mut Strangers, now: Instant, send: Send) {
        if self.is_good {
            return;
        }
        let one_ip = |list: &[SocketAddr]| list.iter().all(|addr| addr.ip() == list[0].ip());
        match answer.listed.as_slice() {
            [] if !answer.token.is_empty() && self.tries < MOST_TESTS => {
                if self.tries == 0 {
                    self.asked_at = now;
                }
                self.tries += 1;
                let place = strangers.test_place;
                strangers.tested.insert(self.addr);
                strangers.leave_address(&place, self.addr, &answer.token, None, send);
                strangers.look(&place, self.addr, now, send);
            }
            list if strangers.tested.contains(&self.addr) && list.len() <= 3 && one_ip(list) => {
                self.is_good = !list.is_empty();
                self.sees = list.first().copied().or(self.sees);
            }
            _ => {}
        }
    }

    fn agrees(&self, most: Option<&Agreed>) -> bool {
        match (self.sees, most) {
            (Some(sees), Some(most)) if !most.is_strict() => sees == most.addr,
            (Some(sees), Some(most)) if most.same_ip >= 2 => sees.ip() == most.addr.ip(),
            _ => true,
        }
    }
}

struct Agreed {
    addr: SocketAddr,
    seen: usize,
    exactly: usize,
    same_ip: usize,
}

impl Agreed {
    fn is_strict(&self) -> bool {
        self.seen >= 2 && self.exactly * 2 <= self.seen
    }
}

fn agreed(machines: &[Machine], family: Family) -> Option<Agreed> {
    let seen: Vec<SocketAddr> = machines
        .iter()
        .filter_map(|machine| machine.sees)
        .filter(|&addr| Family::of(addr) == family)
        .collect();
    seen.iter()
        .rev()
        .map(|&addr| Agreed {
            addr,
            seen: seen.len(),
            exactly: seen.iter().filter(|&&other| other == addr).count(),
            same_ip: seen.iter().filter(|other| other.ip() == addr.ip()).count(),
        })
        .max_by_key(|agreed| (agreed.exactly, agreed.same_ip))
}

fn is_router_strict(machines: &[Machine]) -> bool {
    agreed(machines, Family::V4).is_some_and(|most| most.is_strict())
}

fn distinct(addresses: impl Iterator<Item = SocketAddr>) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for addr in addresses {
        if is_welcome(addr) && !out.contains(&addr) && out.len() < MOST_ADDRESSES {
            out.push(addr);
        }
    }
    out
}

struct Question {
    tag: [u8; 4],
    addr: SocketAddr,
    place: Key,
    at: Instant,
}

struct Strangers {
    id: Key,
    test_place: Key,
    own_port: u16,
    questions: Vec<Question>,
    tested: HashSet<SocketAddr>,
}

struct Answer {
    src: SocketAddr,
    place: Key,
    token: Vec<u8>,
    sees: Option<SocketAddr>,
    listed: Vec<SocketAddr>,
    nodes: Vec<SocketAddr>,
}

type Send<'a> = &'a mut dyn FnMut(&[u8], SocketAddr);

impl Strangers {
    fn new(own_port: u16) -> Self {
        Self {
            id: random(),
            test_place: random(),
            own_port,
            questions: Vec::new(),
            tested: HashSet::new(),
        }
    }

    fn look(&mut self, place: &Key, addr: SocketAddr, now: Instant, send: Send) {
        let tag = random();
        let text = as_text(place);
        let fields: [(&[u8], &[u8]); 1] = [(b"info_hash", &text)];
        send(&question("get_peers", &self.id, &fields, &tag), addr);
        self.questions
            .retain(|asked| now.duration_since(asked.at) < ANSWER_LIMIT * 3);
        let place = *place;
        self.questions.push(Question {
            tag,
            addr,
            place,
            at: now,
        });
    }

    fn leave_address(
        &self,
        place: &Key,
        addr: SocketAddr,
        token: &[u8],
        port: Option<u16>,
        send: Send,
    ) {
        let (place, token) = (as_text(place), as_text(token));
        let number = format!("i{}e", port.unwrap_or(self.own_port));
        let fields: [(&[u8], &[u8]); 4] = [
            (
                b"implied_port",
                if port.is_some() { b"i0e" } else { b"i1e" },
            ),
            (b"info_hash", &place),
            (b"port", number.as_bytes()),
            (b"token", &token),
        ];
        let tag: [u8; 4] = random();
        send(&question("announce_peer", &self.id, &fields, &tag), addr);
    }

    fn hear(&mut self, packet: &[u8], src: SocketAddr) -> Option<Answer> {
        let book = Reader::whole(packet)?;
        let tag = book.text(b"t")?;
        let at = self
            .questions
            .iter()
            .position(|asked| asked.addr == src && asked.tag == tag)?;
        let place = self.questions.swap_remove(at).place;
        let answer = book.get(b"r")?;
        let family = Family::of(src);
        let listed = match answer.get(b"values") {
            Some(Item::List(values)) => values
                .iter()
                .filter_map(|value| match value {
                    Item::Text(value) if value.len() == family.address_len() => read_address(value),
                    _ => None,
                })
                .filter(|&addr| is_welcome(addr))
                .take(128)
                .collect(),
            _ => Vec::new(),
        };
        let nodes = answer
            .text(family.nodes_name())
            .unwrap_or_default()
            .chunks_exact(KEY_LEN + family.address_len())
            .filter_map(|node| read_address(&node[KEY_LEN..]))
            .filter(|&addr| is_welcome(addr))
            .collect();
        Some(Answer {
            src,
            place,
            token: answer.text(b"token").unwrap_or_default().to_vec(),
            sees: book
                .text(b"ip")
                .and_then(read_address)
                .filter(|&addr| Family::of(addr) == family && is_welcome(addr)),
            listed,
            nodes,
        })
    }
}

pub fn is_from_strangers(packet: &[u8]) -> bool {
    packet.starts_with(b"d") && Reader::whole(packet).is_some_and(|book| book.get(b"y").is_some())
}

pub fn is_knock(packet: &[u8]) -> bool {
    packet.len() == KNOCK_LEN
}

pub fn minutes_now() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| (since.as_secs() / 60) as u32)
}

pub struct FarHost {
    invitation: Invitation,
    place: Key,
    host_place: Key,
    mark: u16,
    given: Vec<SocketAddr>,
    strangers: Strangers,
    entries: Vec<SocketAddr>,
    entries_asked: Option<Instant>,
    machines: Vec<Machine>,
    listeners: Listeners,
    looked_at: Option<Instant>,
    hurried_at: Option<Instant>,
    look_next: usize,
    first_good_at: Option<Instant>,
    ready_at: Option<Instant>,
    is_whole: bool,
    circle: Circle,
    has_moved: bool,
    told_at: Option<Instant>,
}

impl FarHost {
    pub fn new(invitation: Invitation, entries: Vec<SocketAddr>, own_port: u16) -> Self {
        Self {
            place: invitation.derive("place"),
            host_place: invitation.derive("host place"),
            mark: strict_mark(),
            given: Vec::new(),
            has_moved: false,
            told_at: None,
            invitation,
            strangers: Strangers::new(own_port),
            entries,
            entries_asked: None,
            machines: Vec::new(),
            listeners: Listeners::default(),
            looked_at: None,
            hurried_at: None,
            look_next: 0,
            first_good_at: None,
            ready_at: None,
            is_whole: false,
            circle: Circle::default(),
        }
    }

    pub fn take_over(
        mut invitation: Invitation,
        own_port: u16,
        is_strict: bool,
        now: Instant,
    ) -> Self {
        invitation.host.clear();
        let mut host = Self::new(invitation, Vec::new(), own_port);
        host.ready_at = Some(now);
        host.is_whole = true;
        host.circle.is_strict = is_strict;
        host.has_moved = true;
        host
    }

    pub fn invitation(&self) -> &Invitation {
        &self.invitation
    }

    pub fn outside_v4(&self) -> Option<IpAddr> {
        let own = self.invitation.host.iter().find(|own| own.is_ipv4())?;
        Some(own.ip())
    }

    pub fn is_valid(&self) -> bool {
        minutes_now() < self.invitation.ends_at
    }

    pub fn add_own_address(&mut self, addr: SocketAddr) {
        if !self.given.contains(&addr) {
            self.given.push(addr);
            self.list_own_addresses();
        }
    }

    fn list_own_addresses(&mut self) {
        let [v6, v4] =
            [Family::V6, Family::V4].map(|family| Some(agreed(&self.machines, family)?.addr));
        let mark = v4
            .filter(|_| self.circle.is_strict)
            .map(|own| SocketAddr::new(own.ip(), self.mark));
        let given = self.given.iter().copied();
        self.invitation.host = distinct(given.chain(v6).chain(v4).chain(mark));
    }

    pub fn add_entries(&mut self, entries: impl Iterator<Item = SocketAddr>) {
        for entry in entries {
            if self.entries.len() < MOST_ENTRIES && !self.entries.contains(&entry) {
                self.entries.push(entry);
                self.entries_asked = None;
            }
        }
    }

    pub fn is_ready(&self) -> bool {
        self.ready_at.is_some()
    }

    pub fn router_is_strict(&self) -> bool {
        self.circle.is_strict
    }

    pub fn known_machines(&self) -> Vec<SocketAddr> {
        self.machines
            .iter()
            .filter(|machine| machine.tries > 0)
            .map(|machine| machine.addr)
            .collect()
    }

    pub fn take_reply(&mut self, text: &str, now: Instant) -> bool {
        let guests = self.invitation.read_reply(text).unwrap_or_default();
        for &addr in &guests {
            self.circle.expect(addr, GREET_FOR, now);
        }
        !guests.is_empty()
    }

    fn knock(&self, is_answer: bool, to: SocketAddr) -> Vec<u8> {
        self.invitation.knock("host knocks", is_answer, 0, to)
    }

    pub fn speak(&mut self, now: Instant, send: Send) {
        for addr in self.circle.due(now) {
            send(&self.knock(false, addr), addr);
        }
        if self.is_searching(now) {
            self.settle(now);
            self.find_drawers(now, send);
        }
        let Some(ready_at) = self.ready_at else {
            return;
        };
        let drawers = self.invitation.drawers.clone();
        for &drawer in &drawers {
            self.listeners.expect(drawer, now);
        }
        let long = now.duration_since(ready_at) > Duration::from_secs(600);
        let every = if long { LOOK_EVERY_LATER } else { LOOK_EVERY };
        let due = |at: Instant| now.duration_since(at) >= every / drawers.len() as u32;
        if !drawers.is_empty() && self.looked_at.is_none_or(due) {
            self.looked_at = Some(now);
            self.look_next = (self.look_next + 1) % drawers.len();
            self.strangers
                .look(&self.place, drawers[self.look_next], now, send);
        }
        let told = |at: Instant| now.duration_since(at) < TELL_EVERY;
        if self.has_moved && !self.told_at.is_some_and(told) {
            self.told_at = Some(now);
            for &drawer in &drawers {
                self.strangers.look(&self.host_place, drawer, now, send);
            }
        }
    }

    fn note_own_address(&mut self, sees: SocketAddr) {
        let is_strict = self.circle.is_strict;
        let known =
            |own: &SocketAddr| own.ip() == sees.ip() && (own.port() == sees.port() || is_strict);
        self.has_moved |= sees.is_ipv4() && !self.invitation.host.iter().any(known);
    }

    pub fn fan(&mut self, now: Instant) -> Option<(Vec<u8>, SocketAddr)> {
        let addr = self.circle.fan(now)?;
        Some((self.knock(false, addr), addr))
    }

    fn is_searching(&self, now: Instant) -> bool {
        let long = |at: Instant| now.duration_since(at) >= SEARCH_LIMIT;
        !self.is_whole && !self.ready_at.is_some_and(long)
    }

    fn busy(&self, family: Family) -> usize {
        self.machines
            .iter()
            .filter(|m| Family::of(m.addr) == family && !m.is_good)
            .count()
    }

    fn good(&self, family: Family) -> Vec<SocketAddr> {
        let most = agreed(&self.machines, family);
        self.machines
            .iter()
            .filter(|m| Family::of(m.addr) == family && m.is_good)
            .filter(|m| m.agrees(most.as_ref()))
            .map(|m| m.addr)
            .collect()
    }

    fn find_drawers(&mut self, now: Instant, send: Send) {
        self.machines.retain(|machine| {
            machine.is_good || now.duration_since(machine.asked_at) < ANSWER_LIMIT
        });
        let again = self
            .entries_asked
            .is_none_or(|at| now.duration_since(at) > Duration::from_secs(2));
        if !again {
            return;
        }
        self.entries_asked = Some(now);
        for family in [Family::V4, Family::V6] {
            if self.good(family).len() + self.busy(family) >= 3 {
                continue;
            }
            for &entry in self
                .entries
                .iter()
                .filter(|&&entry| Family::of(entry) == family)
                .take(12)
            {
                let place = self.strangers.test_place;
                self.strangers.look(&place, entry, now, send);
            }
        }
    }

    pub fn hear(&mut self, packet: &[u8], src: SocketAddr, now: Instant, send: Send) -> bool {
        if is_knock(packet)
            && let Some(note) = self.invitation.read_knock("guest knocks", packet)
        {
            if note.is_answer {
                self.circle.answered(src, note.label);
            } else {
                send(&self.knock(true, src), src);
            }
            return true;
        }
        if !is_from_strangers(packet) {
            return false;
        }
        let Some(answer) = self.strangers.hear(packet, src) else {
            return true;
        };
        if let Some(sees) = answer.sees.filter(|_| self.ready_at.is_some()) {
            self.note_own_address(sees);
        }
        if answer.place == self.place {
            if let Some(naming) = self.listeners.heard(src, now) {
                let own = &self.invitation.host;
                let before = self.circle.known.len();
                for &addr in answer.listed.iter().filter(|addr| !own.contains(addr)) {
                    self.circle.name(addr, &naming, now);
                }
                let lately = |at: Instant| now.duration_since(at) < HURRY_EVERY;
                if self.circle.known.len() > before && !self.hurried_at.is_some_and(lately) {
                    self.hurried_at = Some(now);
                    self.looked_at = None;
                }
            }
        } else if answer.place == self.host_place {
            if !answer.token.is_empty() {
                let port = (self.circle.is_strict && src.is_ipv4()).then_some(self.mark);
                self.strangers
                    .leave_address(&self.host_place, src, &answer.token, port, send);
            }
        } else if self.is_searching(now) {
            self.try_machine(&answer, now, send);
            self.settle(now);
        }
        true
    }

    fn try_machine(&mut self, answer: &Answer, now: Instant, send: Send) {
        if let Some(machine) = self.machines.iter_mut().find(|m| m.addr == answer.src) {
            machine.hear(answer, &mut self.strangers, now, send);
        }
        let own = agreed(&self.machines, Family::of(answer.src)).map(|own| own.addr);
        let own = own.or(answer.sees).map(|own| own.ip());
        for &addr in answer.nodes.iter().filter(|addr| Some(addr.ip()) != own) {
            let is_new = self.machines.iter().all(|m| m.addr.ip() != addr.ip());
            if is_new && self.busy(Family::of(addr)) < TRIED_AT_ONCE {
                self.machines.push(Machine::new(addr, now));
                let place = self.strangers.test_place;
                self.strangers.look(&place, addr, now, send);
            }
        }
    }

    fn settle(&mut self, now: Instant) {
        let [v4, v6] = [Family::V4, Family::V6].map(|family| self.good(family));
        if v4.len() < 2 && v6.len() < 2 {
            return;
        }
        let wants = |family| {
            self.entries
                .iter()
                .any(|&entry| Family::of(entry) == family)
        };
        let whole = (v4.len() >= DRAWERS_V4 || !wants(Family::V4))
            && (v6.len() >= DRAWERS_V6 || !wants(Family::V6));
        let most = agreed(&self.machines, Family::V4);
        let is_strict = most.as_ref().is_some_and(Agreed::is_strict);
        let few = |most: &Agreed| {
            let is_mixed = most.exactly > 1 && most.exactly < most.seen;
            let no_common_ip = most.seen > 1 && most.same_ip * 2 <= most.seen;
            (is_mixed || no_common_ip) && most.seen < VIEWS_IN_DOUBT
                || is_strict && most.seen < DRAWERS_V4
        };
        let in_doubt = most.as_ref().is_some_and(few);
        let whole = whole && !in_doubt;
        let limit = if in_doubt { DOUBT_LIMIT } else { SETTLE_LIMIT };
        let first_good_at = *self.first_good_at.get_or_insert(now);
        if !whole && now.duration_since(first_good_at) < limit {
            return;
        }
        self.is_whole = whole;
        self.circle.is_strict = is_strict;
        self.ready_at.get_or_insert(now);
        let (v6, v4) = (v6.iter().take(DRAWERS_V6), v4.iter().take(DRAWERS_V4));
        self.invitation.drawers = v6.chain(v4).copied().collect();
        self.list_own_addresses();
    }
}

struct Drawer {
    addr: SocketAddr,
    token: Vec<u8>,
    looked_at: Option<Instant>,
    left_at: Option<Instant>,
    marked: bool,
}

struct Heard {
    addr: SocketAddr,
    meant_for: [u8; 4],
    at: Instant,
}

pub struct FarGuest {
    invitation: Invitation,
    place: Key,
    host_place: Key,
    strangers: Strangers,
    drawers: Vec<Drawer>,
    listeners: Listeners,
    machines: Vec<Machine>,
    circle: Circle,
    given: Vec<SocketAddr>,
    mark: u16,
    marked_at: Instant,
    ask_for_host_at: Instant,
    heard: Vec<Heard>,
}

impl FarGuest {
    pub fn new(invitation: Invitation, use_drawers: bool, own_port: u16, now: Instant) -> Self {
        let drawers = invitation.drawers.iter().filter(|_| use_drawers);
        let mut circle = Circle::default();
        for &addr in &invitation.host {
            circle.expect(addr, KNOCK_FOR, now);
        }
        let mut listeners = Listeners::default();
        for &addr in drawers.clone() {
            listeners.expect(addr, now);
        }
        Self {
            place: invitation.derive("place"),
            host_place: invitation.derive("host place"),
            strangers: Strangers::new(own_port),
            drawers: drawers
                .map(|&addr| Drawer {
                    addr,
                    token: Vec::new(),
                    looked_at: None,
                    left_at: None,
                    marked: false,
                })
                .collect(),
            listeners,
            machines: Vec::new(),
            circle,
            invitation,
            given: Vec::new(),
            mark: strict_mark(),
            marked_at: now,
            ask_for_host_at: now + ASK_FOR_HOST,
            heard: Vec::new(),
        }
    }

    pub fn invitation(&self) -> &Invitation {
        &self.invitation
    }

    pub fn add_own_address(&mut self, addr: SocketAddr) {
        if !self.given.contains(&addr) {
            self.given.push(addr);
        }
    }

    pub fn router_is_strict(&self) -> bool {
        self.circle.is_strict
    }

    pub fn reply(&self) -> Option<String> {
        let own = self.own_addresses();
        (!own.is_empty()).then(|| self.invitation.write_reply(&own))
    }

    pub fn shares_address_with_host(&self) -> bool {
        let host = &self.invitation.host;
        self.own_addresses()
            .iter()
            .any(|own| host.iter().any(|host| host.ip() == own.ip()))
    }

    pub fn own_addresses(&self) -> Vec<SocketAddr> {
        let [v6, v4] =
            [Family::V6, Family::V4].map(|family| Some(agreed(&self.machines, family)?.addr));
        let strict_v4 = v4.filter(|_| self.circle.is_strict);
        let mark = strict_v4.map(|own| SocketAddr::new(own.ip(), self.mark));
        let near = self.machines.iter().filter_map(|machine| machine.sees);
        let near = near.filter(|own| strict_v4.is_some_and(|v4| v4.ip() == own.ip()));
        let given = self.given.iter().copied();
        distinct(given.chain(v6).chain(v4).chain(mark).chain(near))
    }

    pub fn cannot_meet(&self) -> bool {
        let hosts = || self.circle.ways.iter().map(|way| way.addr);
        let v4 = || hosts().filter(SocketAddr::is_ipv4);
        let is_marked = |ip: IpAddr| v4().any(|host| is_mark(host) && host.ip() == ip);
        let has_v6 = |all: &[SocketAddr]| all.iter().any(SocketAddr::is_ipv6);
        self.heard.is_empty()
            && self.circle.is_strict
            && !self.circle.ways.is_empty()
            && v4().all(|host| is_marked(host.ip()))
            && !(has_v6(&self.own_addresses()) && has_v6(&self.invitation.host))
    }

    fn is_meant_for_us(&self, heard: &Heard) -> Option<bool> {
        let family = Family::of(heard.addr);
        let same =
            |own: &SocketAddr| Family::of(*own) == family && short_ip(own.ip()) == heard.meant_for;
        if self.given.iter().any(same) {
            return Some(true);
        }
        let most = agreed(&self.machines, family)?;
        let votes = self.machines.iter().filter_map(|machine| machine.sees);
        let votes = votes.filter(same).count();
        Some(votes > 0 && votes >= most.same_ip.min(2))
    }

    pub fn doors(&self, now: Instant) -> Vec<SocketAddr> {
        let is_open = |heard: &&Heard| {
            let wait = match self.is_meant_for_us(heard) {
                _ if self.drawers.is_empty() => Duration::ZERO,
                Some(true) => Duration::ZERO,
                None => UNKNOWN_FOR,
                Some(false) => DOUBTED_FOR,
            };
            now.duration_since(heard.at) >= wait
        };
        self.heard
            .iter()
            .filter(is_open)
            .map(|heard| heard.addr)
            .collect()
    }

    pub fn note_door(&mut self, addr: SocketAddr, meant_for: [u8; 4], now: Instant) {
        if let Some(heard) = self.heard.iter_mut().find(|heard| heard.addr == addr) {
            heard.meant_for = meant_for;
            return;
        }
        let new = Heard {
            addr,
            meant_for,
            at: now,
        };
        let same_ip = |heard: &&Heard| heard.addr.ip() == addr.ip();
        if self.heard.iter().filter(same_ip).count() >= 2 {
            return;
        }
        if self.heard.len() >= MOST_DOORS {
            let doubted = |heard: &Heard| self.is_meant_for_us(heard) == Some(false);
            match self.heard.iter().position(doubted) {
                Some(at) if !doubted(&new) => {
                    self.heard.swap_remove(at);
                }
                _ => return,
            }
        }
        self.heard.push(new);
    }

    fn awaits_answer(&self, now: Instant) -> bool {
        self.heard.iter().any(|heard| {
            now.duration_since(heard.at) < ANSWER_WAIT
                && (self.drawers.is_empty() || self.is_meant_for_us(heard) == Some(true))
        })
    }

    fn knock(&self, is_answer: bool, to: SocketAddr) -> Vec<u8> {
        let mark = u16::from(self.circle.is_strict) * self.mark;
        self.invitation.knock("guest knocks", is_answer, mark, to)
    }

    pub fn speak(&mut self, now: Instant, send: Send) {
        if self.awaits_answer(now) {
            return;
        }
        for addr in self.circle.due(now) {
            send(&self.knock(false, addr), addr);
        }
        let is_strict = self.circle.is_strict;
        if is_strict && now.duration_since(self.marked_at) >= NEW_MARK_AFTER {
            self.marked_at = now;
            self.mark = strict_mark();
            for drawer in &mut self.drawers {
                drawer.marked = false;
            }
        }
        let old = |at: Option<Instant>, limit: Duration| {
            at.is_none_or(|at| now.duration_since(at) >= limit)
        };
        let test_place = self.strangers.test_place;
        let ask_for_host = now >= self.ask_for_host_at;
        if ask_for_host {
            self.ask_for_host_at = now + ASK_FOR_HOST;
        }
        for drawer in &mut self.drawers {
            if ask_for_host {
                self.strangers
                    .look(&self.host_place, drawer.addr, now, send);
            }
            if self.machines.iter().all(|m| m.addr != drawer.addr) {
                self.machines.push(Machine::new(drawer.addr, now));
                self.strangers.look(&test_place, drawer.addr, now, send);
            }
            if drawer.token.is_empty() {
                if old(drawer.looked_at, Duration::from_millis(400)) {
                    drawer.looked_at = Some(now);
                    self.strangers.look(&self.place, drawer.addr, now, send);
                }
                continue;
            }
            let mark = is_strict && !drawer.marked && drawer.addr.is_ipv4();
            if mark || old(drawer.left_at, LEAVE_EVERY) {
                drawer.left_at = Some(now);
                drawer.marked |= mark;
                let port = (is_strict && drawer.addr.is_ipv4()).then_some(self.mark);
                self.strangers
                    .leave_address(&self.place, drawer.addr, &drawer.token, port, send);
            }
        }
        for machine in &mut self.machines {
            if !machine.is_good && now.duration_since(machine.asked_at) >= TEST_AGAIN {
                machine.asked_at = now;
                machine.tries = machine.tries.min(MOST_TESTS - 1);
                self.strangers.look(&test_place, machine.addr, now, send);
            }
        }
    }

    pub fn fan(&mut self, now: Instant) -> Option<(Vec<u8>, SocketAddr)> {
        if self.awaits_answer(now) {
            return None;
        }
        let addr = self.circle.fan(now)?;
        Some((self.knock(false, addr), addr))
    }

    pub fn hear(&mut self, packet: &[u8], src: SocketAddr, now: Instant, send: Send) -> bool {
        if is_knock(packet)
            && let Some(note) = self.invitation.read_knock("host knocks", packet)
        {
            self.note_door(src, note.meant_for, now);
            send(&self.knock(true, src), src);
            return true;
        }
        if !is_from_strangers(packet) {
            return false;
        }
        let Some(answer) = self.strangers.hear(packet, src) else {
            return true;
        };
        let naming = self.listeners.heard(src, now);
        if let Some(machine) = self.machines.iter_mut().find(|m| m.addr == src) {
            if answer.place == self.strangers.test_place {
                machine.hear(&answer, &mut self.strangers, now, send);
            }
            machine.sees = machine.sees.or(answer.sees);
        }
        if answer.place == self.host_place
            && let Some(naming) = naming
        {
            let naming = Naming {
                most_alone: MOST_HOSTS_ALONE,
                lasts: KNOCK_FOR,
                ..naming
            };
            let hosts = &self.invitation.host;
            for &addr in answer.listed.iter().filter(|addr| !hosts.contains(addr)) {
                self.circle.name(addr, &naming, now);
            }
        }
        if answer.place == self.place
            && !answer.token.is_empty()
            && let Some(drawer) = self.drawers.iter_mut().find(|d| d.addr == src)
        {
            drawer.token = answer.token;
        }
        let is_strict = is_router_strict(&self.machines);
        if is_strict && !self.circle.is_strict {
            self.marked_at = now;
        }
        self.circle.is_strict = is_strict;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::far_world::{Router, World};

    const STEP: Duration = Duration::from_millis(3);

    #[derive(Debug)]
    struct Call {
        ready: Duration,
        met: Vec<Duration>,
        sent: usize,
    }

    #[derive(Clone, Copy)]
    struct Setting {
        drawers: bool,
        v6: bool,
        liars: usize,
        limit: Duration,
    }

    const FAR: Setting = Setting {
        drawers: true,
        v6: false,
        liars: 0,
        limit: Duration::from_secs(12),
    };

    enum Person<'a> {
        Host(&'a mut FarHost),
        Guest(&'a mut FarGuest),
    }

    fn step(world: &mut World, home: usize, mut person: Person) {
        let now = world.now;
        let mut out = Vec::new();
        let mut send = |packet: &[u8], to: SocketAddr| out.push((packet.to_vec(), to));
        for (packet, src, inside) in world.receive(home) {
            let heard = match &mut person {
                Person::Host(host) => host.hear(&packet, src, now, &mut send),
                Person::Guest(guest) => guest.hear(&packet, src, now, &mut send),
            };
            if heard && is_knock(&packet) {
                world.keep(home, src, inside);
            }
        }
        let fan = match &mut person {
            Person::Host(host) => {
                host.speak(now, &mut send);
                host.fan(now)
            }
            Person::Guest(guest) => {
                guest.speak(now, &mut send);
                guest.fan(now)
            }
        };
        for (packet, dst) in out {
            world.send(home, &packet, dst);
        }
        if let Some((packet, dst)) = fan {
            world.fan(home, &packet, dst);
        }
    }

    fn call(
        world: &mut World,
        host: Router,
        guests: &[Router],
        how: Setting,
    ) -> Result<Call, bool> {
        let host_home = world.move_in(host, 20);
        let mut entries = if how.drawers {
            world.doors(4)
        } else {
            Vec::new()
        };
        if how.v6 {
            world.give_v6(host_home);
            entries.extend(world.doors6(3));
        }
        let port = world.address(host_home).port();
        let mut host = FarHost::new(Invitation::new(u32::MAX), entries, port);
        let began = world.now;
        while how.drawers && !host.is_ready() {
            assert!(world.now - began < Duration::from_secs(20));
            step(world, host_home, Person::Host(&mut host));
            world.pass(STEP);
        }
        if !how.drawers {
            host.add_own_address(world.outside(host_home));
        }
        let ready = world.now - began;
        let text = format!("Join me: {} see you", host.invitation().write());
        for &drawer in host.invitation().drawers.iter().take(how.liars) {
            world.corrupt(drawer);
        }
        for _ in 0..1_000 {
            step(world, host_home, Person::Host(&mut host));
            world.pass(STEP);
        }
        let tapped = world.now;
        let invitation = Invitation::read(&text).unwrap();
        let mut people: Vec<_> = guests
            .iter()
            .map(|&router| {
                let home = world.move_in(router, 125);
                if how.v6 {
                    world.give_v6(home);
                }
                let port = world.address(home).port();
                let guest = FarGuest::new(invitation.clone(), how.drawers, port, world.now);
                (home, guest, None)
            })
            .collect();
        if !how.drawers {
            for (home, guest, _) in &mut people {
                guest.add_own_address(world.outside(*home));
                assert!(host.take_reply(&guest.reply().unwrap(), world.now));
            }
        }
        let before = world.sent(host_home);
        while people.iter().any(|(_, _, met)| met.is_none()) {
            if world.now - tapped > how.limit {
                return Err(people.iter().any(|(_, guest, _)| guest.cannot_meet()));
            }
            step(world, host_home, Person::Host(&mut host));
            for (home, guest, met) in &mut people {
                step(world, *home, Person::Guest(guest));
                let doors = guest.doors(world.now);
                let direct = |door: &SocketAddr| world.is_at(host_home, door.ip());
                if met.is_none() && doors.iter().any(direct) {
                    *met = Some(world.now - tapped);
                }
            }
            world.pass(STEP);
        }
        let sent = world.sent(host_home) - before;
        let mut met: Vec<_> = people.iter().filter_map(|(_, _, met)| *met).collect();
        met.sort_unstable();
        Ok(Call { ready, met, sent })
    }

    #[test]
    fn far_people_meet_behind_every_pair_of_routers() {
        use Router::{Carrier, Home, Moved, Open, Strict};
        let all = [Open, Home, Moved, Strict, Carrier];
        for drawers in [true, false] {
            for loss in [0, 150] {
                for host in all {
                    let way = if drawers { "drawers" } else { "reply" };
                    let mut line = format!("{way}, {loss} lost, host {host:?}:");
                    for guest in all {
                        let mut world = World::new(77 + loss, 300);
                        world.loss_per_mille = loss;
                        let how = Setting { drawers, ..FAR };
                        let met = call(&mut world, host, &[guest], how);
                        let hard = |router| matches!(router, Strict | Carrier);
                        let hard_sides = usize::from(hard(host)) + usize::from(hard(guest));
                        let open = host == Open || guest == Open;
                        let expected = open || hard_sides <= usize::from(drawers);
                        let lucky = hard_sides == 2 && met.is_ok();
                        assert!(lucky || met.is_ok() == expected, "{way} {host:?} {guest:?}");
                        line += &match met {
                            Ok(call) => format!(" {}ms", call.met[0].as_millis()),
                            Err(knows) => {
                                assert_eq!(knows, drawers, "the guest is told why");
                                " none".into()
                            }
                        };
                    }
                    println!("{line}");
                }
            }
        }
    }

    #[test]
    fn strict_networks_are_met_quickly_and_with_few_packets() {
        use Router::{Carrier, Home, Strict};
        for (host, guest) in [
            (Home, Strict),
            (Strict, Home),
            (Home, Carrier),
            (Carrier, Home),
        ] {
            let mut times = Vec::new();
            let mut most_sent = 0;
            for seed in 0..40 {
                let mut world = World::new(1_000 + seed * 2, 120);
                world.loss_per_mille = 20;
                match call(&mut world, host, &[guest], FAR) {
                    Ok(call) => {
                        times.push(call.met[0].as_millis());
                        most_sent = most_sent.max(call.sent);
                    }
                    Err(_) => times.push(99_999),
                }
            }
            times.sort_unstable();
            println!(
                "{host:?} and {guest:?}: half {} ms, 9 of 10 {} ms, slowest {} ms, host sent up to {most_sent}",
                times[20], times[36], times[39]
            );
            assert!(times[38] < 12_000);
        }
    }

    #[test]
    fn lying_strangers_spoil_only_their_own_way() {
        use Router::{Carrier, Home, Strict};
        for (host, guest, liars) in [
            (Home, Home, 1),
            (Home, Home, 2),
            (Strict, Home, 1),
            (Home, Strict, 1),
            (Carrier, Home, 1),
            (Home, Home, 0),
            (Strict, Home, 0),
            (Home, Carrier, 0),
        ] {
            let mut times = Vec::new();
            let mut most_wasted = 0;
            for seed in 0..5 {
                let mut world = World::new(5_000 + seed * 2, 160);
                let many = if liars == 0 { 20 } else { 0 };
                for door in world.doors(160).into_iter().skip(4).step_by(8).take(many) {
                    world.corrupt(door);
                }
                let how = Setting { liars, ..FAR };
                let met = call(&mut world, host, &[guest], how);
                times.push(met.map_or(99_999, |call| call.met[0].as_millis()));
                most_wasted = most_wasted.max(world.wasted);
            }
            times.sort_unstable();
            println!(
                "{host:?} and {guest:?}, {liars} of the drawers lie: half {} ms, slowest {} ms, up to {most_wasted} packets to nobody",
                times[2], times[4]
            );
            assert!(times[4] < 12_000 && most_wasted < 20_000);
        }
    }

    #[test]
    fn one_drawer_cannot_crowd_out_what_the_others_say() {
        let now = Instant::now();
        let naming = |by: u32| Naming {
            by,
            needed: 2,
            most_alone: MOST_ALONE,
            lasts: GREET_FOR,
        };
        let guest: SocketAddr = "45.1.2.3:41000".parse().unwrap();
        let mut circle = Circle::default();
        for port in 20_000..20_400 {
            circle.name(SocketAddr::new(guest.ip(), port), &naming(1), now);
        }
        for i in 0..4_000_u32 {
            let ip = Ipv4Addr::from(0x2e00_0000 + i);
            circle.name(SocketAddr::from((ip, 30_000)), &naming(1), now);
        }
        assert_eq!(circle.ways.len(), MOST_ALONE);
        assert!(circle.known.len() <= MOST_KNOWN_EACH);
        circle.name(guest, &naming(2), now);
        circle.name(guest, &naming(4), now);
        assert!(
            circle
                .ways
                .iter()
                .any(|way| way.addr == guest && way.is_sure)
        );
        let marks = 1_025..1_045;
        for port in marks.clone() {
            circle.name(SocketAddr::new(guest.ip(), port), &naming(8), now);
        }
        let later = now + DOUBTED_WAY_WAITS;
        circle.due(later);
        let tried = circle.ways.iter().filter(|way| way.tried > 0).count();
        assert_eq!(tried, MOST_SPENT);
    }

    #[test]
    fn a_new_host_is_found_with_the_old_invitation() {
        for (old, new, late) in [
            (Router::Home, Router::Home, Router::Home),
            (Router::Open, Router::Strict, Router::Home),
            (Router::Home, Router::Moved, Router::Strict),
            (Router::Strict, Router::Home, Router::Strict),
        ] {
            let mut world = World::new(31, 300);
            world.loss_per_mille = 20;
            let homes = [old, new, late].map(|router| world.move_in(router, 60));
            let ports = homes.map(|home| world.address(home).port());
            let mut host = FarHost::new(Invitation::new(u32::MAX), world.doors(4), ports[0]);
            while !host.is_ready() {
                step(&mut world, homes[0], Person::Host(&mut host));
                world.pass(STEP);
            }
            let invitation = host.invitation().clone();
            drop(host);
            let strict = new == Router::Strict;
            let taken = invitation.clone();
            let mut next = FarHost::take_over(taken, ports[1], strict, world.now);
            for _ in 0..800 {
                step(&mut world, homes[1], Person::Host(&mut next));
                world.pass(STEP);
            }
            let tapped = world.now;
            let mut guest = FarGuest::new(invitation, true, ports[2], world.now);
            while guest.doors(world.now).is_empty() {
                assert!(
                    world.now - tapped < Duration::from_secs(12),
                    "{new:?} {late:?}"
                );
                step(&mut world, homes[1], Person::Host(&mut next));
                step(&mut world, homes[2], Person::Guest(&mut guest));
                world.pass(STEP);
            }
            assert!(!guest.cannot_meet());
            println!(
                "{new:?} took over, {late:?} found it after {:?}",
                world.now - tapped
            );
        }
    }

    #[test]
    fn people_introduced_by_a_leaving_host_meet_on_any_network() {
        use Router::{Carrier, Home, Moved, Strict};
        let hard = |router| matches!(router, Strict | Carrier);
        for (host, guest) in [
            (Home, Home),
            (Home, Strict),
            (Moved, Carrier),
            (Strict, Home),
            (Carrier, Moved),
        ] {
            for guest_knows in [true, false] {
                let mut slowest = Duration::ZERO;
                for seed in 0..8 {
                    let mut world = World::new(9_000 + seed * 2, 20);
                    world.loss_per_mille = 20;
                    let homes = [host, guest].map(|router| world.move_in(router, 40));
                    let seen = [0, 1].map(|i| {
                        let at = world.outside(homes[i]);
                        let port = if hard([host, guest][i]) {
                            41_234
                        } else {
                            at.port()
                        };
                        SocketAddr::new(at.ip(), port)
                    });
                    let introduced = [seen[1], seen[0]];
                    let mut paths = introduced;
                    let knows = [hard(host) && guest_knows, hard(guest) && guest_knows];
                    let secret = Introductions::new_secret();
                    let mut sides = [0, 1].map(|i| {
                        let other = vec![(2 - i as u16, introduced[i])];
                        let own = 1 + i as u16;
                        Introductions::new(secret, own, other, knows[i], world.now)
                    });
                    let (began, mut heard, mut voices) = (world.now, [false; 2], [0; 2]);
                    let mut turn = 0;
                    while voices[0] < 5 || voices[1] < 5 {
                        let took = world.now - began;
                        assert!(took < Duration::from_secs(14), "{host:?} {guest:?}");
                        for i in [0, 1] {
                            let mut out = Vec::new();
                            let mut send = |packet: &[u8], to| out.push((packet.to_vec(), to));
                            for (packet, src, inside) in world.receive(homes[i]) {
                                if packet == b"voice" && host == Router::Strict && guest == Router::Home {
                                    eprintln!("VOICE RECV side={} src={} paths={} match={} seed={} k={} at={:?}", i, src, paths[i], src == paths[i], seed, guest_knows, world.now - began);
                                }
                                voices[i] += usize::from(packet == b"voice" && src == paths[i]);
                                if sides[i].hear(&packet, src, &mut send).is_some() {
                                    if host == Router::Strict && guest == Router::Home && heard[i] && paths[i] != src { eprintln!("PATH CHANGE side={} old={} new={} inside={} seed={} k={} turn={} at={:?}", i, paths[i], src, inside, seed, guest_knows, turn, world.now - began); }
                                    if !heard[i] { eprintln!("FIRST side={} src={} at={:?} seed={} host={:?} guest={:?} k={}", i, src, world.now - began, seed, host, guest, guest_knows); }
                                    world.keep(homes[i], src, inside);
                                    paths[i] = src;
                                    heard[i] = true;
                                }
                            }
                            sides[i].speak(world.now, &mut send);
                            for (packet, to) in out {
                                world.send(homes[i], &packet, to);
                            }
                            if let Some((packet, to)) = sides[i].fan(world.now) {
                                world.fan(homes[i], &packet, to);
                            }
                            if turn % 7 == 0 && heard[i] {
                                if turn % 70 == 0 && host == Router::Strict && guest == Router::Home { eprintln!("VOICE SEND side={} to={} seed={} k={} at={:?}", i, paths[i], seed, guest_knows, world.now - began); }
                                world.send(homes[i], b"voice", paths[i]);
                            }
                        }
                        turn += 1;
                        if turn % 200 == 0 && host == Router::Strict && guest == Router::Home { eprintln!("STUCK seed={} turn={} heard={:?} voices={:?} paths={:?} k={} at={:?}", seed, turn, heard, voices, paths, guest_knows, world.now - began); }
                        world.pass(STEP);
                    }
                    slowest = slowest.max(world.now - began);
                }
                println!(
                    "{host:?} is next, {guest:?} meets it, known {guest_knows}: at most {slowest:?}"
                );
                assert!(slowest < Duration::from_secs(8));
            }
        }
    }

    #[test]
    fn newer_addresses_help_where_both_networks_are_strict() {
        let how = Setting { v6: true, ..FAR };
        for routers in [
            (Router::Strict, Router::Strict),
            (Router::Home, Router::Carrier),
        ] {
            let mut world = World::new(9, 300);
            world.loss_per_mille = 20;
            let call = call(&mut world, routers.0, &[routers.1], how).unwrap();
            println!("{routers:?} with newer addresses: {call:?}");
            assert!(call.met[0] < Duration::from_secs(2));
        }
    }

    #[test]
    fn many_guests_use_one_invitation() {
        for (router, drawers) in [
            (Router::Home, true),
            (Router::Home, false),
            (Router::Strict, true),
        ] {
            for guests in [1, 3, 7, 15, 31] {
                let mut world = World::new(5, 300);
                world.loss_per_mille = 20;
                let routers = vec![router; guests];
                let limit = Duration::from_secs(40);
                let how = Setting {
                    drawers,
                    limit,
                    ..FAR
                };
                let met = call(&mut world, Router::Home, &routers, how).unwrap();
                println!(
                    "{guests} {router:?} guests, {}: half after {:?}, last after {:?}, invitation after {:?}, host sent {}",
                    if drawers { "drawers" } else { "reply" },
                    met.met[guests / 2],
                    met.met[guests - 1],
                    met.ready,
                    met.sent
                );
            }
        }
    }

    #[test]
    fn invitations_survive_the_chat_and_forged_ones_are_refused() {
        let mut invitation = Invitation::new(u32::MAX);
        invitation.host = vec![
            "8.8.4.4:40000".parse().unwrap(),
            "[2001:db8::5]:40000".parse().unwrap(),
        ];
        invitation.drawers = vec![
            "9.9.9.9:6881".parse().unwrap(),
            "1.2.3.4:6881".parse().unwrap(),
        ];
        let text = invitation.write();
        println!("{} letters", text.len());
        for around in [
            text.clone(),
            format!("Join me on hush: {text}"),
            format!("Hi!\n{text}\nbye"),
            format!("https://ayasya771.github.io/hush/join/#{}", &text[5..]),
        ] {
            let read = Invitation::read(&around).unwrap();
            assert_eq!(read.write(), text);
        }
        for cut in 0..text.len() {
            let _ = Invitation::read(&text[..cut]);
        }
        for bad in [
            "192.168.1.1:4000",
            "127.0.0.1:4000",
            "239.1.1.1:4000",
            "8.8.8.8:53",
            "10.0.0.1:4000",
        ] {
            let mut forged = invitation.clone();
            forged.host = vec![bad.parse().unwrap()];
            assert!(Invitation::read(&forged.write()).is_none(), "{bad}");
        }
        let reply = invitation.write_reply(&["8.8.8.8:4000".parse().unwrap()]);
        assert_eq!(invitation.read_reply(&reply).unwrap().len(), 1);
        assert!(Invitation::new(u32::MAX).read_reply(&reply).is_none());
        assert_eq!(from_text(&to_text(b"")).unwrap(), b"");
        for len in 0..40 {
            let bytes: Vec<u8> = (0..len).map(|i| (i * 37) as u8).collect();
            assert_eq!(from_text(&to_text(&bytes)).unwrap(), bytes);
        }
    }
}
