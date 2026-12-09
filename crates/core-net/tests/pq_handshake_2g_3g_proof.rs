use core_crypto::pq_mlkem1024::{
    CT_BYTES, EK_BYTES, MlKem1024Ciphertext, MlKem1024DecapsKey, MlKem1024EncapsKey,
    MlKem1024SharedSecret, OsEntropy, combine_hybrid_mlkem1024_p384, mlkem1024_decaps,
    mlkem1024_encaps, mlkem1024_keygen,
};
use core_crypto::{
    CONFIRM_MAC_LEN, PinCode, SPAKE2_SHARE_LEN, SessionKey, Spake2Handshake, Spake2Role,
    WRAPPED_KEY_LEN, compute_slot_id, derive_security_code, unwrap_room_key, wrap_room_key,
};
use core_net::chunk::{
    CHUNK_FRAME_TYPE, CHUNK_HEADER_BYTES, COOKIE_LEN, Chunk, PacedQueue, Reassembler, Route,
    SLOWEST_LINK_BPS, retry_after, split_message,
};
use core_net::cookie::{
    AddressGate, COOKIE_CHALLENGE_TYPE, COOKIE_FRAME_LEN, COOKIE_REQUEST_TYPE, CookieFrame,
    CookieJar, GateDecision,
};
use core_net::{CONTROL_MAGIC, ControlSignal, NetProfile, NetworkImpairment, PROTOCOL_VERSION};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

const STEP: Duration = Duration::from_millis(10);
const RETRY_BASE: Duration = Duration::from_millis(1500);
const JOINER_STARTS: Duration = Duration::from_secs(4);
const GIVE_UP: Duration = Duration::from_secs(60);
const SEEDS: u64 = 12;
const HOST_ID: u16 = 1;
const JOINER_ID: u16 = 2;
const ATTACKER_ID: u16 = 0x0bad;
const ROOM_ID: u32 = 0x5eed_0001;
const EPOCH: u64 = 1;
const KIND_REGISTER: u8 = 1;
const KIND_JOIN: u8 = 2;
const KIND_REPLY: u8 = 3;
const KIND_KEY_CONFIRM: u8 = 4;
const KIND_HOST_CONFIRM: u8 = 9;
const JOIN_LEN: usize = SPAKE2_SHARE_LEN + EK_BYTES;
const REPLY_LEN: usize = SPAKE2_SHARE_LEN + CT_BYTES;
const REGISTER_LEN: usize = 20;
const KEY_CONFIRM_LEN: usize = 15 + CONFIRM_MAC_LEN;
const HOST_CONFIRM_LEN: usize = 31 + CONFIRM_MAC_LEN + WRAPPED_KEY_LEN;
const PROFILES: [NetProfile; 4] = [
    NetProfile::Gprs2G,
    NetProfile::Edge275G,
    NetProfile::Weak3G,
    NetProfile::Strong3G,
];

fn reply_len(pq: bool) -> usize {
    if pq { REPLY_LEN } else { SPAKE2_SHARE_LEN }
}

fn host_addr() -> SocketAddr {
    "10.0.0.1:4001".parse().expect("socket address")
}

fn joiner_addr() -> SocketAddr {
    "10.0.0.2:4002".parse().expect("socket address")
}

fn relay_addr() -> SocketAddr {
    "10.0.0.9:3478".parse().expect("socket address")
}

fn victim_addr() -> SocketAddr {
    "198.51.100.77:443".parse().expect("socket address")
}

fn attacker_addr() -> SocketAddr {
    "203.0.113.5:6000".parse().expect("socket address")
}

struct Prng(u64);

impl Prng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }

    fn cookie(&mut self) -> [u8; COOKIE_LEN] {
        let mut cookie = [0u8; COOKIE_LEN];
        cookie.copy_from_slice(&self.bytes(COOKIE_LEN));
        cookie
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum RetryPolicy {
    SizeAware,
    Fixed,
}

#[derive(Clone)]
struct Outgoing {
    route: Route,
    message_id: u32,
    message: Vec<u8>,
}

#[derive(Clone)]
enum Pending {
    CookieRequest,
    Message(Outgoing),
}

struct Endpoint {
    slot_id: [u8; 8],
    sender_id: u16,
    outbox: PacedQueue,
    reassembler: Reassembler,
    cookie: Option<[u8; COOKIE_LEN]>,
    next_message_id: u32,
    pending: Option<Pending>,
    retry_at: Option<Instant>,
    retry_every: Duration,
    policy: RetryPolicy,
    timer_resends: u32,
}

impl Endpoint {
    fn new(
        slot_id: [u8; 8],
        sender_id: u16,
        link_floor_bps: u32,
        policy: RetryPolicy,
        first_message_id: u32,
    ) -> Self {
        Self {
            slot_id,
            sender_id,
            outbox: PacedQueue::new(link_floor_bps),
            reassembler: Reassembler::default(),
            cookie: None,
            next_message_id: first_message_id,
            pending: None,
            retry_at: None,
            retry_every: RETRY_BASE,
            policy,
            timer_resends: 0,
        }
    }

    fn outgoing(&mut self, kind: u8, target: u16, message: Vec<u8>) -> Outgoing {
        let message_id = self.next_message_id;
        self.next_message_id = self.next_message_id.wrapping_add(1);
        Outgoing {
            route: Route {
                slot_id: self.slot_id,
                sender_id: target,
                kind,
            },
            message_id,
            message,
        }
    }

    fn push(&mut self, outgoing: &Outgoing, now: Instant) {
        let datagrams = split_message(
            outgoing.route,
            outgoing.message_id,
            self.cookie,
            &outgoing.message,
        )
        .expect("handshake messages fit in two chunks");
        for datagram in datagrams {
            self.outbox.push(relay_addr(), datagram, now);
        }
    }

    fn send_pending(&mut self, now: Instant) {
        match self.pending.clone() {
            Some(Pending::CookieRequest) => {
                let request = CookieFrame::Request {
                    slot_id: self.slot_id,
                    sender_id: self.sender_id,
                };
                self.outbox.push(relay_addr(), request.encode(), now);
            }
            Some(Pending::Message(outgoing)) => self.push(&outgoing, now),
            None => {}
        }
    }

    fn begin(&mut self, pending: Pending, reply_len: usize, now: Instant) {
        let request_len = match &pending {
            Pending::CookieRequest => COOKIE_FRAME_LEN,
            Pending::Message(outgoing) => outgoing.message.len(),
        };
        self.retry_every = match self.policy {
            RetryPolicy::SizeAware => retry_after(
                RETRY_BASE,
                request_len,
                reply_len,
                self.outbox.link_floor_bps(),
            ),
            RetryPolicy::Fixed => RETRY_BASE,
        };
        self.pending = Some(pending);
        self.send_pending(now);
        self.retry_at = Some(now + self.retry_every);
    }

    fn settle(&mut self) {
        self.pending = None;
        self.retry_at = None;
    }

    fn tick(&mut self, now: Instant) {
        if self.retry_at.is_some_and(|at| now >= at) {
            self.timer_resends += 1;
            self.send_pending(now);
            self.retry_at = Some(now + self.retry_every);
        }
    }

    fn accept_challenge(&mut self, datagram: &[u8]) -> bool {
        match CookieFrame::decode(datagram) {
            Ok(CookieFrame::Challenge {
                slot_id,
                sender_id,
                cookie,
            }) if slot_id == self.slot_id && sender_id == self.sender_id => {
                self.cookie = Some(cookie);
                true
            }
            _ => false,
        }
    }

    fn receive(
        &mut self,
        source: SocketAddr,
        datagram: &[u8],
        now: Instant,
    ) -> Option<(Route, Vec<u8>)> {
        if source != relay_addr() {
            return None;
        }
        let chunk = Chunk::decode(datagram).ok()?;
        let route = chunk.route;
        if route.slot_id != self.slot_id {
            return None;
        }
        self.reassembler
            .accept(source, chunk, now)
            .map(|message| (route, message))
    }
}

fn is_challenge(datagram: &[u8]) -> bool {
    datagram.len() == COOKIE_FRAME_LEN && datagram[4] == COOKIE_CHALLENGE_TYPE
}

fn transcript(
    slot_id: &[u8; 8],
    joiner_share: &[u8; SPAKE2_SHARE_LEN],
    host_share: &[u8; SPAKE2_SHARE_LEN],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + 8 + 2 * SPAKE2_SHARE_LEN);
    out.extend_from_slice(b"hush-pq-2g-proof");
    out.extend_from_slice(slot_id);
    out.extend_from_slice(joiner_share);
    out.extend_from_slice(host_share);
    out
}

#[derive(Debug, PartialEq, Eq)]
struct Agreement {
    room_key: [u8; 32],
    media_key: [u8; 32],
    pq_secret: [u8; 32],
    security_code: (String, String),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum JoinerPhase {
    Idle,
    AwaitCookie,
    AwaitReply,
    AwaitHostConfirm,
    Done,
    Failed,
}

struct Joiner {
    io: Endpoint,
    phase: JoinerPhase,
    starts_at: Instant,
    cookie_at: Option<Instant>,
    finished_at: Option<Instant>,
    spake: Spake2Handshake,
    share: [u8; SPAKE2_SHARE_LEN],
    pq_keys: Option<(MlKem1024EncapsKey, MlKem1024DecapsKey)>,
    host_share: [u8; SPAKE2_SHARE_LEN],
    pq_exchange: Option<(MlKem1024Ciphertext, MlKem1024SharedSecret)>,
    agreement: Option<Agreement>,
}

impl Joiner {
    fn new(pin: &PinCode, scenario: &Scenario, starts_at: Instant) -> Self {
        let (spake, share) =
            Spake2Handshake::start(Spake2Role::Joiner, pin).expect("joiner SPAKE2 share");
        let pq_keys = scenario
            .pq
            .then(|| mlkem1024_keygen(&mut OsEntropy).expect("ML-KEM-1024 key pair"));
        Self {
            io: Endpoint::new(
                compute_slot_id(pin),
                JOINER_ID,
                scenario.link_floor_bps,
                scenario.policy,
                0x4a00_0000,
            ),
            phase: JoinerPhase::Idle,
            starts_at,
            cookie_at: None,
            finished_at: None,
            spake,
            share,
            pq_keys,
            host_share: [0u8; SPAKE2_SHARE_LEN],
            pq_exchange: None,
            agreement: None,
        }
    }

    fn pq(&self) -> bool {
        self.pq_keys.is_some()
    }

    fn finished(&self) -> bool {
        matches!(self.phase, JoinerPhase::Done | JoinerPhase::Failed)
    }

    fn fail(&mut self) {
        self.io.settle();
        self.phase = JoinerPhase::Failed;
    }

    fn tick(&mut self, now: Instant) {
        match self.phase {
            JoinerPhase::Idle if now >= self.starts_at => {
                self.phase = JoinerPhase::AwaitCookie;
                self.io.begin(Pending::CookieRequest, COOKIE_FRAME_LEN, now);
            }
            JoinerPhase::AwaitCookie | JoinerPhase::AwaitReply | JoinerPhase::AwaitHostConfirm => {
                self.io.tick(now)
            }
            _ => {}
        }
    }

    fn on_datagram(&mut self, source: SocketAddr, datagram: &[u8], now: Instant) {
        if source != relay_addr() || self.finished() {
            return;
        }
        if is_challenge(datagram) {
            if self.io.accept_challenge(datagram) && self.phase == JoinerPhase::AwaitCookie {
                self.cookie_at = Some(now);
                let mut message = Vec::with_capacity(JOIN_LEN);
                message.extend_from_slice(&self.share);
                if let Some((ek, _)) = &self.pq_keys {
                    message.extend_from_slice(ek.as_bytes());
                }
                let join = self.io.outgoing(KIND_JOIN, JOINER_ID, message);
                self.io
                    .begin(Pending::Message(join), reply_len(self.pq()), now);
                self.phase = JoinerPhase::AwaitReply;
            }
            return;
        }
        let Some((route, message)) = self.io.receive(source, datagram, now) else {
            return;
        };
        if route.sender_id != JOINER_ID {
            return;
        }
        match (self.phase, route.kind) {
            (JoinerPhase::AwaitReply, KIND_REPLY) if message.len() == reply_len(self.pq()) => {
                self.on_reply(&message, now)
            }
            (JoinerPhase::AwaitHostConfirm, KIND_HOST_CONFIRM) => {
                self.on_host_confirm(&message, now)
            }
            _ => {}
        }
    }

    fn on_reply(&mut self, message: &[u8], now: Instant) {
        self.host_share
            .copy_from_slice(&message[..SPAKE2_SHARE_LEN]);
        if let Some((_, dk)) = &self.pq_keys {
            let Ok(ciphertext) = MlKem1024Ciphertext::from_bytes(&message[SPAKE2_SHARE_LEN..])
            else {
                self.fail();
                return;
            };
            let secret = mlkem1024_decaps(dk, &ciphertext);
            self.pq_exchange = Some((ciphertext, secret));
        }
        let Ok(mac) = self.spake.process_peer_share(&self.host_share) else {
            self.fail();
            return;
        };
        let confirm = ControlSignal::KeyConfirm {
            slot_id: self.io.slot_id,
            sender_id: JOINER_ID,
            mac,
        }
        .encode();
        let key_confirm = self.io.outgoing(KIND_KEY_CONFIRM, JOINER_ID, confirm);
        self.io
            .begin(Pending::Message(key_confirm), HOST_CONFIRM_LEN, now);
        self.phase = JoinerPhase::AwaitHostConfirm;
    }

    fn on_host_confirm(&mut self, message: &[u8], now: Instant) {
        let Ok(ControlSignal::HostConfirm {
            slot_id,
            target_sender_id,
            host_sender_id,
            room_id,
            epoch,
            host_mac,
            wrapped_room_key,
            ..
        }) = ControlSignal::decode(message)
        else {
            return;
        };
        if slot_id != self.io.slot_id || target_sender_id != JOINER_ID || host_sender_id != HOST_ID
        {
            return;
        }
        let Ok(spake_key) = self.spake.verify_peer_confirmation(&host_mac) else {
            self.fail();
            return;
        };
        let (media_key, pq_secret, security_code) = match (&self.pq_keys, &self.pq_exchange) {
            (Some((ek, _)), Some((ciphertext, secret))) => {
                let bundle = combine_hybrid_mlkem1024_p384(
                    secret,
                    spake_key.as_bytes(),
                    ek,
                    ciphertext,
                    &transcript(&self.io.slot_id, &self.share, &self.host_share),
                );
                (
                    bundle.media_aead_key,
                    *secret.as_bytes(),
                    bundle.security_code.clone(),
                )
            }
            (None, None) => (
                *spake_key.as_bytes(),
                [0u8; 32],
                derive_security_code(&spake_key),
            ),
            _ => {
                self.fail();
                return;
            }
        };
        let wrapping_key = SessionKey::from_bytes(media_key);
        let Ok(room_key) = unwrap_room_key(&wrapping_key, &wrapped_room_key, room_id, epoch) else {
            self.fail();
            return;
        };
        self.agreement = Some(Agreement {
            room_key: *room_key.as_bytes(),
            media_key,
            pq_secret,
            security_code,
        });
        self.io.settle();
        self.phase = JoinerPhase::Done;
        self.finished_at = Some(now);
    }
}

struct HostSession {
    spake: Spake2Handshake,
    joiner_share: [u8; SPAKE2_SHARE_LEN],
    host_share: [u8; SPAKE2_SHARE_LEN],
    host_mac: [u8; CONFIRM_MAC_LEN],
    pq: Option<(
        MlKem1024EncapsKey,
        MlKem1024Ciphertext,
        MlKem1024SharedSecret,
    )>,
    reply: Outgoing,
    host_confirm: Option<Outgoing>,
}

struct Host {
    io: Endpoint,
    registered: bool,
    pin: PinCode,
    room_key: SessionKey,
    session: Option<HostSession>,
    joins_from: HashMap<u16, u32>,
    answer_resends: u32,
    agreement: Option<Agreement>,
    failed: bool,
}

impl Host {
    fn new(pin: PinCode, scenario: &Scenario) -> Self {
        let mut room_key = [0u8; 32];
        getrandom::fill(&mut room_key).expect("operating system entropy");
        Self {
            io: Endpoint::new(
                compute_slot_id(&pin),
                HOST_ID,
                scenario.link_floor_bps,
                scenario.policy,
                0x4800_0000,
            ),
            registered: false,
            pin,
            room_key: SessionKey::from_bytes(room_key),
            session: None,
            joins_from: HashMap::new(),
            answer_resends: 0,
            agreement: None,
            failed: false,
        }
    }

    fn start(&mut self, now: Instant) {
        self.io.begin(Pending::CookieRequest, COOKIE_FRAME_LEN, now);
    }

    fn tick(&mut self, now: Instant) {
        self.io.tick(now);
    }

    fn on_datagram(&mut self, source: SocketAddr, datagram: &[u8], now: Instant) {
        if source != relay_addr() {
            return;
        }
        if is_challenge(datagram) {
            if self.io.accept_challenge(datagram) && !self.registered {
                self.registered = true;
                let register = ControlSignal::RegisterSlot {
                    slot_id: self.io.slot_id,
                    room_id: ROOM_ID,
                    sender_id: HOST_ID,
                    version: PROTOCOL_VERSION,
                }
                .encode();
                let register = self.io.outgoing(KIND_REGISTER, HOST_ID, register);
                self.io.begin(Pending::Message(register), JOIN_LEN, now);
            }
            return;
        }
        let Some((route, message)) = self.io.receive(source, datagram, now) else {
            return;
        };
        match route.kind {
            KIND_JOIN => self.on_join(route.sender_id, &message, now),
            KIND_KEY_CONFIRM if message.len() == KEY_CONFIRM_LEN => {
                self.on_key_confirm(route.sender_id, &message, now)
            }
            _ => {}
        }
    }

    fn on_join(&mut self, sender_id: u16, message: &[u8], now: Instant) {
        let pq = match message.len() {
            JOIN_LEN => true,
            SPAKE2_SHARE_LEN => false,
            _ => return,
        };
        *self.joins_from.entry(sender_id).or_default() += 1;
        if sender_id != JOINER_ID {
            return;
        }
        let mut joiner_share = [0u8; SPAKE2_SHARE_LEN];
        joiner_share.copy_from_slice(&message[..SPAKE2_SHARE_LEN]);
        if let Some(session) = &self.session {
            if session.joiner_share == joiner_share {
                let reply = session.reply.clone();
                self.io.push(&reply, now);
                self.answer_resends += 1;
            }
            return;
        }
        self.io.settle();
        let pq_part = if pq {
            let Ok(ek) = MlKem1024EncapsKey::from_bytes(&message[SPAKE2_SHARE_LEN..]) else {
                self.failed = true;
                return;
            };
            let (ciphertext, secret) =
                mlkem1024_encaps(&ek, &mut OsEntropy).expect("ML-KEM-1024 encapsulation");
            Some((ek, ciphertext, secret))
        } else {
            None
        };
        let (mut spake, host_share) =
            Spake2Handshake::start(Spake2Role::Host, &self.pin).expect("host SPAKE2 share");
        let Ok(host_mac) = spake.process_peer_share(&joiner_share) else {
            self.failed = true;
            return;
        };
        let mut reply = Vec::with_capacity(REPLY_LEN);
        reply.extend_from_slice(&host_share);
        if let Some((_, ciphertext, _)) = &pq_part {
            reply.extend_from_slice(ciphertext.as_bytes());
        }
        let reply = self.io.outgoing(KIND_REPLY, sender_id, reply);
        self.io.push(&reply, now);
        self.session = Some(HostSession {
            spake,
            joiner_share,
            host_share,
            host_mac,
            pq: pq_part,
            reply,
            host_confirm: None,
        });
    }

    fn on_key_confirm(&mut self, sender_id: u16, message: &[u8], now: Instant) {
        if sender_id != JOINER_ID {
            return;
        }
        let Some(session) = self.session.as_mut() else {
            return;
        };
        if let Some(host_confirm) = session.host_confirm.clone() {
            self.io.push(&host_confirm, now);
            self.answer_resends += 1;
            return;
        }
        let Ok(ControlSignal::KeyConfirm {
            slot_id,
            sender_id: confirmed_id,
            mac,
        }) = ControlSignal::decode(message)
        else {
            return;
        };
        if slot_id != self.io.slot_id || confirmed_id != JOINER_ID {
            return;
        }
        let Ok(spake_key) = session.spake.verify_peer_confirmation(&mac) else {
            self.failed = true;
            return;
        };
        let (media_key, pq_secret, security_code) = match &session.pq {
            Some((ek, ciphertext, secret)) => {
                let bundle = combine_hybrid_mlkem1024_p384(
                    secret,
                    spake_key.as_bytes(),
                    ek,
                    ciphertext,
                    &transcript(&self.io.slot_id, &session.joiner_share, &session.host_share),
                );
                (
                    bundle.media_aead_key,
                    *secret.as_bytes(),
                    bundle.security_code.clone(),
                )
            }
            None => (
                *spake_key.as_bytes(),
                [0u8; 32],
                derive_security_code(&spake_key),
            ),
        };
        let wrapping_key = SessionKey::from_bytes(media_key);
        let wrapped_room_key =
            wrap_room_key(&wrapping_key, &self.room_key, ROOM_ID, EPOCH).expect("room key wraps");
        let confirm = ControlSignal::HostConfirm {
            slot_id,
            target_sender_id: JOINER_ID,
            host_sender_id: HOST_ID,
            room_id: ROOM_ID,
            epoch: EPOCH,
            participant_count: 2,
            host_mac: session.host_mac,
            wrapped_room_key,
        }
        .encode();
        self.agreement = Some(Agreement {
            room_key: *self.room_key.as_bytes(),
            media_key,
            pq_secret,
            security_code,
        });
        let host_confirm = self.io.outgoing(KIND_HOST_CONFIRM, JOINER_ID, confirm);
        self.io.push(&host_confirm, now);
        if let Some(session) = self.session.as_mut() {
            session.host_confirm = Some(host_confirm);
        }
    }
}

struct Relay {
    gate: AddressGate,
    hosts: HashMap<[u8; 8], SocketAddr>,
    joiners: HashMap<([u8; 8], u16), SocketAddr>,
    proven: HashSet<SocketAddr>,
    received: HashMap<SocketAddr, u64>,
    sent_unproven: HashMap<SocketAddr, u64>,
    forwarded_from: HashMap<SocketAddr, u64>,
}

impl Relay {
    fn new(now: Instant) -> Self {
        Self {
            gate: AddressGate::new(CookieJar::new(now).expect("operating system entropy")),
            hosts: HashMap::new(),
            joiners: HashMap::new(),
            proven: HashSet::new(),
            received: HashMap::new(),
            sent_unproven: HashMap::new(),
            forwarded_from: HashMap::new(),
        }
    }

    fn on_datagram(
        &mut self,
        source: SocketAddr,
        datagram: &[u8],
        now: Instant,
    ) -> Vec<(SocketAddr, Vec<u8>)> {
        *self.received.entry(source).or_default() += datagram.len() as u64;
        let mut out = Vec::new();
        if datagram.len() > 4 && datagram[..4] == CONTROL_MAGIC {
            match datagram[4] {
                COOKIE_REQUEST_TYPE => {
                    if let GateDecision::Reply(reply) =
                        self.gate.on_cookie_request(source, datagram, now)
                    {
                        out.push((source, reply));
                    }
                }
                CHUNK_FRAME_TYPE => {
                    if let Ok(chunk) = Chunk::decode(datagram) {
                        match self.gate.on_chunk(source, &chunk, datagram.len(), now) {
                            GateDecision::Forward => {
                                self.proven.insert(source);
                                if let Some(destination) = self.route(source, &chunk) {
                                    *self.forwarded_from.entry(source).or_default() += 1;
                                    let mut stripped = chunk;
                                    stripped.cookie = None;
                                    out.push((destination, stripped.encode()));
                                }
                            }
                            GateDecision::Reply(reply) => out.push((source, reply)),
                            GateDecision::Drop => {}
                        }
                    }
                }
                _ => {}
            }
        }
        for (destination, reply) in &out {
            if !self.proven.contains(destination) {
                *self.sent_unproven.entry(*destination).or_default() += reply.len() as u64;
            }
        }
        out
    }

    fn route(&mut self, source: SocketAddr, chunk: &Chunk) -> Option<SocketAddr> {
        let slot_id = chunk.route.slot_id;
        let peer = (slot_id, chunk.route.sender_id);
        match chunk.route.kind {
            KIND_REGISTER => {
                self.hosts.entry(slot_id).or_insert(source);
                None
            }
            KIND_JOIN => {
                let host = *self.hosts.get(&slot_id)?;
                if host == source {
                    return None;
                }
                self.joiners.insert(peer, source);
                Some(host)
            }
            KIND_KEY_CONFIRM if self.joiners.get(&peer) == Some(&source) => {
                self.hosts.get(&slot_id).copied()
            }
            KIND_REPLY | KIND_HOST_CONFIRM if self.hosts.get(&slot_id) == Some(&source) => {
                self.joiners.get(&peer).copied()
            }
            _ => None,
        }
    }

    fn never_sent_more_than_received_before_proof(&self) -> Result<(), String> {
        for (address, sent) in &self.sent_unproven {
            let received = self.received.get(address).copied().unwrap_or(0);
            if *sent > received {
                return Err(format!(
                    "{address}: sent {sent} bytes before proof, received {received}"
                ));
            }
        }
        Ok(())
    }
}

struct Attack {
    prng: Prng,
    every: Duration,
    next_at: Instant,
    round: u64,
    own_cookie: Option<[u8; COOKIE_LEN]>,
    datagrams: u64,
    bytes: u64,
}

impl Attack {
    fn new(seed: u64, every: Duration, starts_at: Instant) -> Self {
        Self {
            prng: Prng(seed ^ 0xa77a_c4e5),
            every,
            next_at: starts_at,
            round: 0,
            own_cookie: None,
            datagrams: 0,
            bytes: 0,
        }
    }

    fn join_chunks(
        &mut self,
        slot_id: [u8; 8],
        sender_id: u16,
        cookie: Option<[u8; COOKIE_LEN]>,
    ) -> Vec<Vec<u8>> {
        let route = Route {
            slot_id,
            sender_id,
            kind: KIND_JOIN,
        };
        let message = self.prng.bytes(JOIN_LEN);
        split_message(route, self.prng.next() as u32, cookie, &message).expect("fits")
    }

    fn round(&mut self, slot_id: [u8; 8], now: Instant) -> Vec<(SocketAddr, Vec<u8>)> {
        if now < self.next_at {
            return Vec::new();
        }
        self.next_at = now + self.every;
        let victim = victim_addr();
        let mut out: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
        if self.own_cookie.is_none() {
            let request = CookieFrame::Request {
                slot_id,
                sender_id: ATTACKER_ID,
            };
            out.push((attacker_addr(), request.encode()));
        }
        let own_cookie = self.own_cookie;
        match self.round % 8 {
            0 => {
                let request = CookieFrame::Request {
                    slot_id,
                    sender_id: self.prng.next() as u16,
                };
                out.push((victim, request.encode()));
            }
            1 => {
                for datagram in self.join_chunks(slot_id, JOINER_ID, None) {
                    out.push((victim, datagram));
                }
            }
            2 => {
                for datagram in self.join_chunks(slot_id, ATTACKER_ID, own_cookie) {
                    out.push((victim, datagram));
                }
            }
            3 => {
                let cookie = self.prng.cookie();
                for datagram in self.join_chunks(slot_id, JOINER_ID, Some(cookie)) {
                    out.push((victim, datagram));
                }
            }
            4 => {
                let register = ControlSignal::RegisterSlot {
                    slot_id,
                    room_id: ROOM_ID,
                    sender_id: ATTACKER_ID,
                    version: PROTOCOL_VERSION,
                }
                .encode();
                let route = Route {
                    slot_id,
                    sender_id: ATTACKER_ID,
                    kind: KIND_REGISTER,
                };
                for datagram in split_message(route, 7, own_cookie, &register).expect("fits") {
                    out.push((victim, datagram));
                }
            }
            5 => {
                let route = Route {
                    slot_id,
                    sender_id: JOINER_ID,
                    kind: KIND_REPLY,
                };
                let message = self.prng.bytes(REPLY_LEN);
                let cookie = Some(self.prng.cookie());
                for datagram in split_message(route, 9, cookie, &message).expect("fits") {
                    out.push((host_addr(), datagram));
                }
            }
            6 => {
                let route = Route {
                    slot_id,
                    sender_id: JOINER_ID,
                    kind: KIND_KEY_CONFIRM,
                };
                let message = self.prng.bytes(KEY_CONFIRM_LEN);
                let cookie = Some(self.prng.cookie());
                for datagram in split_message(route, 11, cookie, &message).expect("fits") {
                    out.push((joiner_addr(), datagram));
                }
            }
            _ => {
                out.push((victim, self.prng.bytes(10)));
                let route = Route {
                    slot_id,
                    sender_id: JOINER_ID,
                    kind: KIND_JOIN,
                };
                let mut tiny = split_message(route, 13, None, &[0x42])
                    .expect("fits")
                    .remove(0);
                tiny.truncate(CHUNK_HEADER_BYTES + 1);
                out.push((victim, tiny));
            }
        }
        self.round += 1;
        for (_, datagram) in &out {
            self.datagrams += 1;
            self.bytes += datagram.len() as u64;
        }
        out
    }

    fn observe(&mut self, outputs: &[(SocketAddr, Vec<u8>)]) {
        for (destination, datagram) in outputs {
            if *destination == attacker_addr()
                && let Ok(CookieFrame::Challenge { cookie, .. }) = CookieFrame::decode(datagram)
            {
                self.own_cookie = Some(cookie);
            }
        }
    }
}

struct Links {
    joiner_up: NetworkImpairment,
    joiner_down: NetworkImpairment,
    host_up: NetworkImpairment,
    host_down: NetworkImpairment,
}

impl Links {
    fn new(profile: NetProfile, seed: u64) -> Self {
        let mut prng = Prng(seed.wrapping_mul(0x0100_0000_01b3) ^ profile.bitrate_bps() as u64);
        Self {
            joiner_up: NetworkImpairment::new(profile, prng.next()),
            joiner_down: NetworkImpairment::new(profile, prng.next()),
            host_up: NetworkImpairment::new(profile, prng.next()),
            host_down: NetworkImpairment::new(profile, prng.next()),
        }
    }

    fn all(&self) -> [&NetworkImpairment; 4] {
        [
            &self.joiner_up,
            &self.joiner_down,
            &self.host_up,
            &self.host_down,
        ]
    }

    fn dispatch(
        &mut self,
        outputs: Vec<(SocketAddr, Vec<u8>)>,
        elsewhere: &mut Vec<(SocketAddr, Vec<u8>)>,
        now: Instant,
    ) {
        for (destination, datagram) in outputs {
            if destination == joiner_addr() {
                self.joiner_down.enqueue(datagram, destination, now);
            } else if destination == host_addr() {
                self.host_down.enqueue(datagram, destination, now);
            } else {
                elsewhere.push((destination, datagram));
            }
        }
    }
}

struct Scenario {
    profile: NetProfile,
    seed: u64,
    pq: bool,
    link_floor_bps: u32,
    policy: RetryPolicy,
    attack_every: Option<Duration>,
}

impl Scenario {
    fn paced(profile: NetProfile, seed: u64) -> Self {
        Self {
            profile,
            seed,
            pq: true,
            link_floor_bps: SLOWEST_LINK_BPS,
            policy: RetryPolicy::SizeAware,
            attack_every: None,
        }
    }
}

struct Outcome {
    slot_id: [u8; 8],
    pq: bool,
    cookie_after: Option<Duration>,
    completed_after: Option<Duration>,
    joiner_failed: bool,
    host_failed: bool,
    joiner_agreement: Option<Agreement>,
    host_agreement: Option<Agreement>,
    joiner_resends: u32,
    host_answer_resends: u32,
    wire_bytes: u64,
    queue_drops: u64,
    loss_drops: u64,
    joiner_uplink_queue_drops: u64,
    host_joins_from: HashMap<u16, u32>,
    relay: Relay,
    elsewhere: Vec<(SocketAddr, Vec<u8>)>,
    attack_datagrams: u64,
    attack_bytes: u64,
}

fn run(scenario: &Scenario) -> Outcome {
    let t0 = Instant::now();
    let pin = PinCode::generate().expect("operating system entropy");
    let slot_id = compute_slot_id(&pin);
    let mut relay = Relay::new(t0);
    let mut host = Host::new(
        PinCode::parse(pin.as_str()).expect("own PIN parses"),
        scenario,
    );
    let mut joiner = Joiner::new(&pin, scenario, t0 + JOINER_STARTS);
    let mut links = Links::new(scenario.profile, scenario.seed);
    let mut attack = scenario
        .attack_every
        .map(|every| Attack::new(scenario.seed, every, t0));
    let mut elsewhere = Vec::new();
    let deadline = t0 + JOINER_STARTS + GIVE_UP;
    let mut now = t0;
    host.start(now);
    while now <= deadline && !joiner.finished() {
        host.tick(now);
        joiner.tick(now);
        for (destination, datagram) in host.io.outbox.pop_due(now) {
            links.host_up.enqueue(datagram, destination, now);
        }
        for (destination, datagram) in joiner.io.outbox.pop_due(now) {
            links.joiner_up.enqueue(datagram, destination, now);
        }
        if let Some(attack) = attack.as_mut() {
            for (source, datagram) in attack.round(slot_id, now) {
                let outputs = relay.on_datagram(source, &datagram, now);
                attack.observe(&outputs);
                links.dispatch(outputs, &mut elsewhere, now);
            }
        }
        for (_, datagram) in links.joiner_up.pop_ready(now) {
            let outputs = relay.on_datagram(joiner_addr(), &datagram, now);
            links.dispatch(outputs, &mut elsewhere, now);
        }
        for (_, datagram) in links.host_up.pop_ready(now) {
            let outputs = relay.on_datagram(host_addr(), &datagram, now);
            links.dispatch(outputs, &mut elsewhere, now);
        }
        for (_, datagram) in links.joiner_down.pop_ready(now) {
            joiner.on_datagram(relay_addr(), &datagram, now);
        }
        for (_, datagram) in links.host_down.pop_ready(now) {
            host.on_datagram(relay_addr(), &datagram, now);
        }
        now += STEP;
    }
    let completed_after = joiner
        .finished_at
        .filter(|_| joiner.phase == JoinerPhase::Done)
        .map(|at| at - joiner.starts_at);
    Outcome {
        slot_id,
        pq: scenario.pq,
        cookie_after: joiner.cookie_at.map(|at| at - joiner.starts_at),
        completed_after,
        joiner_failed: joiner.phase == JoinerPhase::Failed,
        host_failed: host.failed,
        joiner_agreement: joiner.agreement.take(),
        host_agreement: host.agreement.take(),
        joiner_resends: joiner.io.timer_resends,
        host_answer_resends: host.answer_resends,
        wire_bytes: links.all().iter().map(|l| l.wire_bytes_transmitted).sum(),
        queue_drops: links.all().iter().map(|l| l.packets_dropped_queue).sum(),
        loss_drops: links.all().iter().map(|l| l.packets_dropped_loss).sum(),
        joiner_uplink_queue_drops: links.joiner_up.packets_dropped_queue,
        host_joins_from: host.joins_from.clone(),
        relay,
        elsewhere,
        attack_datagrams: attack.as_ref().map_or(0, |a| a.datagrams),
        attack_bytes: attack.as_ref().map_or(0, |a| a.bytes),
    }
}

fn assert_agreed(outcome: &Outcome, label: &str) {
    assert!(!outcome.joiner_failed, "{label}: joiner handshake failed");
    assert!(!outcome.host_failed, "{label}: host handshake failed");
    let joiner = outcome
        .joiner_agreement
        .as_ref()
        .unwrap_or_else(|| panic!("{label}: joiner finished without keys"));
    let host = outcome
        .host_agreement
        .as_ref()
        .unwrap_or_else(|| panic!("{label}: host finished without keys"));
    assert_eq!(joiner, host, "{label}: both sides hold the same keys");
    assert_ne!(joiner.media_key, [0u8; 32], "{label}");
    assert_eq!(joiner.pq_secret != [0u8; 32], outcome.pq, "{label}");
}

fn assert_relay_is_safe(outcome: &Outcome, label: &str) {
    if let Err(why) = outcome.relay.never_sent_more_than_received_before_proof() {
        panic!("{label}: {why}");
    }
    for source in outcome.relay.forwarded_from.keys() {
        assert!(
            *source == host_addr() || *source == joiner_addr(),
            "{label}: relay forwarded traffic from {source}"
        );
    }
    assert_eq!(
        outcome.relay.hosts.get(&outcome.slot_id),
        Some(&host_addr()),
        "{label}"
    );
    assert_eq!(
        outcome.relay.joiners.get(&(outcome.slot_id, JOINER_ID)),
        Some(&joiner_addr()),
        "{label}"
    );
    assert!(
        outcome
            .host_joins_from
            .keys()
            .all(|sender| *sender == JOINER_ID),
        "{label}: host saw joins from {:?}",
        outcome.host_joins_from
    );
}

fn seconds(duration: Duration) -> String {
    format!("{:.1} s", duration.as_secs_f64())
}

fn median(mut values: Vec<Duration>) -> Duration {
    values.sort();
    values
        .get(values.len() / 2)
        .copied()
        .unwrap_or(Duration::ZERO)
}

struct Summary {
    completed: usize,
    median: Duration,
    worst: Duration,
    cookie_median: Duration,
    joiner_resends: u32,
    host_answer_resends: u32,
    wire_bytes: u64,
    queue_drops: u64,
    loss_drops: u64,
}

impl Summary {
    fn of(outcomes: &[Outcome]) -> Self {
        let times: Vec<Duration> = outcomes.iter().filter_map(|o| o.completed_after).collect();
        Self {
            completed: times.len(),
            worst: times.iter().max().copied().unwrap_or(Duration::ZERO),
            median: median(times),
            cookie_median: median(outcomes.iter().filter_map(|o| o.cookie_after).collect()),
            joiner_resends: outcomes.iter().map(|o| o.joiner_resends).sum(),
            host_answer_resends: outcomes.iter().map(|o| o.host_answer_resends).sum(),
            wire_bytes: outcomes.iter().map(|o| o.wire_bytes).sum(),
            queue_drops: outcomes.iter().map(|o| o.queue_drops).sum(),
            loss_drops: outcomes.iter().map(|o| o.loss_drops).sum(),
        }
    }

    fn per_join(value: u64, outcomes: usize) -> f64 {
        value as f64 / outcomes.max(1) as f64
    }
}

#[test]
fn proof_pq_handshake_messages_need_two_chunks_each() {
    assert_eq!(JOIN_LEN, 1617);
    assert_eq!(REPLY_LEN, 1617);
    let route = Route {
        slot_id: [1; 8],
        sender_id: JOINER_ID,
        kind: KIND_JOIN,
    };
    let join = split_message(route, 1, Some([0; COOKIE_LEN]), &vec![0u8; JOIN_LEN])
        .expect("a join fits in two chunks");
    let sizes: Vec<usize> = join.iter().map(Vec::len).collect();
    assert_eq!(sizes, vec![850, 849]);
    let key_confirm = ControlSignal::KeyConfirm {
        slot_id: [1; 8],
        sender_id: JOINER_ID,
        mac: [0; CONFIRM_MAC_LEN],
    }
    .encode();
    assert_eq!(key_confirm.len(), KEY_CONFIRM_LEN);
    let host_confirm = ControlSignal::HostConfirm {
        slot_id: [1; 8],
        target_sender_id: JOINER_ID,
        host_sender_id: HOST_ID,
        room_id: ROOM_ID,
        epoch: EPOCH,
        participant_count: 2,
        host_mac: [0; CONFIRM_MAC_LEN],
        wrapped_room_key: [0; WRAPPED_KEY_LEN],
    }
    .encode();
    assert_eq!(host_confirm.len(), HOST_CONFIRM_LEN);
    let register = ControlSignal::RegisterSlot {
        slot_id: [1; 8],
        room_id: ROOM_ID,
        sender_id: HOST_ID,
        version: PROTOCOL_VERSION,
    }
    .encode();
    assert_eq!(register.len(), REGISTER_LEN);
    println!(
        "[PROOF] join = {SPAKE2_SHARE_LEN} B SPAKE2 share + {EK_BYTES} B ML-KEM-1024 key = {JOIN_LEN} B, sent as datagrams of {} and {} B; reply = {SPAKE2_SHARE_LEN} B share + {CT_BYTES} B ciphertext = {REPLY_LEN} B; key confirm {KEY_CONFIRM_LEN} B; host confirm {HOST_CONFIRM_LEN} B",
        sizes[0], sizes[1]
    );
}

#[test]
fn proof_pq_handshake_completes_over_2g_and_3g_through_a_cookie_relay() {
    for profile in PROFILES {
        let mut by_kind = Vec::new();
        for pq in [true, false] {
            let outcomes: Vec<Outcome> = (1..=SEEDS)
                .map(|seed| {
                    run(&Scenario {
                        pq,
                        ..Scenario::paced(profile, seed)
                    })
                })
                .collect();
            for (seed, outcome) in (1..=SEEDS).zip(&outcomes) {
                let label = format!("{} seed {seed} pq {pq}", profile.label());
                assert!(
                    outcome.completed_after.is_some(),
                    "{label}: no agreement within {}",
                    seconds(GIVE_UP)
                );
                assert_agreed(outcome, &label);
                assert_relay_is_safe(outcome, &label);
                assert!(outcome.elsewhere.is_empty(), "{label}");
            }
            by_kind.push((Summary::of(&outcomes), outcomes.len()));
        }
        let (pq, joins) = &by_kind[0];
        let (classical, _) = &by_kind[1];
        assert!(pq.median <= Duration::from_secs(15), "{}", profile.label());
        println!(
            "[PROOF] {} ({} kbps, {} ms one way): {}/{joins} PQ joins agreed on the same keys; median {}, worst {}; relay cookie after {} (median); {:.1} KB on air per join; per join the joiner resent {:.2} times and the host answered a repeat {:.2} times; datagrams lost to fading {}, to full queues {}",
            profile.label(),
            profile.bitrate_bps() / 1000,
            profile.one_way_delay_ms(),
            pq.completed,
            seconds(pq.median),
            seconds(pq.worst),
            seconds(pq.cookie_median),
            Summary::per_join(pq.wire_bytes, *joins) / 1000.0,
            Summary::per_join(u64::from(pq.joiner_resends), *joins),
            Summary::per_join(u64::from(pq.host_answer_resends), *joins),
            pq.loss_drops,
            pq.queue_drops,
        );
        println!(
            "[PROOF] {} same relay, P-384 only (today's message sizes): {}/{joins} agreed; median {}, worst {}; {:.1} KB on air per join; the PQ messages add {} to the median join",
            profile.label(),
            classical.completed,
            seconds(classical.median),
            seconds(classical.worst),
            Summary::per_join(classical.wire_bytes, *joins) / 1000.0,
            seconds(pq.median.saturating_sub(classical.median)),
        );
    }
}

#[test]
fn proof_unpaced_two_chunk_messages_never_cross_gprs() {
    let mut drops = 0u64;
    for seed in 1..=SEEDS {
        let scenario = Scenario {
            link_floor_bps: u32::MAX,
            ..Scenario::paced(NetProfile::Gprs2G, seed)
        };
        let outcome = run(&scenario);
        let label = format!("unpaced GPRS seed {seed}");
        assert!(outcome.completed_after.is_none(), "{label}: completed");
        assert!(outcome.joiner_uplink_queue_drops > 0, "{label}");
        assert!(outcome.host_joins_from.is_empty(), "{label}");
        assert_relay_is_safe(&outcome, &label);
        drops += outcome.joiner_uplink_queue_drops;
    }
    println!(
        "[PROOF] control: {} with both chunks sent back to back: 0/{SEEDS} joins arrive within {}; the joiner's link queue dropped the second chunk {drops} times",
        NetProfile::Gprs2G.label(),
        seconds(GIVE_UP)
    );
}

#[test]
fn proof_size_aware_retry_saves_resending_pq_messages_on_gprs() {
    let mut fixed = Vec::new();
    let mut size_aware = Vec::new();
    for seed in 1..=SEEDS {
        fixed.push(run(&Scenario {
            policy: RetryPolicy::Fixed,
            ..Scenario::paced(NetProfile::Gprs2G, seed)
        }));
        size_aware.push(run(&Scenario::paced(NetProfile::Gprs2G, seed)));
    }
    for (seed, outcome) in (1..=SEEDS).zip(fixed.iter().chain(size_aware.iter())) {
        assert_agreed(outcome, &format!("GPRS seed {seed}"));
    }
    let fixed_summary = Summary::of(&fixed);
    let aware_summary = Summary::of(&size_aware);
    let resends = |s: &Summary| s.joiner_resends + s.host_answer_resends;
    println!(
        "[PROOF] {} retry timer: a fixed {} timer resent {} times in {SEEDS} joins (median {}, {:.1} KB on air per join); the size-aware {} timer resent {} times (median {}, {:.1} KB per join)",
        NetProfile::Gprs2G.label(),
        seconds(RETRY_BASE),
        resends(&fixed_summary),
        seconds(fixed_summary.median),
        Summary::per_join(fixed_summary.wire_bytes, fixed.len()) / 1000.0,
        seconds(retry_after(
            RETRY_BASE,
            JOIN_LEN,
            REPLY_LEN,
            SLOWEST_LINK_BPS
        )),
        resends(&aware_summary),
        seconds(aware_summary.median),
        Summary::per_join(aware_summary.wire_bytes, size_aware.len()) / 1000.0,
    );
    assert!(resends(&aware_summary) < resends(&fixed_summary));
    assert!(aware_summary.wire_bytes < fixed_summary.wire_bytes);
}

#[test]
fn proof_spoofed_traffic_is_never_forwarded_or_amplified() {
    for profile in [NetProfile::Gprs2G, NetProfile::Weak3G] {
        for seed in 1..=4 {
            let scenario = Scenario {
                attack_every: Some(Duration::from_millis(150)),
                ..Scenario::paced(profile, seed)
            };
            let outcome = run(&scenario);
            let label = format!("{} under attack, seed {seed}", profile.label());
            assert!(outcome.completed_after.is_some(), "{label}: no agreement");
            assert_agreed(&outcome, &label);
            assert_relay_is_safe(&outcome, &label);
            assert!(outcome.attack_datagrams >= 40, "{label}");
            let victim = victim_addr();
            let to_victim: Vec<&Vec<u8>> = outcome
                .elsewhere
                .iter()
                .filter(|(destination, _)| *destination == victim)
                .map(|(_, datagram)| datagram)
                .collect();
            assert!(!to_victim.is_empty(), "{label}");
            for datagram in &to_victim {
                assert!(
                    matches!(
                        CookieFrame::decode(datagram),
                        Ok(CookieFrame::Challenge { .. })
                    ),
                    "{label}: the victim only ever gets challenges"
                );
            }
            let sent: u64 = to_victim.iter().map(|d| d.len() as u64).sum();
            let received = outcome.relay.received.get(&victim).copied().unwrap_or(0);
            assert!(sent <= received, "{label}: {sent} > {received}");
            assert!(
                outcome
                    .elsewhere
                    .iter()
                    .all(|(destination, _)| *destination == victim
                        || *destination == attacker_addr()),
                "{label}"
            );
            if seed == 1 {
                println!(
                    "[PROOF] {} under spoofing ({} forged datagrams, {:.1} KB): join agreed after {}; relay forwarded none of them; the spoofed victim got {} B of cookie challenges for {} B sent in its name ({:.3}x)",
                    profile.label(),
                    outcome.attack_datagrams,
                    outcome.attack_bytes as f64 / 1000.0,
                    seconds(outcome.completed_after.unwrap_or_default()),
                    sent,
                    received,
                    sent as f64 / received.max(1) as f64,
                );
            }
        }
    }
}
