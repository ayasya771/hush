use core_crypto::{CONFIRM_MAC_LEN, MicroSfuHeader, SPAKE2_SHARE_LEN, WRAPPED_KEY_LEN};
use core_net::chunk::{CHUNK_FRAME_TYPE, COOKIE_LEN, Chunk, Route, split_message};
use core_net::cookie::{COOKIE_FRAME_LEN, COOKIE_REQUEST_TYPE, CookieFrame};
use core_net::relay_link::{RelayLink, route_slot};
use core_net::{CONTROL_MAGIC, ControlSignal, PROTOCOL_VERSION};
use std::net::{SocketAddr, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(3);
const QUIET: Duration = Duration::from_millis(400);
const SETTLE: Duration = Duration::from_millis(60);
const SLOT: [u8; 8] = [0x5e, 0xc0, 0x17, 0x00, 0xf0, 0x22, 0x11, 0x88];
const ROOM: u32 = 0x0f00_d5ed;
const HOST: u16 = 1;
const JOINER: u16 = 2;
const LATE_JOINER: u16 = 3;
const STORM_SLOTS: [[u8; 8]; 3] = [[0xa1; 8], [0xa2; 8], [0xa3; 8]];
const STORM_ROOMS: [u32; 2] = [0x0bad_0001, 0x0bad_0002];
const STORM_SENDERS: [u16; 4] = [0x51, 0x52, 0x53, 0x54];
const UNPROVEN_STORMERS: usize = 8;
const ROUNDS: usize = 1_500;
const ROUNDS_PER_BARRIER: usize = 4;
const RELAY_BUFFER_BYTES: usize = 2048;
const SEED: u64 = 0x5701_2a1e_0f00_d5ed;
const LIMIT_VARS: [&str; 5] = [
    "HUSH_RELAY_JOIN_BURST",
    "HUSH_RELAY_JOIN_REFILL_MS",
    "HUSH_RELAY_SLOT_BURST",
    "HUSH_RELAY_SLOT_REFILL_MS",
    "HUSH_RELAY_MAX_LIVE_SLOTS",
];
const OPEN_LIMITS: [(&str, &str); 3] = [
    ("HUSH_RELAY_JOIN_BURST", "1000000"),
    ("HUSH_RELAY_SLOT_BURST", "1000000"),
    ("HUSH_RELAY_MAX_LIVE_SLOTS", "1000000"),
];

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }

    fn byte(&mut self) -> u8 {
        self.next() as u8
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.byte()).collect()
    }

    fn fill<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        for byte in &mut out {
            *byte = self.byte();
        }
        out
    }

    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len())]
    }
}

struct Relay {
    child: Child,
    addr: SocketAddr,
}

impl Relay {
    fn start() -> Self {
        let probe = UdpSocket::bind("127.0.0.1:0").expect("a free local port");
        let addr = probe.local_addr().expect("local address");
        drop(probe);
        let mut command = Command::new(env!("CARGO_BIN_EXE_core-relay"));
        command
            .arg(addr.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        for name in LIMIT_VARS {
            command.env_remove(name);
        }
        for (name, value) in OPEN_LIMITS {
            command.env(name, value);
        }
        let child = command.spawn().expect("the relay binary starts");
        let relay = Self { child, addr };
        let socket = UdpSocket::bind("127.0.0.1:0").expect("a local socket");
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .expect("read timeout");
        let request = RelayLink::new(addr, 0x7000).cookie_request();
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut buf = [0u8; 2048];
        while Instant::now() < deadline {
            socket.send_to(&request, addr).expect("local send");
            if matches!(socket.recv_from(&mut buf), Ok((_, from)) if from == addr) {
                return relay;
            }
        }
        panic!("the relay never answered on {addr}");
    }

    fn is_running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Peer {
    socket: UdpSocket,
    relay: SocketAddr,
    link: RelayLink,
}

impl Peer {
    fn proven(relay: &Relay, sender_id: u16) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("a local socket");
        let mut peer = Self {
            socket,
            relay: relay.addr,
            link: RelayLink::new(relay.addr, sender_id),
        };
        let request = peer.link.cookie_request();
        peer.send_raw(&request);
        let challenge = peer
            .recv_within(WAIT)
            .expect("an answer to a cookie request");
        peer.link
            .on_challenge(relay.addr, &challenge, Instant::now());
        assert!(peer.link.cookie().is_some(), "the peer holds a cookie");
        peer
    }

    fn send(&mut self, signal: &ControlSignal) {
        let datagrams = self
            .link
            .datagrams(signal, Instant::now())
            .expect("a message that fits");
        for datagram in datagrams {
            self.send_raw(&datagram);
        }
    }

    fn send_raw(&self, bytes: &[u8]) {
        self.socket.send_to(bytes, self.relay).expect("local send");
    }

    fn recv_within(&self, limit: Duration) -> Option<Vec<u8>> {
        let deadline = Instant::now() + limit;
        let mut buf = [0u8; 4096];
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return None;
            }
            self.socket
                .set_read_timeout(Some(left))
                .expect("read timeout");
            match self.socket.recv_from(&mut buf) {
                Ok((len, from)) if from == self.relay => return Some(buf[..len].to_vec()),
                Ok(_) => {}
                Err(_) => return None,
            }
        }
    }

    fn expect(&self, what: &str) -> ControlSignal {
        let frame = self
            .recv_within(WAIT)
            .unwrap_or_else(|| panic!("expected {what}, got nothing"));
        ControlSignal::decode(&frame)
            .unwrap_or_else(|_| panic!("expected {what}, got a {} byte frame", frame.len()))
    }

    fn expect_nothing(&self, what: &str) {
        if let Some(frame) = self.recv_within(QUIET) {
            panic!("{what}: unexpected {} byte frame", frame.len());
        }
    }

    fn barrier(&self) {
        let request = self.link.cookie_request();
        for _ in 0..3 {
            self.send_raw(&request);
            if self.recv_within(Duration::from_secs(1)).is_some() {
                return;
            }
        }
        panic!("the relay stopped answering during the storm");
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Answer {
    Challenge,
    UpdateNotice,
}

fn answer_to_unproven(datagram: &[u8]) -> Option<Answer> {
    if datagram.len() < 5 || datagram.len() > RELAY_BUFFER_BYTES || datagram[..4] != CONTROL_MAGIC {
        return None;
    }
    let answered = match datagram[4] {
        CHUNK_FRAME_TYPE => Chunk::decode(datagram).is_ok() && datagram.len() >= COOKIE_FRAME_LEN,
        COOKIE_REQUEST_TYPE => matches!(
            CookieFrame::decode(datagram),
            Ok(CookieFrame::Request { .. })
        ),
        _ => {
            return match ControlSignal::decode(datagram) {
                Ok(ControlSignal::JoinSlot { version, .. }) if version != PROTOCOL_VERSION => {
                    Some(Answer::UpdateNotice)
                }
                _ => None,
            };
        }
    };
    answered.then_some(Answer::Challenge)
}

struct Stormer {
    socket: UdpSocket,
    relay: SocketAddr,
    cookie: Option<[u8; COOKIE_LEN]>,
    sender_id: u16,
    sent_datagrams: usize,
    sent_bytes: usize,
    got_datagrams: usize,
    got_bytes: usize,
    challenges: usize,
    update_notices: usize,
    other_replies: usize,
    challenges_due: usize,
    update_notices_due: usize,
}

impl Stormer {
    fn new(peer: Peer, cookie: Option<[u8; COOKIE_LEN]>) -> Self {
        peer.socket
            .set_nonblocking(true)
            .expect("a non-blocking socket");
        Self {
            sender_id: peer.link.sender_id(),
            socket: peer.socket,
            relay: peer.relay,
            cookie,
            sent_datagrams: 0,
            sent_bytes: 0,
            got_datagrams: 0,
            got_bytes: 0,
            challenges: 0,
            update_notices: 0,
            other_replies: 0,
            challenges_due: 0,
            update_notices_due: 0,
        }
    }

    fn unproven(relay: &Relay, sender_id: u16) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("a local socket");
        let peer = Peer {
            socket,
            relay: relay.addr,
            link: RelayLink::new(relay.addr, sender_id),
        };
        Self::new(peer, None)
    }

    fn proven(relay: &Relay, sender_id: u16) -> Self {
        let peer = Peer::proven(relay, sender_id);
        let cookie = peer.link.cookie();
        Self::new(peer, cookie)
    }

    fn send(&mut self, datagram: &[u8]) {
        if self.socket.send_to(datagram, self.relay).is_ok() {
            self.sent_datagrams += 1;
            self.sent_bytes += datagram.len();
            match answer_to_unproven(datagram) {
                Some(Answer::Challenge) => self.challenges_due += 1,
                Some(Answer::UpdateNotice) => self.update_notices_due += 1,
                None => {}
            }
        }
    }

    fn drain(&mut self) {
        let mut buf = [0u8; 4096];
        loop {
            match self.socket.recv_from(&mut buf) {
                Ok((len, from)) if from == self.relay => {
                    self.got_datagrams += 1;
                    self.got_bytes += len;
                    let frame = &buf[..len];
                    if matches!(
                        CookieFrame::decode(frame),
                        Ok(CookieFrame::Challenge { .. })
                    ) {
                        self.challenges += 1;
                    } else if matches!(
                        ControlSignal::decode(frame),
                        Ok(ControlSignal::UpdateNeeded { .. })
                    ) {
                        self.update_notices += 1;
                    } else {
                        self.other_replies += 1;
                    }
                }
                Ok(_) => {}
                Err(_) => return,
            }
        }
    }
}

fn signal_with(rng: &mut Rng, slot_id: [u8; 8], room_id: u32, sender_id: u16) -> ControlSignal {
    let version = if rng.below(8) == 0 {
        rng.byte()
    } else {
        PROTOCOL_VERSION
    };
    match rng.below(15) {
        0 | 1 => ControlSignal::RegisterSlot {
            slot_id,
            room_id,
            sender_id,
            version,
        },
        2 | 3 => ControlSignal::JoinSlot {
            slot_id,
            sender_id,
            spake2_share: [rng.byte(); SPAKE2_SHARE_LEN],
            version,
        },
        4 => ControlSignal::Spake2Reply {
            slot_id,
            sender_id,
            spake2_share: [rng.byte(); SPAKE2_SHARE_LEN],
        },
        5 => ControlSignal::KeyConfirm {
            slot_id,
            sender_id,
            mac: [rng.byte(); CONFIRM_MAC_LEN],
        },
        6 => ControlSignal::HostConfirm {
            slot_id,
            target_sender_id: sender_id,
            host_sender_id: rng.pick(&STORM_SENDERS),
            room_id,
            epoch: rng.next(),
            participant_count: rng.next() as u16,
            host_mac: [rng.byte(); CONFIRM_MAC_LEN],
            wrapped_room_key: [rng.byte(); WRAPPED_KEY_LEN],
        },
        7 => ControlSignal::AuthFailed { slot_id, sender_id },
        8 => ControlSignal::UpdateNeeded {
            slot_id,
            sender_id,
            version: rng.byte(),
        },
        9 => ControlSignal::BurnSlot { slot_id },
        10 => ControlSignal::PunchProbe { room_id, sender_id },
        11 => ControlSignal::PunchAck { room_id, sender_id },
        12 => ControlSignal::SlotLocked { slot_id },
        13 => ControlSignal::SlotExpired { slot_id },
        _ => ControlSignal::SlotTaken { slot_id },
    }
}

fn storm_signal(rng: &mut Rng) -> ControlSignal {
    let slot_id = rng.pick(&STORM_SLOTS);
    let room_id = rng.pick(&STORM_ROOMS);
    let sender_id = rng.pick(&STORM_SENDERS);
    signal_with(rng, slot_id, room_id, sender_id)
}

fn any_signal(rng: &mut Rng) -> ControlSignal {
    if rng.below(2) == 0 {
        let sender_id = rng.pick(&[HOST, JOINER, LATE_JOINER]);
        signal_with(rng, SLOT, ROOM, sender_id)
    } else {
        storm_signal(rng)
    }
}

fn media(room_id: u32, sender_id: u16, seq_num: u32, payload_len: usize) -> Vec<u8> {
    let mut packet = MicroSfuHeader {
        room_id,
        sender_id,
        stream_tier: 0,
        media_kind: 1,
        seq_num,
    }
    .to_bytes()
    .to_vec();
    packet.resize(packet.len() + payload_len, 0xee);
    packet
}

fn chunks(
    message: &[u8],
    signal: &ControlSignal,
    sender_id: u16,
    cookie: Option<[u8; COOKIE_LEN]>,
    message_id: u32,
) -> Vec<Vec<u8>> {
    let route = Route {
        slot_id: route_slot(signal),
        sender_id,
        kind: message[4],
    };
    split_message(route, message_id, cookie, message).expect("a message that fits")
}

fn mutate(rng: &mut Rng, mut bytes: Vec<u8>) -> Vec<u8> {
    for _ in 0..=rng.below(4) {
        match rng.below(5) {
            0 if !bytes.is_empty() => {
                let at = rng.below(bytes.len());
                bytes[at] ^= 1 << rng.below(8);
            }
            1 if !bytes.is_empty() => {
                let at = rng.below(bytes.len());
                bytes[at] = rng.byte();
            }
            2 => {
                let keep = rng.below(bytes.len() + 1);
                bytes.truncate(keep);
            }
            3 => {
                let extra = rng.below(64);
                bytes.extend(rng.bytes(extra));
            }
            _ if bytes.len() > 4 => bytes[4] = rng.below(20) as u8,
            _ => {}
        }
    }
    bytes
}

fn unproven_datagram(rng: &mut Rng) -> Vec<u8> {
    let datagram = match rng.below(11) {
        0 => {
            let len = rng.below(1_600);
            rng.bytes(len)
        }
        1 => {
            let len = 2_000 + rng.below(1_500);
            rng.bytes(len)
        }
        2 => {
            let mut bytes = CONTROL_MAGIC.to_vec();
            bytes.push(rng.below(20) as u8);
            let len = rng.below(200);
            bytes.extend(rng.bytes(len));
            bytes
        }
        3 => any_signal(rng).encode(),
        4 => {
            let mut bytes = ControlSignal::JoinSlot {
                slot_id: SLOT,
                sender_id: rng.next() as u16,
                spake2_share: rng.fill(),
                version: rng.byte(),
            }
            .encode();
            if rng.below(2) == 0 {
                bytes.pop();
            }
            bytes
        }
        5 | 6 => {
            let signal = any_signal(rng);
            let cookie = if rng.below(2) == 0 {
                None
            } else {
                Some(rng.fill())
            };
            let sender_id = rng.next() as u16;
            let message_id = rng.next() as u32;
            chunks(&signal.encode(), &signal, sender_id, cookie, message_id).swap_remove(0)
        }
        7 => CookieFrame::Request {
            slot_id: rng.fill(),
            sender_id: rng.next() as u16,
        }
        .encode(),
        8 | 9 => {
            let other_room = rng.next() as u32;
            let other_sender = rng.next() as u16;
            let room_id = rng.pick(&[ROOM, STORM_ROOMS[0], STORM_ROOMS[1], other_room]);
            let sender_id = rng.pick(&[HOST, JOINER, STORM_SENDERS[0], other_sender]);
            let len = rng.below(1_200);
            let seq_num = rng.next() as u32;
            media(room_id, sender_id, seq_num, len)
        }
        _ => Vec::new(),
    };
    if rng.below(3) == 0 {
        mutate(rng, datagram)
    } else {
        datagram
    }
}

fn proven_datagrams(rng: &mut Rng, stormer: &Stormer) -> Vec<Vec<u8>> {
    match rng.below(8) {
        0..=4 => {
            let signal = storm_signal(rng);
            let mut message = signal.encode();
            if rng.below(6) == 0 {
                let pad = 1_100 + rng.below(1_000);
                let fill = rng.byte();
                message.resize(message.len() + pad, fill);
            }
            let message_id = rng.next() as u32;
            let mut parts = chunks(
                &message,
                &signal,
                stormer.sender_id,
                stormer.cookie,
                message_id,
            );
            match rng.below(4) {
                0 => parts.reverse(),
                1 if parts.len() > 1 => {
                    let gone = rng.below(parts.len());
                    parts.remove(gone);
                }
                _ => {}
            }
            parts
        }
        5 => {
            let signal = storm_signal(rng);
            let message_id = rng.next() as u32;
            let parts = chunks(
                &signal.encode(),
                &signal,
                stormer.sender_id,
                stormer.cookie,
                message_id,
            );
            vec![mutate(rng, parts[0].clone())]
        }
        _ => {
            let room_id = rng.pick(&STORM_ROOMS);
            let sender_id = rng.pick(&STORM_SENDERS);
            let len = rng.below(1_200);
            let seq_num = rng.next() as u32;
            vec![media(room_id, sender_id, seq_num, len)]
        }
    }
}

fn admitted_pair(relay: &Relay) -> (Peer, Peer) {
    let mut host = Peer::proven(relay, 0x7001);
    host.send(&ControlSignal::RegisterSlot {
        slot_id: SLOT,
        room_id: ROOM,
        sender_id: HOST,
        version: PROTOCOL_VERSION,
    });
    sleep(SETTLE);
    let mut joiner = Peer::proven(relay, 0x7002);
    joiner.send(&join(JOINER));
    assert!(matches!(
        host.expect("the join at the host"),
        ControlSignal::JoinSlot {
            sender_id: JOINER,
            ..
        }
    ));
    host.send(&reply(JOINER));
    assert_eq!(joiner.expect("the host's reply"), reply(JOINER));
    let confirm = ControlSignal::KeyConfirm {
        slot_id: SLOT,
        sender_id: JOINER,
        mac: [0x22; CONFIRM_MAC_LEN],
    };
    joiner.send(&confirm);
    assert_eq!(host.expect("the key confirm"), confirm);
    let welcome = ControlSignal::HostConfirm {
        slot_id: SLOT,
        target_sender_id: JOINER,
        host_sender_id: HOST,
        room_id: ROOM,
        epoch: 1,
        participant_count: 2,
        host_mac: [0x33; CONFIRM_MAC_LEN],
        wrapped_room_key: [0x33; WRAPPED_KEY_LEN],
    };
    host.send(&welcome);
    assert_eq!(joiner.expect("the host confirm"), welcome);
    (host, joiner)
}

fn join(sender_id: u16) -> ControlSignal {
    ControlSignal::JoinSlot {
        slot_id: SLOT,
        sender_id,
        spake2_share: [sender_id as u8; SPAKE2_SHARE_LEN],
        version: PROTOCOL_VERSION,
    }
}

fn reply(sender_id: u16) -> ControlSignal {
    ControlSignal::Spake2Reply {
        slot_id: SLOT,
        sender_id,
        spake2_share: [0x11; SPAKE2_SHARE_LEN],
    }
}

#[test]
fn a_storm_of_random_and_damaged_datagrams_leaves_the_relay_and_the_meeting_alone() {
    let mut rng = Rng(SEED);
    let mut relay = Relay::start();
    let (mut host, joiner) = admitted_pair(&relay);
    let pacer = Peer::proven(&relay, 0x7004);
    let mut stormers: Vec<Stormer> = (0..UNPROVEN_STORMERS)
        .map(|i| Stormer::unproven(&relay, 0x6000 + i as u16))
        .chain(STORM_SENDERS.iter().map(|&id| Stormer::proven(&relay, id)))
        .collect();

    for round in 0..ROUNDS {
        if round % ROUNDS_PER_BARRIER == 0 {
            pacer.barrier();
        }
        for stormer in &mut stormers {
            let datagrams = if stormer.cookie.is_some() {
                proven_datagrams(&mut rng, stormer)
            } else {
                vec![unproven_datagram(&mut rng)]
            };
            for datagram in &datagrams {
                stormer.send(datagram);
            }
        }
        for stormer in &mut stormers {
            stormer.drain();
        }
    }
    pacer.barrier();
    sleep(QUIET);
    for stormer in &mut stormers {
        stormer.drain();
    }

    assert!(relay.is_running(), "the relay survived the storm");
    let (unproven, proven) = stormers.split_at(UNPROVEN_STORMERS);
    for (i, stormer) in unproven.iter().enumerate() {
        assert!(
            stormer.got_bytes <= stormer.sent_bytes,
            "unproven socket {i} got {} bytes for {} sent",
            stormer.got_bytes,
            stormer.sent_bytes
        );
        assert!(stormer.got_datagrams <= stormer.sent_datagrams);
        assert_eq!(
            stormer.other_replies, 0,
            "unproven socket {i} got something other than a challenge or an update notice"
        );
        assert!(
            stormer.challenges <= stormer.challenges_due,
            "unproven socket {i} got {} challenges where {} were due",
            stormer.challenges,
            stormer.challenges_due
        );
        assert!(
            stormer.update_notices <= stormer.update_notices_due,
            "unproven socket {i} got {} update notices where {} were due",
            stormer.update_notices,
            stormer.update_notices_due
        );
        let due = stormer.challenges_due + stormer.update_notices_due;
        assert!(due > 0);
        assert!(
            (stormer.challenges + stormer.update_notices) * 10 >= due * 9,
            "unproven socket {i} got {} answers where {due} were due",
            stormer.challenges + stormer.update_notices
        );
    }
    let forwarded: usize = proven.iter().map(|s| s.other_replies).sum();
    assert!(
        forwarded > 0,
        "the proven sockets drove the relay's meeting state"
    );

    host.expect_nothing("storm traffic at the host");
    joiner.expect_nothing("storm traffic at the joiner");

    let from_host = media(ROOM, HOST, 7, 48);
    host.send_raw(&from_host);
    assert_eq!(joiner.recv_within(WAIT), Some(from_host));
    let from_joiner = media(ROOM, JOINER, 8, 48);
    joiner.send_raw(&from_joiner);
    assert_eq!(host.recv_within(WAIT), Some(from_joiner));

    host.send(&ControlSignal::RegisterSlot {
        slot_id: SLOT,
        room_id: ROOM,
        sender_id: HOST,
        version: PROTOCOL_VERSION,
    });
    sleep(SETTLE);
    let mut late = Peer::proven(&relay, 0x7003);
    late.send(&join(LATE_JOINER));
    assert!(matches!(
        host.expect("a new join after the storm"),
        ControlSignal::JoinSlot {
            sender_id: LATE_JOINER,
            ..
        }
    ));
    host.send(&reply(LATE_JOINER));
    assert_eq!(late.expect("the host's reply"), reply(LATE_JOINER));
    assert!(relay.is_running(), "the relay is still running");
}
