use core_crypto::{CONFIRM_MAC_LEN, MicroSfuHeader, SPAKE2_SHARE_LEN, WRAPPED_KEY_LEN};
use core_net::chunk::{COOKIE_LEN, Chunk, Route, split_message};
use core_net::cookie::{COOKIE_CHALLENGE_TYPE, COOKIE_FRAME_LEN, CookieFrame};
use core_net::relay_link::{RelayLink, route_slot};
use core_net::{CONTROL_MAGIC, ControlSignal, LEGACY_PROTOCOL_VERSION, PROTOCOL_VERSION};
use std::cell::RefCell;
use std::net::{SocketAddr, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, MutexGuard};
use std::thread::sleep;
use std::time::{Duration, Instant};

static SERIAL: Mutex<()> = Mutex::new(());

fn solo() -> MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

const WAIT: Duration = Duration::from_secs(12);
const QUIET: Duration = Duration::from_millis(600);
const SETTLE: Duration = Duration::from_millis(120);
const SLOT: [u8; 8] = [0x51, 0x07, 0x1d, 0x00, 0xaa, 0x42, 0x13, 0x37];
const ROOM: u32 = 0x00c0_ffee;
const HOST: u16 = 1;
const JOINER: u16 = 2;
const LIMIT_VARS: [&str; 5] = [
    "HUSH_RELAY_JOIN_BURST",
    "HUSH_RELAY_JOIN_REFILL_MS",
    "HUSH_RELAY_SLOT_BURST",
    "HUSH_RELAY_SLOT_REFILL_MS",
    "HUSH_RELAY_MAX_LIVE_SLOTS",
];
const SLOT_CAP_VAR: &str = "HUSH_RELAY_MAX_SLOTS";
const ROOMY_LIMITS: [(&str, &str); 2] = [
    ("HUSH_RELAY_JOIN_BURST", "100000"),
    ("HUSH_RELAY_SLOT_BURST", "100000"),
];
const NEVER_MS: &str = "3600000";

struct Relay {
    child: Child,
    addr: SocketAddr,
    _serial: MutexGuard<'static, ()>,
}

impl Relay {
    fn start() -> Self {
        Self::start_with(&[])
    }

    fn start_with(limits: &[(&str, &str)]) -> Self {
        let serial = solo();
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
        command.env_remove(SLOT_CAP_VAR);
        for (name, value) in ROOMY_LIMITS.iter().chain(limits) {
            command.env(name, value);
        }
        let child = command.spawn().expect("the relay binary starts");
        let relay = Self {
            child,
            addr,
            _serial: serial,
        };
        let peer = relay.unproven_peer();
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            peer.send_raw(&peer.link.borrow().cookie_request());
            if peer.recv_frame_within(Duration::from_millis(100)).is_some() {
                return relay;
            }
        }
        panic!("the relay never answered on {addr}");
    }

    fn unproven_peer(&self) -> Peer {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("a local socket");
        Peer {
            socket,
            relay: self.addr,
            link: RefCell::new(RelayLink::new(self.addr, 0x7000)),
            together: std::cell::RefCell::default(),
        }
    }

    fn peer(&self) -> Peer {
        let peer = self.unproven_peer();
        let request = peer.link.borrow().cookie_request();
        peer.send_raw(&request);
        let challenge = peer
            .recv_frame_within(WAIT)
            .expect("an answer to a cookie request");
        assert_eq!(challenge.len(), request.len());
        peer.link
            .borrow_mut()
            .on_challenge(self.addr, &challenge, Instant::now());
        assert!(peer.cookie().is_some(), "the peer holds a cookie");
        peer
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
    link: RefCell<RelayLink>,
    together: std::cell::RefCell<core_net::chunk::Reassembler>,
}

impl Peer {
    fn send(&self, signal: &ControlSignal) {
        let datagrams = self
            .link
            .borrow_mut()
            .datagrams(signal, Instant::now())
            .expect("a message that fits");
        for datagram in datagrams {
            self.send_raw(&datagram);
        }
    }

    fn send_message(
        &self,
        signal: &ControlSignal,
        message: &[u8],
        cookie: Option<[u8; COOKIE_LEN]>,
    ) {
        let route = Route {
            slot_id: route_slot(signal),
            sender_id: self.link.borrow().sender_id(),
            kind: message[4],
        };
        let message_id = 0x4000_0000 | (message.len() as u32);
        for datagram in
            split_message(route, message_id, cookie, message).expect("a message that fits")
        {
            self.send_raw(&datagram);
        }
    }

    fn send_raw(&self, bytes: &[u8]) {
        self.socket.send_to(bytes, self.relay).expect("local send");
    }

    fn cookie(&self) -> Option<[u8; COOKIE_LEN]> {
        self.link.borrow().cookie()
    }

    fn recv_frame_within(&self, limit: Duration) -> Option<Vec<u8>> {
        let deadline = Instant::now() + limit;
        let mut buf = [0u8; core_net::chunk::MAX_MESSAGE_BYTES];
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return None;
            }
            self.socket
                .set_read_timeout(Some(left))
                .expect("read timeout");
            match self.socket.recv_from(&mut buf) {
                Ok((len, from)) if from == self.relay => {
                    let Ok(chunk) = core_net::chunk::Chunk::decode(&buf[..len]) else {
                        return Some(buf[..len].to_vec());
                    };
                    let mut together = self.together.borrow_mut();
                    if let Some(whole) = together.accept(from, chunk, Instant::now()) {
                        return Some(whole);
                    }
                }
                Ok(_) => {}
                Err(_) => return None,
            }
        }
    }

    fn recv_within(&self, limit: Duration) -> Option<ControlSignal> {
        let deadline = Instant::now() + limit;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let frame = self.recv_frame_within(left)?;
            if let Ok(CookieFrame::Challenge { .. }) = CookieFrame::decode(&frame) {
                let resend =
                    self.link
                        .borrow_mut()
                        .on_challenge(self.relay, &frame, Instant::now());
                for datagram in resend {
                    self.send_raw(&datagram);
                }
                continue;
            }
            if let Ok(signal) = ControlSignal::decode(&frame) {
                return Some(signal);
            }
        }
    }

    fn expect(&self, what: &str) -> ControlSignal {
        self.recv_within(WAIT)
            .unwrap_or_else(|| panic!("expected {what}, got nothing"))
    }

    fn expect_silence(&self, what: &str) {
        if let Some(signal) = self.recv_within(QUIET) {
            panic!("{what}: unexpected {signal:?}");
        }
    }

    fn expect_no_frame(&self, what: &str) {
        if let Some(frame) = self.recv_frame_within(QUIET) {
            panic!("{what}: unexpected {} byte frame", frame.len());
        }
    }
}

fn join(sender_id: u16) -> ControlSignal {
    join_at(sender_id, PROTOCOL_VERSION)
}

fn join_at(sender_id: u16, version: u8) -> ControlSignal {
    ControlSignal::JoinSlot {
        slot_id: SLOT,
        sender_id,
        spake2_share: [sender_id as u8; SPAKE2_SHARE_LEN],
        version,
    }
}

fn without_version(signal: &ControlSignal) -> Vec<u8> {
    let mut bytes = signal.encode();
    bytes.pop();
    bytes
}

fn numbered_slot(tag: u8, n: u16) -> [u8; 8] {
    let [hi, lo] = n.to_be_bytes();
    [tag, 0x5e, 0x10, 0x75, 0, 0, hi, lo]
}

fn register_at(slot_id: [u8; 8], room_id: u32) -> ControlSignal {
    ControlSignal::RegisterSlot {
        slot_id,
        room_id,
        sender_id: HOST,
        version: PROTOCOL_VERSION,
    }
}

fn join_to(slot_id: [u8; 8], sender_id: u16) -> ControlSignal {
    ControlSignal::JoinSlot {
        slot_id,
        sender_id,
        spake2_share: [0x42; SPAKE2_SHARE_LEN],
        version: PROTOCOL_VERSION,
    }
}

fn reply(sender_id: u16, fill: u8) -> ControlSignal {
    ControlSignal::Spake2Reply {
        slot_id: SLOT,
        sender_id,
        spake2_share: [fill; SPAKE2_SHARE_LEN],
    }
}

fn key_confirm(sender_id: u16, fill: u8) -> ControlSignal {
    ControlSignal::KeyConfirm {
        slot_id: SLOT,
        sender_id,
        mac: [fill; CONFIRM_MAC_LEN],
    }
}

fn host_confirm(target_sender_id: u16, fill: u8) -> ControlSignal {
    ControlSignal::HostConfirm {
        slot_id: SLOT,
        target_sender_id,
        host_sender_id: HOST,
        room_id: ROOM,
        epoch: 1,
        participant_count: 2,
        host_mac: [fill; CONFIRM_MAC_LEN],
        wrapped_room_key: [fill; WRAPPED_KEY_LEN],
    }
}

fn auth_failed(sender_id: u16) -> ControlSignal {
    ControlSignal::AuthFailed {
        slot_id: SLOT,
        sender_id,
    }
}

fn registered_host(relay: &Relay) -> Peer {
    let host = relay.peer();
    host.send(&ControlSignal::RegisterSlot {
        slot_id: SLOT,
        room_id: ROOM,
        sender_id: HOST,
        version: PROTOCOL_VERSION,
    });
    sleep(SETTLE);
    host
}

fn pending_joiner(relay: &Relay, host: &Peer, sender_id: u16) -> Peer {
    let joiner = relay.peer();
    joiner.send(&join(sender_id));
    match host.expect("the join at the host") {
        ControlSignal::JoinSlot { sender_id: id, .. } if id == sender_id => {}
        other => panic!("host got {other:?} instead of the join"),
    }
    joiner
}

fn answered_joiner(relay: &Relay, host: &Peer, sender_id: u16) -> Peer {
    let joiner = pending_joiner(relay, host, sender_id);
    host.send(&reply(sender_id, 0x11));
    assert_eq!(joiner.expect("the host's reply"), reply(sender_id, 0x11));
    joiner
}

fn failed_attempt(relay: &Relay, host: &Peer, sender_id: u16) -> Peer {
    let guesser = answered_joiner(relay, host, sender_id);
    guesser.send(&key_confirm(sender_id, 0x44));
    assert_eq!(
        host.expect("the guesser's key confirm"),
        key_confirm(sender_id, 0x44)
    );
    host.send(&auth_failed(sender_id));
    guesser
}

#[test]
fn the_join_flow_still_works_through_the_relay() {
    let relay = Relay::start();
    let host = registered_host(&relay);
    let joiner = pending_joiner(&relay, &host, JOINER);

    joiner.send(&join(JOINER));
    assert!(matches!(
        host.expect("a repeated join"),
        ControlSignal::JoinSlot { .. }
    ));

    host.send(&reply(JOINER, 0x11));
    assert_eq!(joiner.expect("the host's reply"), reply(JOINER, 0x11));

    joiner.send(&key_confirm(JOINER, 0x22));
    assert_eq!(
        host.expect("the joiner's key confirm"),
        key_confirm(JOINER, 0x22)
    );

    host.send(&host_confirm(JOINER, 0x33));
    assert_eq!(
        joiner.expect("the host's confirm"),
        host_confirm(JOINER, 0x33)
    );

    let probe = ControlSignal::PunchProbe {
        room_id: ROOM,
        sender_id: HOST,
    };
    host.send(&probe);
    assert_eq!(joiner.expect("the host's probe as a member"), probe);
}

#[test]
fn a_different_endpoint_cannot_replace_a_pending_joiner() {
    let relay = Relay::start();
    let host = registered_host(&relay);
    let joiner = pending_joiner(&relay, &host, JOINER);
    let intruder = relay.peer();

    intruder.send(&join(JOINER));
    host.expect_silence("a replaced pending joiner");

    host.send(&reply(JOINER, 0x11));
    assert_eq!(
        joiner.expect("the original joiner's reply"),
        reply(JOINER, 0x11)
    );
    intruder.expect_silence("the reply to the intruder");
}

#[test]
fn only_the_broker_can_answer_a_joiner() {
    let relay = Relay::start();
    let host = registered_host(&relay);
    let joiner = pending_joiner(&relay, &host, JOINER);
    let outsider = relay.peer();

    outsider.send(&reply(JOINER, 0x66));
    joiner.expect_silence("a reply forged by an outsider");

    outsider.send(&reply(0x0077, 0x66));
    joiner.expect_silence("a reply for an unknown joiner");

    host.send(&reply(JOINER, 0x11));
    assert_eq!(
        joiner.expect("the real reply after the forgeries"),
        reply(JOINER, 0x11)
    );
    joiner.send(&key_confirm(JOINER, 0x22));
    assert!(matches!(
        host.expect("the key confirm"),
        ControlSignal::KeyConfirm { .. }
    ));

    outsider.send(&host_confirm(JOINER, 0x66));
    joiner.expect_silence("a host confirm forged by an outsider");

    host.send(&host_confirm(JOINER, 0x33));
    assert_eq!(
        joiner.expect("the real host confirm"),
        host_confirm(JOINER, 0x33)
    );
}

#[test]
fn only_the_joiner_can_confirm_its_key() {
    let relay = Relay::start();
    let host = registered_host(&relay);
    let joiner = pending_joiner(&relay, &host, JOINER);
    let outsider = relay.peer();

    joiner.send(&key_confirm(JOINER, 0x22));
    host.expect_silence("a key confirm before the host answered");

    host.send(&reply(JOINER, 0x11));
    assert_eq!(joiner.expect("the host's reply"), reply(JOINER, 0x11));

    outsider.send(&key_confirm(JOINER, 0x66));
    host.expect_silence("a key confirm forged by an outsider");

    outsider.send(&key_confirm(0x0077, 0x66));
    host.expect_silence("a key confirm for an unknown joiner");

    joiner.send(&key_confirm(JOINER, 0x22));
    assert_eq!(
        host.expect("the joiner's own key confirm"),
        key_confirm(JOINER, 0x22)
    );
}

#[test]
fn failed_attempts_lock_the_slot_and_an_outsider_cannot_unlock_it() {
    let relay = Relay::start();
    let host = registered_host(&relay);
    let mut last = None;
    for sender_id in 10..13u16 {
        last = Some(failed_attempt(&relay, &host, sender_id));
    }
    let last = last.expect("three guessers");
    assert_eq!(
        last.expect("the lock after the third failure"),
        ControlSignal::SlotLocked { slot_id: SLOT }
    );

    let outsider = relay.peer();
    outsider.send(&host_confirm(12, 0x66));
    outsider.send(&host_confirm(JOINER, 0x66));
    outsider.send(&ControlSignal::RegisterSlot {
        slot_id: SLOT,
        room_id: ROOM ^ 1,
        sender_id: 0x0bad,
        version: PROTOCOL_VERSION,
    });
    assert_eq!(
        outsider.expect("the taken answer"),
        ControlSignal::SlotTaken { slot_id: SLOT }
    );

    let next = relay.peer();
    next.send(&join(20));
    assert_eq!(
        next.expect("the lock to stay"),
        ControlSignal::SlotLocked { slot_id: SLOT }
    );
    host.expect_silence("a join through a locked slot");
    outsider.expect_silence("a join sent to an outsider who re-registered the slot");
}

#[test]
fn a_live_slot_stays_with_its_room_and_a_dead_one_can_be_reused() {
    let relay = Relay::start();
    let host = registered_host(&relay);
    let outsider = relay.peer();
    outsider.send(&ControlSignal::RegisterSlot {
        slot_id: SLOT,
        room_id: ROOM ^ 1,
        sender_id: 0x0bad,
        version: PROTOCOL_VERSION,
    });
    assert_eq!(
        outsider.expect("the taken answer"),
        ControlSignal::SlotTaken { slot_id: SLOT }
    );
    host.send(&ControlSignal::RegisterSlot {
        slot_id: SLOT,
        room_id: ROOM,
        sender_id: HOST,
        version: PROTOCOL_VERSION,
    });
    host.expect_silence("a refresh by the slot's own room");
    let joiner = pending_joiner(&relay, &host, JOINER);
    outsider.expect_silence("a join while another room claims the live slot");
    host.send(&reply(JOINER, 0x11));
    assert_eq!(joiner.expect("the reply"), reply(JOINER, 0x11));

    let next_room = relay.peer();
    let late = relay.peer();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        sleep(Duration::from_millis(500));
        next_room.send(&ControlSignal::RegisterSlot {
            slot_id: SLOT,
            room_id: ROOM ^ 2,
            sender_id: 7,
            version: PROTOCOL_VERSION,
        });
        late.send(&join(41));
        let mut taken = false;
        let mut joined = false;
        let read_deadline = Instant::now() + Duration::from_millis(500);
        while Instant::now() < read_deadline {
            match next_room.recv_within(Duration::from_millis(200)) {
                Some(ControlSignal::SlotTaken { slot_id }) if slot_id == SLOT => taken = true,
                Some(ControlSignal::JoinSlot { sender_id: 41, .. }) => {
                    joined = true;
                    break;
                }
                Some(_) => {}
                None => {}
            }
        }
        assert!(
            !taken || !joined,
            "the slot cannot be live and free at once"
        );
        if joined {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the quiet slot was never released"
        );
    }
}

#[test]
fn an_outsider_cannot_lock_or_burn_a_slot() {
    let relay = Relay::start();
    let host = registered_host(&relay);
    let joiner = answered_joiner(&relay, &host, JOINER);
    let outsider = relay.peer();

    for _ in 0..3 {
        outsider.send(&auth_failed(JOINER));
    }
    joiner.expect_silence("a lock forged by an outsider");
    let second = pending_joiner(&relay, &host, 30);
    second.expect_silence("the slot after forged failures");

    outsider.send(&ControlSignal::BurnSlot { slot_id: SLOT });
    sleep(SETTLE);
    let third = pending_joiner(&relay, &host, 31);
    third.expect_silence("the slot after a forged burn");

    joiner.send(&key_confirm(JOINER, 0x22));
    assert_eq!(
        host.expect("the first joiner's key confirm after the forgeries"),
        key_confirm(JOINER, 0x22)
    );

    host.send(&ControlSignal::BurnSlot { slot_id: SLOT });
    sleep(SETTLE);
    let late = relay.peer();
    late.send(&join(40));
    assert_eq!(
        late.expect("the host's own burn to work"),
        ControlSignal::SlotExpired { slot_id: SLOT }
    );
}

#[test]
fn a_retried_join_stays_with_the_host_that_answered() {
    let relay = Relay::start();
    let first = registered_host(&relay);
    let second = relay.peer();

    second.send(&join(3));
    assert!(matches!(
        first.expect("the first host receives the join"),
        ControlSignal::JoinSlot { sender_id: 3, .. }
    ));
    first.send(&reply(3, 0x11));
    assert_eq!(second.expect("the first host's reply"), reply(3, 0x11));
    second.send(&key_confirm(3, 0x22));
    assert_eq!(
        first.expect("the second member's key confirm"),
        key_confirm(3, 0x22)
    );
    first.send(&host_confirm(3, 0x33));
    assert_eq!(
        second.expect("the first host's confirm"),
        host_confirm(3, 0x33)
    );

    second.send(&ControlSignal::RegisterSlot {
        slot_id: SLOT,
        room_id: ROOM,
        sender_id: 3,
        version: PROTOCOL_VERSION,
    });
    sleep(SETTLE);

    let joiner = pending_joiner(&relay, &second, JOINER);
    second.send(&reply(JOINER, 0x11));
    assert_eq!(joiner.expect("the reply"), reply(JOINER, 0x11));

    joiner.send(&join(JOINER));
    assert!(matches!(
        second.expect("the retried join at the host that answered"),
        ControlSignal::JoinSlot {
            sender_id: JOINER,
            ..
        }
    ));
    first.expect_silence("a retried join sent to another host");

    joiner.send(&key_confirm(JOINER, 0x22));
    assert_eq!(
        second.expect("the key confirm at the host that answered"),
        key_confirm(JOINER, 0x22)
    );
    first.expect_silence("a key confirm sent to another host");
}

#[test]
fn a_cookie_holder_cannot_register_or_replace_an_existing_room_member() {
    let relay = Relay::start();
    let host = registered_host(&relay);
    let outsider = relay.peer();

    outsider.send(&ControlSignal::RegisterSlot {
        slot_id: numbered_slot(0xee, 1),
        room_id: ROOM,
        sender_id: HOST,
        version: PROTOCOL_VERSION,
    });
    assert_eq!(
        outsider.expect("a registration from an unknown endpoint"),
        ControlSignal::SlotTaken {
            slot_id: numbered_slot(0xee, 1)
        }
    );

    outsider.send(&ControlSignal::RegisterSlot {
        slot_id: SLOT,
        room_id: ROOM,
        sender_id: 0x7777,
        version: PROTOCOL_VERSION,
    });
    assert_eq!(
        outsider.expect("an unregistered sender ID cannot claim the slot"),
        ControlSignal::SlotTaken { slot_id: SLOT }
    );

    let joiner = pending_joiner(&relay, &host, JOINER);
    host.send(&reply(JOINER, 0x11));
    assert_eq!(
        joiner.expect("the legitimate host remains the broker"),
        reply(JOINER, 0x11)
    );
    joiner.send(&key_confirm(JOINER, 0x22));
    assert_eq!(
        host.expect("the joiner's key confirm"),
        key_confirm(JOINER, 0x22)
    );
    host.send(&host_confirm(JOINER, 0x33));
    assert_eq!(
        joiner.expect("the legitimate host's confirm"),
        host_confirm(JOINER, 0x33)
    );
    host.send(&ControlSignal::PunchProbe {
        room_id: ROOM,
        sender_id: HOST,
    });
    assert_eq!(
        joiner.expect("the host remains in the room"),
        ControlSignal::PunchProbe {
            room_id: ROOM,
            sender_id: HOST
        }
    );
}

#[test]
fn a_joiner_on_another_version_is_told_to_update_and_the_host_never_sees_it() {
    let relay = Relay::start();
    let host = registered_host(&relay);
    let newer = relay.peer();
    for sender_id in 50..54u16 {
        newer.send(&join_at(sender_id, PROTOCOL_VERSION + 1));
        assert_eq!(
            newer.expect("the update answer"),
            ControlSignal::UpdateNeeded {
                slot_id: SLOT,
                sender_id,
                version: PROTOCOL_VERSION,
            }
        );
    }
    host.expect_silence("a join from another version");

    let joiner = pending_joiner(&relay, &host, JOINER);
    host.send(&reply(JOINER, 0x11));
    assert_eq!(
        joiner.expect("a same-version join after four mismatches"),
        reply(JOINER, 0x11)
    );
}

#[test]
fn a_message_without_the_version_byte_still_counts_as_version_zero() {
    let relay = Relay::start();
    let old_host = relay.peer();
    let old_register = ControlSignal::RegisterSlot {
        slot_id: SLOT,
        room_id: ROOM,
        sender_id: HOST,
        version: LEGACY_PROTOCOL_VERSION,
    };
    old_host.send_message(
        &old_register,
        &without_version(&old_register),
        old_host.cookie(),
    );
    sleep(SETTLE);

    let new_joiner = relay.peer();
    new_joiner.send(&join(JOINER));
    assert_eq!(
        new_joiner.expect("the update answer for an old host"),
        ControlSignal::UpdateNeeded {
            slot_id: SLOT,
            sender_id: JOINER,
            version: LEGACY_PROTOCOL_VERSION,
        }
    );

    let old_joiner = relay.peer();
    let old_join = join_at(70, LEGACY_PROTOCOL_VERSION);
    old_joiner.send_message(&old_join, &without_version(&old_join), old_joiner.cookie());
    assert_eq!(
        old_host.expect("an old join forwarded to the old host"),
        old_join
    );
}

#[test]
fn apps_that_send_bare_frames_are_told_to_update_and_get_nothing_else() {
    let relay = Relay::start();
    let host = registered_host(&relay);
    let old_app = relay.unproven_peer();

    for version in [
        LEGACY_PROTOCOL_VERSION,
        PROTOCOL_VERSION - 1,
        PROTOCOL_VERSION + 1,
    ] {
        old_app.send_raw(&join_at(80, version).encode());
        assert_eq!(
            old_app.expect("the update answer to a bare join"),
            ControlSignal::UpdateNeeded {
                slot_id: SLOT,
                sender_id: 80,
                version: PROTOCOL_VERSION,
            }
        );
    }
    old_app.send_raw(&without_version(&join_at(81, LEGACY_PROTOCOL_VERSION)));
    assert_eq!(
        old_app.expect("the update answer to a join without a version"),
        ControlSignal::UpdateNeeded {
            slot_id: SLOT,
            sender_id: 81,
            version: PROTOCOL_VERSION,
        }
    );
    host.expect_silence("a bare join from an old app");

    old_app.send_raw(&join(82).encode());
    old_app.expect_no_frame("a bare join at the current version");
    host.expect_silence("a bare join at the current version");

    old_app.send_raw(&reply(JOINER, 0x66).encode());
    old_app.send_raw(&ControlSignal::BurnSlot { slot_id: SLOT }.encode());
    for version in [
        LEGACY_PROTOCOL_VERSION,
        PROTOCOL_VERSION - 1,
        PROTOCOL_VERSION,
    ] {
        old_app.send_raw(
            &ControlSignal::RegisterSlot {
                slot_id: numbered_slot(0xd0, u16::from(version)),
                room_id: ROOM ^ 0x100,
                sender_id: HOST,
                version,
            }
            .encode(),
        );
    }
    old_app.expect_no_frame("bare frames other than joins");
    sleep(SETTLE);

    let joiner = relay.peer();
    for version in [
        LEGACY_PROTOCOL_VERSION,
        PROTOCOL_VERSION - 1,
        PROTOCOL_VERSION,
    ] {
        let slot_id = numbered_slot(0xd0, u16::from(version));
        joiner.send(&join_to(slot_id, 83));
        assert_eq!(
            joiner.expect("no slot from a bare registration"),
            ControlSignal::SlotExpired { slot_id }
        );
    }
    let still_open = pending_joiner(&relay, &host, JOINER);
    still_open.expect_silence("the slot after a bare burn");
}

#[test]
fn only_the_broker_can_tell_a_pending_joiner_to_update() {
    let relay = Relay::start();
    let host = registered_host(&relay);
    let joiner = pending_joiner(&relay, &host, JOINER);
    let notice = ControlSignal::UpdateNeeded {
        slot_id: SLOT,
        sender_id: JOINER,
        version: PROTOCOL_VERSION + 1,
    };

    let outsider = relay.peer();
    outsider.send(&notice);
    joiner.expect_silence("an update notice forged by an outsider");

    host.send(&notice);
    assert_eq!(joiner.expect("the host's update notice"), notice);
    host.send(&notice);
    joiner.expect_silence("a second notice after the join was dropped");
}

#[test]
fn one_address_runs_out_of_joins_and_stays_out() {
    let relay = Relay::start_with(&[
        ("HUSH_RELAY_JOIN_BURST", "200"),
        ("HUSH_RELAY_JOIN_REFILL_MS", NEVER_MS),
    ]);
    let prober = relay.peer();
    for n in 0..250u16 {
        prober.send(&join_to(numbered_slot(0xa0, n), n));
        if n % 25 == 24 {
            sleep(Duration::from_millis(5));
        }
    }
    let mut answered = 0;
    while let Some(signal) = prober.recv_within(QUIET) {
        assert!(
            matches!(signal, ControlSignal::SlotExpired { .. }),
            "unexpected {signal:?}"
        );
        answered += 1;
    }
    assert!(
        (100..=200).contains(&answered),
        "{answered} joins answered out of a budget of 200"
    );

    let same_address = relay.peer();
    same_address.send(&join_to(numbered_slot(0xa0, 9_999), 9_999));
    same_address.expect_silence("a join from an address whose budget ran out");
}

#[test]
fn one_address_can_only_open_so_many_new_slots_and_refreshes_are_free() {
    let relay = Relay::start_with(&[
        ("HUSH_RELAY_SLOT_BURST", "4"),
        ("HUSH_RELAY_SLOT_REFILL_MS", NEVER_MS),
    ]);
    let host = relay.peer();
    for n in 0..6u16 {
        host.send(&register_at(numbered_slot(0xb0, n), ROOM + u32::from(n)));
    }
    sleep(SETTLE);
    for _ in 0..3 {
        for n in 0..4u16 {
            host.send(&register_at(numbered_slot(0xb0, n), ROOM + u32::from(n)));
        }
    }
    sleep(SETTLE);

    let joiner = relay.peer();
    for n in 0..6u16 {
        joiner.send(&join_to(numbered_slot(0xb0, n), 100 + n));
        if n < 4 {
            match host.expect("a join at an opened slot") {
                ControlSignal::JoinSlot { sender_id, .. } if sender_id == 100 + n => {}
                other => panic!("host got {other:?} instead of join {n}"),
            }
        } else {
            assert_eq!(
                joiner.expect("no slot past the budget"),
                ControlSignal::SlotExpired {
                    slot_id: numbered_slot(0xb0, n)
                }
            );
        }
    }
}

#[test]
fn the_live_slot_cap_frees_up_when_a_slot_goes_away() {
    let relay = Relay::start_with(&[("HUSH_RELAY_MAX_LIVE_SLOTS", "3")]);
    let host = relay.peer();
    for n in 0..5u16 {
        host.send(&register_at(numbered_slot(0xc0, n), ROOM + u32::from(n)));
    }
    sleep(SETTLE);
    let joiner = relay.peer();
    for n in 0..5u16 {
        joiner.send(&join_to(numbered_slot(0xc0, n), 200 + n));
        if n < 3 {
            assert!(matches!(
                host.expect("a join at a slot under the cap"),
                ControlSignal::JoinSlot { .. }
            ));
        } else {
            assert_eq!(
                joiner.expect("no slot over the cap"),
                ControlSignal::SlotExpired {
                    slot_id: numbered_slot(0xc0, n)
                }
            );
        }
    }

    host.send(&ControlSignal::BurnSlot {
        slot_id: numbered_slot(0xc0, 0),
    });
    sleep(Duration::from_millis(5_600));
    host.send(&register_at(numbered_slot(0xc0, 4), ROOM + 4));
    sleep(SETTLE);
    joiner.send(&join_to(numbered_slot(0xc0, 4), 299));
    assert!(matches!(
        host.expect("a join at the slot opened after the burn"),
        ControlSignal::JoinSlot { sender_id: 299, .. }
    ));
}

#[test]
fn the_global_slot_cap_stops_new_slots_from_any_source() {
    let relay = Relay::start_with(&[(SLOT_CAP_VAR, "2")]);
    let first = relay.peer();
    let second = relay.peer();
    let third = relay.peer();
    first.send(&register_at(numbered_slot(0xd0, 0), ROOM));
    second.send(&register_at(numbered_slot(0xd0, 1), ROOM + 1));
    third.send(&register_at(numbered_slot(0xd0, 2), ROOM + 2));
    sleep(SETTLE);

    let joiner = relay.peer();
    joiner.send(&join_to(numbered_slot(0xd0, 0), 301));
    assert!(matches!(
        first.expect("a join at the first slot"),
        ControlSignal::JoinSlot { .. }
    ));
    joiner.send(&join_to(numbered_slot(0xd0, 1), 302));
    assert!(matches!(
        second.expect("a join at the second slot"),
        ControlSignal::JoinSlot { .. }
    ));
    joiner.send(&join_to(numbered_slot(0xd0, 2), 303));
    assert_eq!(
        joiner.expect("no slot past the global cap"),
        ControlSignal::SlotExpired {
            slot_id: numbered_slot(0xd0, 2)
        }
    );
}

fn media(sender_id: u16, seq_num: u32) -> Vec<u8> {
    let mut packet = MicroSfuHeader {
        room_id: ROOM,
        sender_id,
        stream_tier: 0,
        media_kind: 1,
        seq_num,
    }
    .to_bytes()
    .to_vec();
    packet.resize(packet.len() + 48, 0xee);
    packet
}

fn admitted_pair(relay: &Relay) -> (Peer, Peer) {
    let host = registered_host(relay);
    let joiner = answered_joiner(relay, &host, JOINER);
    joiner.send(&key_confirm(JOINER, 0x22));
    assert!(matches!(
        host.expect("the key confirm"),
        ControlSignal::KeyConfirm { .. }
    ));
    host.send(&host_confirm(JOINER, 0x33));
    assert_eq!(
        joiner.expect("the host confirm"),
        host_confirm(JOINER, 0x33)
    );
    (host, joiner)
}

#[test]
fn a_chunk_without_a_cookie_is_challenged_and_not_acted_on_until_it_is_resent() {
    let relay = Relay::start();
    let newcomer = relay.unproven_peer();
    newcomer.send(&register_at(SLOT, ROOM));
    let frame = newcomer
        .recv_frame_within(WAIT)
        .expect("a challenge for a chunk without a cookie");
    assert_eq!(frame.len(), COOKIE_FRAME_LEN);
    assert_eq!(frame[..4], CONTROL_MAGIC);
    assert_eq!(frame[4], COOKIE_CHALLENGE_TYPE);
    let Ok(CookieFrame::Challenge {
        slot_id, sender_id, ..
    }) = CookieFrame::decode(&frame)
    else {
        panic!("not a challenge");
    };
    assert_eq!(slot_id, SLOT);
    assert_eq!(sender_id, newcomer.link.borrow().sender_id());

    let early = relay.peer();
    early.send(&join(40));
    assert_eq!(
        early.expect("no slot from an unproven address"),
        ControlSignal::SlotExpired { slot_id: SLOT }
    );

    let resend = newcomer
        .link
        .borrow_mut()
        .on_challenge(relay.addr, &frame, Instant::now());
    assert_eq!(resend.len(), 1);
    for datagram in resend {
        newcomer.send_raw(&datagram);
    }
    sleep(SETTLE);
    let joiner = relay.peer();
    joiner.send(&join(JOINER));
    assert!(matches!(
        newcomer.expect("the join once the address is proven"),
        ControlSignal::JoinSlot {
            sender_id: JOINER,
            ..
        }
    ));
}

#[test]
fn a_cookie_only_works_from_the_address_it_was_given_to() {
    let relay = Relay::start();
    let owner = relay.peer();
    let register = register_at(SLOT, ROOM);
    let thief = relay.unproven_peer();
    for cookie in [owner.cookie(), Some([0x42; COOKIE_LEN])] {
        thief.send_message(&register, &register.encode(), cookie);
        let frame = thief
            .recv_frame_within(WAIT)
            .expect("a challenge for a cookie from elsewhere");
        assert!(matches!(
            CookieFrame::decode(&frame),
            Ok(CookieFrame::Challenge { .. })
        ));
    }
    sleep(SETTLE);
    let joiner = relay.peer();
    joiner.send(&join(JOINER));
    assert_eq!(
        joiner.expect("no slot from a borrowed or made-up cookie"),
        ControlSignal::SlotExpired { slot_id: SLOT }
    );

    owner.send(&register);
    sleep(SETTLE);
    let second = relay.peer();
    second.send(&join(31));
    assert!(matches!(
        owner.expect("the join at the cookie's own address"),
        ControlSignal::JoinSlot { sender_id: 31, .. }
    ));
}

#[test]
fn the_relay_never_answers_with_more_bytes_than_it_got() {
    let relay = Relay::start();
    let stranger = relay.unproven_peer();
    let burn = ControlSignal::BurnSlot { slot_id: SLOT };
    let stub = [
        CONTROL_MAGIC[0],
        CONTROL_MAGIC[1],
        CONTROL_MAGIC[2],
        CONTROL_MAGIC[3],
        5,
    ];
    stranger.send_message(&burn, &stub, None);
    stranger.expect_no_frame("a 30 byte chunk without a cookie");
    let mut short_request = stranger.link.borrow().cookie_request();
    short_request.pop();
    stranger.send_raw(&short_request);
    stranger.expect_no_frame("a cookie request one byte short");

    let request = stranger.link.borrow().cookie_request();
    stranger.send_raw(&request);
    let answer = stranger
        .recv_frame_within(WAIT)
        .expect("an answer to a whole request");
    assert!(answer.len() <= request.len());

    for signal in [
        register_at(SLOT, ROOM),
        join(JOINER),
        burn,
        ControlSignal::PunchProbe {
            room_id: ROOM,
            sender_id: HOST,
        },
    ] {
        let datagrams = RelayLink::new(relay.addr, 0x7001)
            .datagrams(&signal, Instant::now())
            .expect("a message that fits");
        for datagram in &datagrams {
            stranger.send_raw(datagram);
            let challenge = stranger
                .recv_frame_within(WAIT)
                .expect("a challenge for a chunk without a cookie");
            assert!(challenge.len() <= datagram.len(), "{signal:?}");
        }
    }
}

#[test]
fn media_only_flows_between_members_and_never_makes_one() {
    let relay = Relay::start();
    let (host, joiner) = admitted_pair(&relay);

    let from_joiner = media(JOINER, 1);
    joiner.send_raw(&from_joiner);
    assert_eq!(host.recv_frame_within(WAIT), Some(from_joiner));
    let from_host = media(HOST, 2);
    host.send_raw(&from_host);
    assert_eq!(joiner.recv_frame_within(WAIT), Some(from_host));

    let outsider = relay.peer();
    outsider.send_raw(&media(0x0bad, 3));
    host.expect_no_frame("media from an address that never joined");
    joiner.expect_no_frame("media from an address that never joined");
    let after_outsider = media(HOST, 4);
    host.send_raw(&after_outsider);
    assert_eq!(joiner.recv_frame_within(WAIT), Some(after_outsider));
    outsider.expect_no_frame("room media for an address that only sent media");

    let impostor = relay.peer();
    impostor.send_raw(&media(JOINER, 5));
    host.expect_no_frame("media with the joiner's id from another address");
    let after_impostor = media(HOST, 6);
    host.send_raw(&after_impostor);
    assert_eq!(
        joiner.recv_frame_within(WAIT),
        Some(after_impostor),
        "the joiner keeps its place"
    );
    impostor.expect_no_frame("room media for an impostor");
}

#[test]
fn a_message_in_two_chunks_is_put_back_together() {
    let relay = Relay::start();
    let host = registered_host(&relay);
    let joiner = relay.peer();
    let whole = join(JOINER);
    let mut padded = whole.encode();
    padded.resize(padded.len() + 1_400, 0x99);
    let route = Route {
        slot_id: SLOT,
        sender_id: joiner.link.borrow().sender_id(),
        kind: padded[4],
    };
    let halves = split_message(route, 9, joiner.cookie(), &padded).expect("two chunks");
    assert_eq!(halves.len(), 2);
    assert!(halves.iter().all(|half| Chunk::decode(half).is_ok()));

    joiner.send_raw(&halves[1]);
    host.expect_no_frame("half of a message");
    joiner.send_raw(&halves[0]);
    assert_eq!(
        host.recv_frame_within(WAIT),
        Some(whole.encode()),
        "the host gets the join without the padding"
    );
}

fn v3_init() -> ControlSignal {
    ControlSignal::PakeInit {
        slot_id: SLOT,
        room_id: 0,
        sender_id: JOINER,
        target_sender_id: 0,
        payload: vec![0x11; 99],
    }
}

fn v3_response(fill: u8) -> ControlSignal {
    ControlSignal::PakeResp {
        slot_id: SLOT,
        room_id: ROOM,
        sender_id: HOST,
        target_sender_id: JOINER,
        payload: vec![fill; 1759],
    }
}

fn v3_finish() -> ControlSignal {
    ControlSignal::PakeFin {
        slot_id: SLOT,
        room_id: ROOM,
        sender_id: JOINER,
        target_sender_id: HOST,
        payload: vec![0x33; 1600],
    }
}

fn v3_key_package() -> ControlSignal {
    ControlSignal::KeyPackage {
        slot_id: SLOT,
        room_id: ROOM,
        sender_id: JOINER,
        target_sender_id: HOST,
        payload: vec![0x44; 5000],
    }
}

fn v3_welcome() -> ControlSignal {
    ControlSignal::Welcome {
        slot_id: SLOT,
        room_id: ROOM,
        sender_id: HOST,
        target_sender_id: JOINER,
        payload: vec![0x55; 7000],
    }
}

fn v3_commit(sender_id: u16, fill: u8) -> ControlSignal {
    ControlSignal::Commit {
        slot_id: SLOT,
        room_id: ROOM,
        sender_id,
        target_sender_id: 0,
        payload: vec![fill; 2500],
    }
}

fn send_v3(peer: &Peer, signal: &ControlSignal, chunks: usize) {
    let datagrams = peer
        .link
        .borrow_mut()
        .datagrams(signal, Instant::now())
        .expect("a v3 message that fits");
    assert_eq!(datagrams.len(), chunks, "{signal:?}");
    for datagram in datagrams {
        peer.send_raw(&datagram);
    }
}

fn admit_v3_pair(host: &Peer, joiner: &Peer) {
    let init = v3_init();
    send_v3(joiner, &init, 1);
    assert_eq!(host.expect("v3 init"), init);
    let response = v3_response(0x22);
    send_v3(host, &response, 2);
    assert_eq!(joiner.expect("v3 response"), response);
    let finish = v3_finish();
    send_v3(joiner, &finish, 2);
    assert_eq!(host.expect("v3 finish"), finish);
    let key_package = v3_key_package();
    send_v3(joiner, &key_package, 5);
    assert_eq!(host.expect("v3 key package"), key_package);
    let welcome = v3_welcome();
    send_v3(host, &welcome, 7);
    assert_eq!(joiner.expect("v3 welcome"), welcome);
}

#[test]
fn v3_frames_cross_the_relay_and_commits_require_member_sources() {
    let relay = Relay::start();
    let host = registered_host(&relay);
    let joiner = relay.peer();
    admit_v3_pair(&host, &joiner);

    let from_host = v3_commit(HOST, 0x61);
    send_v3(&host, &from_host, 3);
    assert_eq!(joiner.expect("host commit"), from_host);
    let from_joiner = v3_commit(JOINER, 0x62);
    send_v3(&joiner, &from_joiner, 3);
    assert_eq!(host.expect("joiner commit"), from_joiner);
    joiner.expect_silence("a commit is not echoed to its sender");

    let outsider = relay.peer();
    send_v3(&outsider, &v3_commit(JOINER, 0x66), 3);
    host.expect_silence("a commit with a member id from the wrong source");
    joiner.expect_silence("an outsider does not receive room commits");

    let still_host = v3_commit(HOST, 0x63);
    send_v3(&host, &still_host, 3);
    assert_eq!(joiner.expect("commit after the forgery"), still_host);
}

#[test]
fn v3_only_the_broker_can_answer_and_early_packages_do_not_forward() {
    let relay = Relay::start();
    let host = registered_host(&relay);
    let joiner = relay.peer();
    let outsider = relay.peer();

    let init = v3_init();
    send_v3(&joiner, &init, 1);
    assert_eq!(host.expect("v3 init before a forged response"), init);
    send_v3(&outsider, &v3_response(0x66), 2);
    joiner.expect_silence("a v3 response from an outsider");
    send_v3(&joiner, &v3_key_package(), 5);
    host.expect_silence("a key package before the broker answered");

    let response = v3_response(0x22);
    send_v3(&host, &response, 2);
    assert_eq!(joiner.expect("the broker's v3 response"), response);
    let finish = v3_finish();
    send_v3(&joiner, &finish, 2);
    assert_eq!(host.expect("v3 finish after the response"), finish);
    let key_package = v3_key_package();
    send_v3(&joiner, &key_package, 5);
    assert_eq!(
        host.expect("v3 key package after the response"),
        key_package
    );
}

#[test]
fn a_member_carries_media_for_someone_the_relay_does_not_know() {
    let relay = Relay::start();
    let (host, joiner) = admitted_pair(&relay);
    let from_far_away = media(0x0777, 1);
    host.send_raw(&from_far_away);
    joiner.expect_no_frame("media carried to someone who never spoke here");
    let own = media(JOINER, 1);
    joiner.send_raw(&own);
    assert_eq!(host.recv_frame_within(WAIT), Some(own.clone()));
    host.send_raw(&from_far_away);
    assert_eq!(joiner.recv_frame_within(WAIT), Some(from_far_away));
    host.expect_no_frame("media it carried itself");
    host.send_raw(&own);
    joiner.expect_no_frame("its own media coming back");
    host.expect_no_frame("media going round in a circle");
}

#[test]
fn a_message_longer_than_any_packet_crosses_the_relay() {
    let relay = Relay::start();
    let host = registered_host(&relay);
    let joiner = relay.peer();
    admit_v3_pair(&host, &joiner);
    let long = ControlSignal::Commit {
        slot_id: SLOT,
        room_id: ROOM,
        sender_id: HOST,
        target_sender_id: 0,
        payload: vec![0x71; 90_000],
    };
    send_v3(&host, &long, 78);
    assert_eq!(joiner.expect("a commit of 90,000 bytes"), long);
}
