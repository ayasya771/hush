use core_crypto::{CONFIRM_MAC_LEN, SPAKE2_SHARE_LEN, WRAPPED_KEY_LEN};
use core_net::ControlSignal;
use std::net::{SocketAddr, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(3);
const QUIET: Duration = Duration::from_millis(400);
const SETTLE: Duration = Duration::from_millis(60);
const SLOT: [u8; 8] = [0x51, 0x07, 0x1d, 0x00, 0xaa, 0x42, 0x13, 0x37];
const ROOM: u32 = 0x00c0_ffee;
const HOST: u16 = 1;
const JOINER: u16 = 2;

struct Relay {
    child: Child,
    addr: SocketAddr,
}

impl Relay {
    fn start() -> Self {
        let probe = UdpSocket::bind("127.0.0.1:0").expect("a free local port");
        let addr = probe.local_addr().expect("local address");
        drop(probe);
        let child = Command::new(env!("CARGO_BIN_EXE_core-relay"))
            .arg(addr.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("the relay binary starts");
        let relay = Self { child, addr };
        let peer = relay.peer();
        let ping = ControlSignal::JoinSlot {
            slot_id: [0xee; 8],
            sender_id: 0xfffe,
            spake2_share: [2; SPAKE2_SHARE_LEN],
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            peer.send(&ping);
            if let Some(ControlSignal::SlotExpired { .. }) =
                peer.recv_within(Duration::from_millis(100))
            {
                return relay;
            }
        }
        panic!("the relay never answered on {addr}");
    }

    fn peer(&self) -> Peer {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("a local socket");
        Peer {
            socket,
            relay: self.addr,
        }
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
}

impl Peer {
    fn send(&self, signal: &ControlSignal) {
        self.socket
            .send_to(&signal.encode(), self.relay)
            .expect("local send");
    }

    fn recv_within(&self, limit: Duration) -> Option<ControlSignal> {
        let deadline = Instant::now() + limit;
        let mut buf = [0u8; 2048];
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
                    if let Ok(signal) = ControlSignal::decode(&buf[..len]) {
                        return Some(signal);
                    }
                }
                Ok(_) => {}
                Err(_) => return None,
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
}

fn join(sender_id: u16) -> ControlSignal {
    ControlSignal::JoinSlot {
        slot_id: SLOT,
        sender_id,
        spake2_share: [sender_id as u8; SPAKE2_SHARE_LEN],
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
    });
    assert_eq!(
        outsider.expect("the taken answer"),
        ControlSignal::SlotTaken { slot_id: SLOT }
    );
    host.send(&ControlSignal::RegisterSlot {
        slot_id: SLOT,
        room_id: ROOM,
        sender_id: HOST,
    });
    host.expect_silence("a refresh by the slot's own room");
    let joiner = pending_joiner(&relay, &host, JOINER);
    outsider.expect_silence("a join while another room claims the live slot");
    host.send(&reply(JOINER, 0x11));
    assert_eq!(joiner.expect("the reply"), reply(JOINER, 0x11));

    sleep(Duration::from_millis(12_500));
    let next_room = relay.peer();
    next_room.send(&ControlSignal::RegisterSlot {
        slot_id: SLOT,
        room_id: ROOM ^ 2,
        sender_id: 7,
    });
    next_room.expect_silence("a taken answer for a slot that went quiet");
    let late = relay.peer();
    late.send(&join(41));
    assert!(matches!(
        next_room.expect("the join at the slot's new room"),
        ControlSignal::JoinSlot { sender_id: 41, .. }
    ));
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
    second.send(&ControlSignal::RegisterSlot {
        slot_id: SLOT,
        room_id: ROOM,
        sender_id: 3,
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
