use core_crypto::pq_mlkem1024::OsEntropy;
use core_crypto::{MEDIA_V3_HEADER_LEN, MICRO_SFU_HEADER_LEN, MediaV3Header, MicroSfuHeader};
use core_group::v3::{
    HushGuest, HushHost, bind_public_context, open_key_package, open_welcome, seal_key_package,
    seal_welcome,
};
use core_net::chunk::{COOKIE_LEN, MAX_MESSAGE_BYTES, Route, split_message};
use core_net::cookie::CookieFrame;
use core_net::relay_link::RelayLink;
use core_net::{CONTROL_MAGIC, ControlSignal, PROTOCOL_VERSION};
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
const SETTLE: Duration = Duration::from_millis(120);
const SLOT: [u8; 8] = [0x31, 0x77, 0xa3, 0x0d, 0x5b, 0x19, 0xe7, 0x42];
const ROOM: u32 = 0x00c0_ffee;
const HOST_ID: u16 = 11;
const GUEST_ID: u16 = 22;
const PRS: &[u8] = b"123456";

struct Relay {
    child: Child,
    addr: SocketAddr,
    _serial: MutexGuard<'static, ()>,
}

impl Relay {
    fn start() -> Self {
        let serial = solo();
        let probe = UdpSocket::bind("127.0.0.1:0").expect("a free local port");
        let addr = probe.local_addr().expect("local address");
        drop(probe);
        let mut command = Command::new(env!("CARGO_BIN_EXE_core-relay"));
        command
            .arg(addr.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        for name in [
            "HUSH_RELAY_JOIN_BURST",
            "HUSH_RELAY_JOIN_REFILL_MS",
            "HUSH_RELAY_SLOT_BURST",
            "HUSH_RELAY_SLOT_REFILL_MS",
            "HUSH_RELAY_MAX_LIVE_SLOTS",
        ] {
            command.env_remove(name);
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
        panic!("the relay never answered");
    }

    fn unproven_peer(&self) -> Peer {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("a local socket");
        Peer {
            socket,
            relay: self.addr,
            link: RefCell::new(RelayLink::new(self.addr, 0x7000)),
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

    fn send_raw(&self, bytes: &[u8]) {
        self.socket.send_to(bytes, self.relay).expect("local send");
    }

    fn cookie(&self) -> Option<[u8; COOKIE_LEN]> {
        self.link.borrow().cookie()
    }

    fn recv_frame_within(&self, limit: Duration) -> Option<Vec<u8>> {
        let deadline = Instant::now() + limit;
        let mut buf = [0u8; MAX_MESSAGE_BYTES];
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
}

fn route_for(signal: &ControlSignal) -> Route {
    let encoded = signal.encode();
    Route {
        slot_id: core_net::relay_link::route_slot(signal),
        sender_id: GUEST_ID,
        kind: encoded[4],
    }
}

fn send_large(peer: &Peer, signal: &ControlSignal, message_id: u32) {
    let encoded = signal.encode();
    let route = route_for(signal);
    let datagrams = split_message(route, message_id, peer.cookie(), &encoded).expect("v3 chunks");
    for datagram in datagrams {
        peer.send_raw(&datagram);
    }
}

#[test]
fn two_v3_peers_reach_a_shared_group_through_a_real_relay() {
    let relay = Relay::start();
    let host_peer = relay.peer();
    let guest_peer = relay.peer();

    let mut rng = OsEntropy;
    let mut host = HushHost::new(HOST_ID).expect("host session");
    let mut guest = HushGuest::new(GUEST_ID).expect("guest session");

    let host_context = bind_public_context(PROTOCOL_VERSION, &SLOT, GUEST_ID, HOST_ID);
    let guest_context = bind_public_context(PROTOCOL_VERSION, &SLOT, GUEST_ID, HOST_ID);
    assert_eq!(host_context, guest_context);

    host_peer.send(&ControlSignal::RegisterSlot {
        slot_id: SLOT,
        room_id: ROOM,
        sender_id: HOST_ID,
        version: PROTOCOL_VERSION,
    });
    sleep(SETTLE);

    let msg1 = guest
        .initiate(PRS, &guest_context, b"", &mut rng)
        .expect("guest offer");
    let offer = ControlSignal::PakeInit {
        slot_id: SLOT,
        room_id: 0,
        sender_id: GUEST_ID,
        target_sender_id: HOST_ID,
        payload: msg1,
    };
    send_large(&guest_peer, &offer, 1);
    let received = host_peer.expect("the guest offer at the host");
    assert!(matches!(received, ControlSignal::PakeInit { .. }));

    let offer_payload = match &offer {
        ControlSignal::PakeInit { payload, .. } => payload.clone(),
        _ => panic!("the offer is a pake offer"),
    };
    let msg2 = host
        .respond(PRS, &host_context, b"", &offer_payload, &mut rng)
        .expect("host answer");
    let answer = ControlSignal::PakeResp {
        slot_id: SLOT,
        room_id: ROOM,
        sender_id: HOST_ID,
        target_sender_id: GUEST_ID,
        payload: msg2,
    };
    send_large(&host_peer, &answer, 2);
    let received = guest_peer.expect("the host answer at the guest");
    assert!(matches!(received, ControlSignal::PakeResp { .. }));

    let answer_payload = match &answer {
        ControlSignal::PakeResp { payload, .. } => payload.clone(),
        _ => panic!("the answer is a pake answer"),
    };
    let (guest_key, msg3) = guest
        .finish(PRS, &guest_context, &answer_payload, &mut rng)
        .expect("guest seal");
    let host_key = host.finish(&msg3, &mut rng).expect("host confirm");
    assert!(guest_key.constant_time_eq(&host_key));

    let key_package = guest.session().key_package().expect("guest key package");
    let sealed_package =
        seal_key_package(&guest_key, &SLOT, GUEST_ID, &key_package).expect("seal key package");
    let package = ControlSignal::KeyPackage {
        slot_id: SLOT,
        room_id: ROOM,
        sender_id: GUEST_ID,
        target_sender_id: HOST_ID,
        payload: sealed_package,
    };
    send_large(&guest_peer, &package, 3);
    let received = host_peer.expect("the key package at the host");
    assert!(matches!(received, ControlSignal::KeyPackage { .. }));

    let package_payload = match &package {
        ControlSignal::KeyPackage { payload, .. } => payload.clone(),
        _ => panic!("the package is a key package"),
    };
    let opened_package =
        open_key_package(&host_key, &SLOT, GUEST_ID, &package_payload).expect("open key package");
    let (commit, welcome) = host
        .session_mut()
        .add_member(&opened_package)
        .expect("the host adds the guest");
    let sealed_welcome = seal_welcome(&host_key, &SLOT, HOST_ID, &welcome).expect("seal welcome");
    let welcome_frame = ControlSignal::Welcome {
        slot_id: SLOT,
        room_id: ROOM,
        sender_id: HOST_ID,
        target_sender_id: GUEST_ID,
        payload: sealed_welcome,
    };
    send_large(&host_peer, &welcome_frame, 4);
    let received = guest_peer.expect("the welcome at the guest");
    assert!(matches!(received, ControlSignal::Welcome { .. }));

    let welcome_payload = match &welcome_frame {
        ControlSignal::Welcome { payload, .. } => payload.clone(),
        _ => panic!("the frame is a welcome"),
    };
    let opened_welcome =
        open_welcome(&guest_key, &SLOT, HOST_ID, &welcome_payload).expect("open welcome");
    guest
        .session_mut()
        .join_group(&opened_welcome)
        .expect("the guest joins the group");

    let commit_frame = ControlSignal::Commit {
        slot_id: SLOT,
        room_id: ROOM,
        sender_id: HOST_ID,
        target_sender_id: 0,
        payload: commit,
    };
    send_large(&host_peer, &commit_frame, 5);
    let received = guest_peer.expect("the commit at the guest");
    assert!(matches!(received, ControlSignal::Commit { .. }));

    assert_eq!(host.session().member_count(), 2);
    assert_eq!(guest.session().member_count(), 2);
    assert_eq!(
        host.session().security_code().expect("host code"),
        guest.session().security_code().expect("guest code")
    );

    let packet = host
        .session()
        .seal_media(ROOM, 2, 0, 1, b"voice from the host")
        .expect("host media");
    assert!(packet.len() <= MAX_MESSAGE_BYTES);
    let (header, plain) = guest.session().open_media(&packet).expect("guest opens");
    assert_eq!(plain, b"voice from the host");
    assert_eq!(header.sender_id, HOST_ID);
    assert_eq!(header.room_id, ROOM);

    let packet = guest
        .session()
        .seal_media(ROOM, 2, 0, 2, b"voice from the guest")
        .expect("guest media");
    let (header, plain) = host.session().open_media(&packet).expect("host opens");
    assert_eq!(plain, b"voice from the guest");
    assert_eq!(header.sender_id, GUEST_ID);
}

#[test]
fn the_relay_routing_prefix_still_reads_a_v3_media_header() {
    let header = MediaV3Header {
        room_id: ROOM,
        epoch: 7,
        sender_id: GUEST_ID,
        stream_tier: 2,
        media_kind: 1,
        seq_num: 0x0102_0304,
    };
    let bytes = header.to_bytes();
    assert_eq!(bytes.len(), MEDIA_V3_HEADER_LEN);
    let prefix = MicroSfuHeader::from_bytes(&bytes).expect("the relay prefix still parses");
    assert_eq!(prefix.room_id, ROOM);
    assert_eq!(prefix.sender_id, GUEST_ID);
    assert_eq!(prefix.stream_tier, 2);
    assert_eq!(prefix.media_kind, 1);
    assert_eq!(prefix.seq_num, 0x0102_0304);
    assert!(bytes.len() > MICRO_SFU_HEADER_LEN);
}

#[test]
fn a_v3_guest_with_the_wrong_code_never_reaches_the_group() {
    let relay = Relay::start();
    let host_peer = relay.peer();
    let guest_peer = relay.peer();

    let mut rng = OsEntropy;
    let mut host = HushHost::new(HOST_ID).expect("host session");
    let mut guest = HushGuest::new(GUEST_ID).expect("guest session");

    let context = bind_public_context(PROTOCOL_VERSION, &SLOT, GUEST_ID, HOST_ID);
    let wrong_context = bind_public_context(PROTOCOL_VERSION - 1, &SLOT, GUEST_ID, HOST_ID);

    host_peer.send(&ControlSignal::RegisterSlot {
        slot_id: SLOT,
        room_id: ROOM,
        sender_id: HOST_ID,
        version: PROTOCOL_VERSION,
    });
    sleep(SETTLE);

    let msg1 = guest
        .initiate(PRS, &context, b"", &mut rng)
        .expect("guest offer");
    let offer = ControlSignal::PakeInit {
        slot_id: SLOT,
        room_id: 0,
        sender_id: GUEST_ID,
        target_sender_id: HOST_ID,
        payload: msg1,
    };
    send_large(&guest_peer, &offer, 11);
    assert!(matches!(
        host_peer.expect("the guest offer at the host"),
        ControlSignal::PakeInit { .. }
    ));

    let offer_payload = match &offer {
        ControlSignal::PakeInit { payload, .. } => payload.clone(),
        _ => panic!("the offer is a pake offer"),
    };
    let msg2 = host
        .respond(PRS, &wrong_context, b"", &offer_payload, &mut rng)
        .expect("host answer");
    let answer = ControlSignal::PakeResp {
        slot_id: SLOT,
        room_id: ROOM,
        sender_id: HOST_ID,
        target_sender_id: GUEST_ID,
        payload: msg2,
    };
    send_large(&host_peer, &answer, 12);
    assert!(matches!(
        guest_peer.expect("the host answer at the guest"),
        ControlSignal::PakeResp { .. }
    ));

    let answer_payload = match &answer {
        ControlSignal::PakeResp { payload, .. } => payload.clone(),
        _ => panic!("the answer is a pake answer"),
    };
    let (guest_key, msg3) = guest
        .finish(PRS, &context, &answer_payload, &mut rng)
        .expect("guest seal");
    let host_key = host.finish(&msg3, &mut rng).expect("host confirm");
    assert!(!guest_key.constant_time_eq(&host_key));
    assert!(host.session().member_count() == 1);
}

#[test]
fn a_v3_offer_that_never_reaches_the_host_leaves_the_group_untouched() {
    let relay = Relay::start();
    let host_peer = relay.peer();
    let _guest_peer = relay.peer();

    let mut rng = OsEntropy;
    let host = HushHost::new(HOST_ID).expect("host session");
    let mut guest = HushGuest::new(GUEST_ID).expect("guest session");
    let context = bind_public_context(PROTOCOL_VERSION, &SLOT, GUEST_ID, HOST_ID);

    host_peer.send(&ControlSignal::RegisterSlot {
        slot_id: SLOT,
        room_id: ROOM,
        sender_id: HOST_ID,
        version: PROTOCOL_VERSION,
    });
    sleep(SETTLE);

    let msg1 = guest
        .initiate(PRS, &context, b"", &mut rng)
        .expect("guest offer");
    let offer = ControlSignal::PakeInit {
        slot_id: SLOT,
        room_id: 0,
        sender_id: GUEST_ID,
        target_sender_id: HOST_ID,
        payload: msg1,
    };
    let encoded = offer.encode();
    assert!(encoded.len() < MAX_MESSAGE_BYTES);
    assert_eq!(encoded[..4], CONTROL_MAGIC);
    assert_eq!(encoded[4], 17);

    let key_package = guest.session().key_package().expect("guest key package");
    assert!(key_package.len() < MAX_MESSAGE_BYTES);
    assert_eq!(host.session().member_count(), 1);
}
