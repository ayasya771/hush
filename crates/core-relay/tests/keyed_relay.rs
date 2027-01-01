use core_crypto::MicroSfuHeader;
use core_net::cookie::CookieFrame;
use core_net::relay_link::{RelayLink, relay_open, relay_seal};
use core_net::{ControlSignal, PROTOCOL_VERSION};
use std::cell::RefCell;
use std::io::Read;
use std::net::{SocketAddr, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread::{self, sleep};
use std::time::{Duration, Instant};

const KEY: [u8; 32] = [0x5a; 32];
const SLOT: [u8; 8] = [0x51, 0x07, 0x1d, 0x00, 0xaa, 0x42, 0x13, 0x37];
const ROOM: u32 = 0x00c0_ffee;
const HOST: u16 = 1;
const JOINER: u16 = 2;
const WAIT: Duration = Duration::from_secs(12);
const SETTLE: Duration = Duration::from_millis(120);
const LIMIT_VARS: [&str; 5] = [
    "HUSH_RELAY_JOIN_BURST",
    "HUSH_RELAY_JOIN_REFILL_MS",
    "HUSH_RELAY_SLOT_BURST",
    "HUSH_RELAY_SLOT_REFILL_MS",
    "HUSH_RELAY_MAX_LIVE_SLOTS",
];

fn hex_key(key: &[u8; 32]) -> String {
    key.iter().map(|byte| format!("{byte:02x}")).collect()
}

struct Relay {
    child: Child,
    addr: SocketAddr,
}

impl Relay {
    fn start(key: Option<[u8; 32]>) -> Self {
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
        command
            .env("HUSH_RELAY_JOIN_BURST", "100000")
            .env("HUSH_RELAY_SLOT_BURST", "100000")
            .env("HUSH_RELAY_MAX_LIVE_SLOTS", "100000");
        match key {
            Some(key) => command.env("HUSH_RELAY_KEY", hex_key(&key)),
            None => command.env_remove("HUSH_RELAY_KEY"),
        };
        let child = command.spawn().expect("the relay binary starts");
        let relay = Self { child, addr };
        let probe_socket = UdpSocket::bind("127.0.0.1:0").expect("a probe socket");
        probe_socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .expect("probe read timeout");
        let request = RelayLink::new(addr, 0x7000).cookie_request();
        let framed = match key {
            Some(key) => relay_seal(&key, &request),
            None => request,
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut buf = [0u8; 4096];
        while Instant::now() < deadline {
            probe_socket.send_to(&framed, addr).expect("probe send");
            if let Ok((len, from)) = probe_socket.recv_from(&mut buf)
                && from == addr
                && len > 0
            {
                return relay;
            }
        }
        panic!("the relay never answered on {addr}");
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
    fn connect(relay: &Relay, sender_id: u16) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("a local socket");
        let peer = Self {
            socket,
            relay: relay.addr,
            link: RefCell::new(RelayLink::new_with_key(relay.addr, sender_id, KEY)),
        };
        peer.obtain_cookie();
        peer
    }

    fn obtain_cookie(&self) {
        let request = self.link.borrow().cookie_request();
        self.send_raw(&relay_seal(&KEY, &request));
        let challenge = self.recv_plain_within(WAIT).expect("a cookie challenge");
        assert!(matches!(
            CookieFrame::decode(&challenge),
            Ok(CookieFrame::Challenge { .. })
        ));
        let resend = self
            .link
            .borrow_mut()
            .on_challenge(self.relay, &challenge, Instant::now());
        for datagram in resend {
            self.send_raw(&datagram);
        }
        assert!(self.link.borrow().cookie().is_some(), "cookie stored");
    }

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

    fn recv_raw_within(&self, limit: Duration) -> Option<Vec<u8>> {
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

    fn recv_plain_within(&self, limit: Duration) -> Option<Vec<u8>> {
        let raw = self.recv_raw_within(limit)?;
        relay_open(&KEY, &raw)
    }
}

fn recv_signal(peer: &Peer) -> ControlSignal {
    ControlSignal::decode(
        &peer
            .recv_plain_within(WAIT)
            .expect("a relayed control signal"),
    )
    .expect("the relayed control signal decodes")
}

fn register(sender_id: u16) -> ControlSignal {
    ControlSignal::RegisterSlot {
        slot_id: SLOT,
        room_id: ROOM,
        sender_id,
        version: PROTOCOL_VERSION,
    }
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
    packet.extend_from_slice(b"keyed media payload");
    packet
}

#[test]
fn keyed_media_forwarded_by_the_relay_opens_with_the_shared_key() {
    let relay = Relay::start(Some(KEY));
    let host = Peer::connect(&relay, 0x7001);
    host.send(&register(HOST));
    sleep(SETTLE);
    let joiner = Peer::connect(&relay, 0x7002);
    let init = ControlSignal::PakeInit {
        slot_id: SLOT,
        room_id: ROOM,
        sender_id: JOINER,
        target_sender_id: HOST,
        payload: vec![1],
    };
    joiner.send(&init);
    assert_eq!(recv_signal(&host), init);
    let response = ControlSignal::PakeResp {
        slot_id: SLOT,
        room_id: ROOM,
        sender_id: HOST,
        target_sender_id: JOINER,
        payload: vec![2],
    };
    host.send(&response);
    assert_eq!(recv_signal(&joiner), response);
    let welcome = ControlSignal::Welcome {
        slot_id: SLOT,
        room_id: ROOM,
        sender_id: HOST,
        target_sender_id: JOINER,
        payload: vec![3],
    };
    host.send(&welcome);
    assert_eq!(recv_signal(&joiner), welcome);
    joiner.send(&register(JOINER));
    sleep(SETTLE);
    let original = media(HOST, 7);
    host.send_raw(&relay_seal(&KEY, &original));
    let envelope = joiner
        .recv_raw_within(WAIT)
        .expect("the forwarded media envelope");
    assert_ne!(
        envelope, original,
        "keyed media must not be forwarded in the clear"
    );
    assert_eq!(
        relay_open(&KEY, &envelope).expect("forwarded media opens"),
        original
    );
    assert!(relay_open(&[0x11; 32], &envelope).is_none());
}

#[test]
fn malformed_relay_keys_fail_startup_without_echoing_the_secret() {
    let bad_keys = [
        "0".to_string(),
        "not-a-key".to_string(),
        "0".repeat(63),
        "0".repeat(65),
        "g".repeat(64),
    ];
    for bad in bad_keys {
        let output = Command::new(env!("CARGO_BIN_EXE_core-relay"))
            .arg("127.0.0.1:0")
            .env("HUSH_RELAY_KEY", &bad)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .expect("the relay runs");
        assert!(!output.status.success(), "malformed key must fail: {bad:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("HUSH_RELAY_KEY"), "unclear error: {stderr}");
        assert!(
            !stderr.contains(&bad),
            "the error echoed the configured key: {stderr}"
        );
    }
}

#[test]
fn keyed_startup_does_not_print_the_shared_key() {
    let probe = UdpSocket::bind("127.0.0.1:0").expect("a free local port");
    let addr = probe.local_addr().expect("local address");
    drop(probe);
    let key_hex = hex_key(&KEY);
    let mut child = Command::new(env!("CARGO_BIN_EXE_core-relay"))
        .arg(addr.to_string())
        .env("HUSH_RELAY_KEY", &key_hex)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the relay binary starts");
    let mut stderr = child.stderr.take().expect("piped stderr");
    let (tx, rx) = mpsc::channel();
    let reader = thread::spawn(move || {
        let mut text = String::new();
        let mut buf = [0u8; 512];
        loop {
            match stderr.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    text.push_str(&String::from_utf8_lossy(&buf[..n]));
                    if text.contains("authenticated control frames enabled") {
                        let _ = tx.send(());
                    }
                }
            }
        }
        text
    });
    let announced = rx.recv_timeout(Duration::from_secs(10));
    let _ = child.kill();
    let _ = child.wait();
    let text = reader.join().expect("stderr reader");
    assert!(announced.is_ok(), "startup banner missing: {text}");
    assert!(
        text.contains("authenticated control frames enabled"),
        "startup banner missing: {text}"
    );
    assert!(
        !text.contains(&key_hex),
        "the relay printed the key: {text}"
    );
}
