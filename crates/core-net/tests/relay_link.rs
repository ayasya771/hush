use core_crypto::{CONFIRM_MAC_LEN, SPAKE2_SHARE_LEN};
use core_net::chunk::{COOKIE_LEN, Chunk, Reassembler, Route};
use core_net::cookie::{COOKIE_FRAME_LEN, CookieFrame};
use core_net::relay_link::{
    RELAY_COOKIE_SCOPE, RELAY_RECENT_MESSAGES, RELAY_RESEND_WINDOW, RelayLink, route_slot,
};
use core_net::{ControlSignal, PROTOCOL_VERSION};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

const SLOT: [u8; 8] = [0x31, 0x41, 0x59, 0x26, 0x53, 0x58, 0x97, 0x93];
const OTHER_SLOT: [u8; 8] = [0x27, 0x18, 0x28, 0x18, 0x28, 0x45, 0x90, 0x45];
const ROOM: u32 = 0x0a0b_0c0d;
const SENDER: u16 = 0x0102;
const COOKIE: [u8; COOKIE_LEN] = [0xc0; COOKIE_LEN];
const NEWER_COOKIE: [u8; COOKIE_LEN] = [0xc1; COOKIE_LEN];

fn relay() -> SocketAddr {
    "203.0.113.7:3478".parse().expect("relay address")
}

fn stranger() -> SocketAddr {
    "198.51.100.9:3478".parse().expect("stranger address")
}

fn register(slot_id: [u8; 8]) -> ControlSignal {
    ControlSignal::RegisterSlot {
        slot_id,
        room_id: ROOM,
        sender_id: SENDER,
        version: PROTOCOL_VERSION,
    }
}

fn join(slot_id: [u8; 8]) -> ControlSignal {
    ControlSignal::JoinSlot {
        slot_id,
        sender_id: SENDER,
        spake2_share: [0x5a; SPAKE2_SHARE_LEN],
        version: PROTOCOL_VERSION,
    }
}

fn key_confirm(slot_id: [u8; 8]) -> ControlSignal {
    ControlSignal::KeyConfirm {
        slot_id,
        sender_id: SENDER,
        mac: [0x3c; CONFIRM_MAC_LEN],
    }
}

fn challenge(slot_id: [u8; 8], sender_id: u16, cookie: [u8; COOKIE_LEN]) -> Vec<u8> {
    CookieFrame::Challenge {
        slot_id,
        sender_id,
        cookie,
    }
    .encode()
}

fn open(datagram: &[u8]) -> (Chunk, ControlSignal) {
    let chunk = Chunk::decode(datagram).expect("a chunk frame");
    assert_eq!(chunk.count, 1, "today's messages fit in one chunk");
    let signal = ControlSignal::decode(&chunk.payload).expect("a whole control message");
    (chunk, signal)
}

fn send(link: &mut RelayLink, signal: &ControlSignal, now: Instant) -> Chunk {
    let datagrams = link.datagrams(signal, now).expect("a small message");
    assert_eq!(datagrams.len(), 1);
    let (chunk, decoded) = open(&datagrams[0]);
    assert_eq!(&decoded, signal);
    chunk
}

#[test]
fn a_message_goes_out_as_one_chunk_without_a_cookie_until_the_relay_gives_one() {
    let now = Instant::now();
    let mut link = RelayLink::new(relay(), SENDER);
    assert_eq!(link.relay(), relay());
    assert_eq!(link.sender_id(), SENDER);
    assert_eq!(link.cookie(), None);

    let chunk = send(&mut link, &register(SLOT), now);
    assert_eq!(chunk.cookie, None);
    assert_eq!(
        chunk.route,
        Route {
            slot_id: SLOT,
            sender_id: SENDER,
            kind: 1,
        }
    );
    let join_chunk = send(&mut link, &join(SLOT), now);
    assert_eq!(join_chunk.route.kind, 2);
    assert_ne!(join_chunk.message_id, chunk.message_id);
}

#[test]
fn a_challenge_sets_the_cookie_and_resends_the_newest_message_of_each_kind_for_its_slot() {
    let start = Instant::now();
    let mut link = RelayLink::new(relay(), SENDER);
    let first = send(&mut link, &register(SLOT), start);
    let second = send(&mut link, &register(SLOT), start + Duration::from_secs(3));
    let confirm = send(
        &mut link,
        &key_confirm(SLOT),
        start + Duration::from_secs(3),
    );
    send(
        &mut link,
        &register(OTHER_SLOT),
        start + Duration::from_secs(3),
    );

    let resent = link.on_challenge(
        relay(),
        &challenge(SLOT, SENDER, COOKIE),
        start + Duration::from_secs(4),
    );
    assert_eq!(link.cookie(), Some(COOKIE));
    assert_eq!(resent.len(), 2, "one register and one key confirm");
    let mut seen = HashSet::new();
    for datagram in &resent {
        let (chunk, signal) = open(datagram);
        assert_eq!(chunk.cookie, Some(COOKIE));
        assert_eq!(chunk.route.slot_id, SLOT);
        assert!(signal == register(SLOT) || signal == key_confirm(SLOT));
        assert!(seen.insert(chunk.route.kind));
        for earlier in [&first, &second, &confirm] {
            assert_ne!(chunk.message_id, earlier.message_id);
        }
    }

    let again = link.on_challenge(
        relay(),
        &challenge(SLOT, SENDER, COOKIE),
        start + Duration::from_secs(4),
    );
    assert!(again.is_empty(), "nothing is resent twice for one cookie");

    let other = link.on_challenge(
        relay(),
        &challenge(OTHER_SLOT, SENDER, COOKIE),
        start + Duration::from_secs(4),
    );
    assert_eq!(other.len(), 1);
    assert_eq!(open(&other[0]).1, register(OTHER_SLOT));

    let renewed = link.on_challenge(
        relay(),
        &challenge(SLOT, SENDER, NEWER_COOKIE),
        start + Duration::from_secs(5),
    );
    assert_eq!(
        renewed.len(),
        2,
        "a new cookie resends what the old one carried"
    );
    assert!(
        renewed
            .iter()
            .all(|datagram| open(datagram).0.cookie == Some(NEWER_COOKIE))
    );
}

#[test]
fn messages_after_a_challenge_carry_the_cookie() {
    let now = Instant::now();
    let mut link = RelayLink::new(relay(), SENDER);
    link.on_challenge(relay(), &challenge(RELAY_COOKIE_SCOPE, SENDER, COOKIE), now);
    assert_eq!(link.cookie(), Some(COOKIE));
    let chunk = send(&mut link, &join(SLOT), now);
    assert_eq!(chunk.cookie, Some(COOKIE));
    let mut reassembler = Reassembler::default();
    assert_eq!(
        reassembler.accept(relay(), chunk, now),
        Some(join(SLOT).encode())
    );
}

#[test]
fn challenges_from_elsewhere_or_for_another_sender_change_nothing() {
    let now = Instant::now();
    let mut link = RelayLink::new(relay(), SENDER);
    send(&mut link, &register(SLOT), now);

    assert!(
        link.on_challenge(stranger(), &challenge(SLOT, SENDER, COOKIE), now)
            .is_empty()
    );
    assert!(
        link.on_challenge(relay(), &challenge(SLOT, SENDER ^ 1, COOKIE), now)
            .is_empty()
    );
    let short = challenge(SLOT, SENDER, COOKIE);
    assert!(
        link.on_challenge(relay(), &short[..COOKIE_FRAME_LEN - 1], now)
            .is_empty()
    );
    let request = CookieFrame::Request {
        slot_id: SLOT,
        sender_id: SENDER,
    }
    .encode();
    assert!(link.on_challenge(relay(), &request, now).is_empty());
    assert!(
        link.on_challenge(relay(), &register(SLOT).encode(), now)
            .is_empty()
    );
    assert_eq!(link.cookie(), None);
    assert_eq!(send(&mut link, &register(SLOT), now).cookie, None);
}

#[test]
fn old_messages_are_not_resent_and_the_list_stays_bounded() {
    let start = Instant::now();
    let mut link = RelayLink::new(relay(), SENDER);
    send(&mut link, &register(SLOT), start);
    let late = start + RELAY_RESEND_WINDOW + Duration::from_secs(1);
    assert!(
        link.on_challenge(relay(), &challenge(SLOT, SENDER, COOKIE), late)
            .is_empty()
    );
    assert_eq!(link.cookie(), Some(COOKIE));

    let slots: Vec<[u8; 8]> = (0..RELAY_RECENT_MESSAGES as u8 + 4)
        .map(|n| [0xab, n, 0, 0, 0, 0, 0, 1])
        .collect();
    for slot_id in &slots {
        send(&mut link, &register(*slot_id), late);
    }
    let evicted = link.on_challenge(relay(), &challenge(slots[0], SENDER, NEWER_COOKIE), late);
    assert!(evicted.is_empty(), "the oldest entries were dropped");
    let kept = link.on_challenge(
        relay(),
        &challenge(slots[slots.len() - 1], SENDER, NEWER_COOKIE),
        late,
    );
    assert_eq!(kept.len(), 1);
    assert_eq!(open(&kept[0]).1, register(slots[slots.len() - 1]));
}

#[test]
fn punch_messages_route_by_room_and_everything_else_by_slot() {
    let room_route = [0x0a, 0x0b, 0x0c, 0x0d, 0, 0, 0, 0];
    assert_eq!(
        route_slot(&ControlSignal::PunchProbe {
            room_id: ROOM,
            sender_id: SENDER,
        }),
        room_route
    );
    assert_eq!(
        route_slot(&ControlSignal::PunchAck {
            room_id: ROOM,
            sender_id: SENDER,
        }),
        room_route
    );
    for signal in [
        register(SLOT),
        join(SLOT),
        key_confirm(SLOT),
        ControlSignal::BurnSlot { slot_id: SLOT },
        ControlSignal::SlotExpired { slot_id: SLOT },
        ControlSignal::AuthFailed {
            slot_id: SLOT,
            sender_id: SENDER,
        },
        ControlSignal::UpdateNeeded {
            slot_id: SLOT,
            sender_id: SENDER,
            version: PROTOCOL_VERSION,
        },
    ] {
        assert_eq!(route_slot(&signal), SLOT, "{signal:?}");
    }
}

#[test]
fn the_cookie_request_asks_for_the_shared_scope() {
    let link = RelayLink::new(relay(), SENDER);
    let request = link.cookie_request();
    assert_eq!(request.len(), COOKIE_FRAME_LEN);
    assert_eq!(
        CookieFrame::decode(&request).expect("a cookie frame"),
        CookieFrame::Request {
            slot_id: RELAY_COOKIE_SCOPE,
            sender_id: SENDER,
        }
    );
}
