use core_net::chunk::{
    CHUNK_FRAME_TYPE, CHUNK_HEADER_BYTES, COOKIE_LEN, Chunk, MAX_CHUNK_PAYLOAD, MAX_CHUNKS,
    MAX_DATAGRAM_BYTES, MAX_MESSAGE_BYTES, PacedQueue, RELAY_SLOW_HOPS, Reassembler, Route,
    SLOWEST_LINK_BPS, message_wire_time, retry_after, split_message, wire_time,
};
use core_net::cookie::{
    AddressGate, COOKIE_FRAME_LEN, COOKIE_WINDOW, CookieFrame, CookieJar, GateDecision,
};
use core_net::{CONTROL_MAGIC, ControlSignal};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

const SECRET: [u8; 32] = [0x5a; 32];

struct Prng(u64);

impl Prng {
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

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}

fn route(sender_id: u16) -> Route {
    Route {
        slot_id: [7, 1, 2, 3, 4, 5, 6, 7],
        sender_id,
        kind: 2,
    }
}

fn addr(text: &str) -> SocketAddr {
    text.parse().expect("socket address")
}

fn chunks_of(message: &[u8], cookie: Option<[u8; COOKIE_LEN]>) -> Vec<Chunk> {
    split_message(route(2), 0x0102_0304, cookie, message)
        .expect("message fits in two chunks")
        .iter()
        .map(|datagram| Chunk::decode(datagram).expect("own encoding decodes"))
        .collect()
}

#[test]
fn messages_split_into_datagrams_that_fit_the_mtu() {
    let mut prng = Prng(1);
    for len in [
        1,
        2,
        64,
        MAX_CHUNK_PAYLOAD - 1,
        MAX_CHUNK_PAYLOAD,
        MAX_CHUNK_PAYLOAD + 1,
        1617,
        1665,
        4096,
        8192,
        MAX_MESSAGE_BYTES - 1,
        MAX_MESSAGE_BYTES,
    ] {
        for cookie in [None, Some([0xc5; COOKIE_LEN])] {
            let message = prng.bytes(len);
            let datagrams = split_message(route(9), 77, cookie, &message).expect("fits");
            let expected_count = len.div_ceil(MAX_CHUNK_PAYLOAD).max(1);
            assert_eq!(datagrams.len(), expected_count, "length {len}");
            assert!(expected_count <= MAX_CHUNKS, "length {len}");
            let mut rebuilt = Vec::new();
            for (index, datagram) in datagrams.iter().enumerate() {
                assert!(
                    datagram.len() <= MAX_DATAGRAM_BYTES,
                    "length {len}: {} bytes",
                    datagram.len()
                );
                let chunk = Chunk::decode(datagram).expect("decodes");
                assert_eq!(chunk.encode(), *datagram);
                assert_eq!(usize::from(chunk.index), index);
                assert_eq!(usize::from(chunk.count), expected_count);
                assert_eq!(chunk.message_len(), len);
                assert_eq!(chunk.cookie, cookie);
                assert_eq!(chunk.route, route(9));
                assert_eq!(chunk.message_id, 77);
                rebuilt.extend_from_slice(&chunk.payload);
            }
            assert_eq!(rebuilt, message);
            if expected_count > 1 {
                let sizes: Vec<usize> = datagrams.iter().map(Vec::len).collect();
                let smallest = sizes.iter().min().copied().unwrap_or(0);
                let largest = sizes.iter().max().copied().unwrap_or(0);
                assert!(largest - smallest <= 1, "parts are balanced: {sizes:?}");
            }
        }
    }
}

#[test]
fn messages_that_cannot_be_sent_are_refused() {
    assert!(split_message(route(1), 1, None, &[]).is_err());
    assert!(split_message(route(1), 1, None, &vec![0u8; MAX_MESSAGE_BYTES + 1]).is_err());
    assert!(
        split_message(
            route(1),
            1,
            Some([1; COOKIE_LEN]),
            &vec![0u8; MAX_MESSAGE_BYTES + 1]
        )
        .is_err()
    );
}

#[test]
fn malformed_chunks_are_rejected() {
    let good = split_message(route(3), 5, Some([9; COOKIE_LEN]), &vec![0x42; 1617]).expect("fits");
    let first = good[0].clone();
    assert!(Chunk::decode(&first).is_ok());

    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    let mut bad = first.clone();
    bad[0] ^= 1;
    cases.push(("magic", bad));
    let mut bad = first.clone();
    bad[4] = CHUNK_FRAME_TYPE + 1;
    cases.push(("frame type", bad));
    cases.push(("truncated header", first[..CHUNK_HEADER_BYTES - 1].to_vec()));
    cases.push(("missing byte", first[..first.len() - 1].to_vec()));
    let mut bad = first.clone();
    bad.push(0);
    cases.push(("extra byte", bad));
    let mut bad = first.clone();
    bad[20] = 2;
    cases.push(("index past count", bad));
    let mut bad = first.clone();
    bad[21] = 1;
    cases.push(("count too small for the length", bad));
    let mut bad = first.clone();
    bad[21] = 3;
    cases.push(("count larger than needed", bad));
    let mut bad = first.clone();
    bad[22..24].copy_from_slice(&0u16.to_be_bytes());
    cases.push(("empty message", bad));
    let mut bad = first.clone();
    bad[22..24].copy_from_slice(&((MAX_MESSAGE_BYTES + 1) as u16).to_be_bytes());
    cases.push(("message too long", bad));
    let mut bad = first.clone();
    bad[24] = 2;
    cases.push(("unknown flag", bad));
    let mut bad = first.clone();
    bad[24] = 0;
    cases.push(("cookie bytes read as payload", bad));
    let mut oversize = CONTROL_MAGIC.to_vec();
    oversize.resize(MAX_DATAGRAM_BYTES + 1, 0);
    oversize[4] = CHUNK_FRAME_TYPE;
    cases.push(("datagram over the MTU", oversize));
    cases.push(("cookie flag without cookie", {
        let mut short = first[..CHUNK_HEADER_BYTES].to_vec();
        short[24] = 1;
        short
    }));

    for (name, datagram) in cases {
        assert!(Chunk::decode(&datagram).is_err(), "{name}");
    }
}

#[test]
fn chunk_frames_do_not_collide_with_control_signals() {
    let datagram = split_message(route(3), 5, None, &[1, 2, 3])
        .expect("fits")
        .remove(0);
    assert!(ControlSignal::decode(&datagram).is_err());
    let request = CookieFrame::Request {
        slot_id: [1; 8],
        sender_id: 2,
    }
    .encode();
    let challenge = CookieFrame::Challenge {
        slot_id: [1; 8],
        sender_id: 2,
        cookie: [3; COOKIE_LEN],
    }
    .encode();
    assert!(ControlSignal::decode(&request).is_err());
    assert!(ControlSignal::decode(&challenge).is_err());
    assert!(Chunk::decode(&request).is_err());
    let join = ControlSignal::BurnSlot { slot_id: [1; 8] }.encode();
    assert!(Chunk::decode(&join).is_err());
    assert!(CookieFrame::decode(&join).is_err());
}

#[test]
fn random_bytes_never_panic_the_decoders() {
    let mut prng = Prng(0xdec0de);
    for _ in 0..200_000 {
        let len = prng.below(MAX_DATAGRAM_BYTES + 40);
        let mut datagram = prng.bytes(len);
        if len >= 5 && prng.below(2) == 0 {
            datagram[..4].copy_from_slice(&CONTROL_MAGIC);
            datagram[4] = 12 + prng.below(3) as u8;
        }
        if let Ok(chunk) = Chunk::decode(&datagram) {
            assert!(chunk.is_well_formed());
            assert_eq!(chunk.encode(), datagram);
        }
        if let Ok(frame) = CookieFrame::decode(&datagram) {
            assert_eq!(frame.encode(), datagram);
        }
    }
}

#[test]
fn reassembly_works_in_any_order_and_across_retries() {
    let mut prng = Prng(2);
    let message = prng.bytes(1617);
    let chunks = chunks_of(&message, None);
    let source = addr("10.0.0.9:3478");
    let now = Instant::now();

    let mut reassembler = Reassembler::default();
    assert_eq!(reassembler.accept(source, chunks[0].clone(), now), None);
    assert_eq!(
        reassembler.accept(source, chunks[1].clone(), now),
        Some(message.clone())
    );
    assert_eq!(reassembler.pending_count(), 0);

    let mut reassembler = Reassembler::default();
    assert_eq!(reassembler.accept(source, chunks[1].clone(), now), None);
    assert_eq!(reassembler.accept(source, chunks[1].clone(), now), None);
    assert_eq!(
        reassembler.accept(source, chunks[0].clone(), now + Duration::from_secs(3)),
        Some(message.clone())
    );

    let single = chunks_of(&message[..100], None);
    assert_eq!(single.len(), 1);
    let mut reassembler = Reassembler::default();
    assert_eq!(
        reassembler.accept(source, single[0].clone(), now),
        Some(message[..100].to_vec())
    );
    assert_eq!(reassembler.pending_count(), 0);
}

#[test]
fn reassembly_never_mixes_sources_routes_or_messages() {
    let mut prng = Prng(3);
    let a = prng.bytes(1700);
    let b = prng.bytes(1700);
    let chunks_a = chunks_of(&a, None);
    let chunks_b = chunks_of(&b, None);
    let relay = addr("10.0.0.9:3478");
    let other = addr("10.0.0.8:3478");
    let now = Instant::now();
    let mut reassembler = Reassembler::default();

    assert_eq!(reassembler.accept(relay, chunks_a[0].clone(), now), None);
    assert_eq!(reassembler.accept(other, chunks_b[1].clone(), now), None);
    let mut other_sender = chunks_b[1].clone();
    other_sender.route.sender_id = 3;
    assert_eq!(reassembler.accept(relay, other_sender, now), None);
    let mut other_message = chunks_b[1].clone();
    other_message.message_id ^= 1;
    assert_eq!(reassembler.accept(relay, other_message, now), None);
    let mut other_length = chunks_b[1].clone();
    other_length.total_len -= 2;
    other_length
        .payload
        .truncate(other_length.payload.len() - 1);
    assert_eq!(reassembler.accept(relay, other_length, now), None);
    assert_eq!(reassembler.accept(relay, chunks_a[1].clone(), now), Some(a));
}

#[test]
fn a_first_chunk_wins_over_a_conflicting_duplicate() {
    let mut prng = Prng(4);
    let message = prng.bytes(1500);
    let chunks = chunks_of(&message, None);
    let mut forged = chunks[0].clone();
    forged.payload[0] ^= 0xff;
    let source = addr("10.0.0.9:3478");
    let now = Instant::now();
    let mut reassembler = Reassembler::default();
    assert_eq!(reassembler.accept(source, chunks[0].clone(), now), None);
    assert_eq!(reassembler.accept(source, forged, now), None);
    assert_eq!(
        reassembler.accept(source, chunks[1].clone(), now),
        Some(message)
    );
}

#[test]
fn hand_built_chunks_that_break_the_rules_are_ignored() {
    let mut prng = Prng(5);
    let chunks = chunks_of(&prng.bytes(1600), None);
    let source = addr("10.0.0.9:3478");
    let now = Instant::now();
    let mut reassembler = Reassembler::default();
    let mut bad_index = chunks[0].clone();
    bad_index.index = 7;
    assert_eq!(reassembler.accept(source, bad_index, now), None);
    let mut bad_count = chunks[0].clone();
    bad_count.count = 1;
    assert_eq!(reassembler.accept(source, bad_count, now), None);
    let mut bad_payload = chunks[0].clone();
    bad_payload.payload.push(0);
    assert_eq!(reassembler.accept(source, bad_payload, now), None);
    assert_eq!(reassembler.pending_count(), 0);
}

#[test]
fn pending_state_is_bounded_and_expires() {
    let now = Instant::now();
    let mut reassembler = Reassembler::new(8, 3, Duration::from_secs(10));
    let message = vec![0x11u8; MAX_MESSAGE_BYTES];
    let chunks = chunks_of(&message, None);
    let attacker = addr("203.0.113.5:9999");
    for id in 0..100u32 {
        let mut chunk = chunks[0].clone();
        chunk.message_id = id;
        reassembler.accept(attacker, chunk, now + Duration::from_millis(u64::from(id)));
    }
    assert_eq!(reassembler.pending_count(), 3);

    for host in 0..20u16 {
        let source = SocketAddr::from(([198, 51, 100, (host % 250) as u8], 4000 + host));
        let mut chunk = chunks[0].clone();
        chunk.message_id = u32::from(host);
        reassembler.accept(
            source,
            chunk,
            now + Duration::from_millis(200 + u64::from(host)),
        );
    }
    assert_eq!(reassembler.pending_count(), 8);
    assert!(reassembler.pending_bytes() <= 8 * MAX_CHUNK_PAYLOAD);

    let honest = addr("10.0.0.9:3478");
    let fresh = chunks_of(&vec![0x22u8; 1700], None);
    let later = now + Duration::from_secs(1);
    assert_eq!(reassembler.accept(honest, fresh[0].clone(), later), None);
    assert_eq!(
        reassembler.accept(honest, fresh[1].clone(), later),
        Some(vec![0x22u8; 1700])
    );

    reassembler.expire(now + Duration::from_secs(11));
    assert_eq!(reassembler.pending_count(), 0);
}

#[test]
fn shuffled_traffic_from_many_senders_reassembles_exactly() {
    let mut prng = Prng(6);
    let relay = addr("10.0.0.9:3478");
    let mut messages = Vec::new();
    let mut datagrams = Vec::new();
    for sender in 0..40u16 {
        let len = 1 + prng.below(MAX_MESSAGE_BYTES);
        let message = prng.bytes(len);
        for datagram in
            split_message(route(sender), u32::from(sender) * 7, None, &message).expect("fits")
        {
            datagrams.push(datagram.clone());
            if prng.below(3) == 0 {
                datagrams.push(datagram);
            }
        }
        messages.push(message);
    }
    for i in (1..datagrams.len()).rev() {
        let j = prng.below(i + 1);
        datagrams.swap(i, j);
    }
    let now = Instant::now();
    let mut reassembler = Reassembler::new(64, 64, Duration::from_secs(10));
    let mut delivered = Vec::new();
    for datagram in &datagrams {
        let chunk = Chunk::decode(datagram).expect("valid");
        let sender = chunk.route.sender_id;
        if let Some(message) = reassembler.accept(relay, chunk, now) {
            delivered.push((sender, message));
        }
    }
    for (sender, message) in &delivered {
        assert_eq!(*message, messages[usize::from(*sender)]);
    }
    for sender in 0..40u16 {
        assert!(
            delivered.iter().any(|(s, _)| *s == sender),
            "sender {sender} delivered"
        );
    }
}

#[test]
fn paced_queue_spaces_datagrams_at_the_link_floor() {
    let destination = addr("10.0.0.9:3478");
    let now = Instant::now();
    let mut queue = PacedQueue::new(SLOWEST_LINK_BPS);
    let first = vec![0u8; 850];
    let second = vec![1u8; 849];
    queue.push(destination, first.clone(), now);
    queue.push(destination, second.clone(), now);
    assert_eq!(queue.len(), 2);
    let gap = wire_time(first.len(), SLOWEST_LINK_BPS);
    assert_eq!(
        gap,
        Duration::from_nanos(((850 + 28) * 8 * 1_000_000_000) / 24_000)
    );
    assert_eq!(queue.pop_due(now), vec![(destination, first)]);
    assert!(
        queue
            .pop_due(now + gap - Duration::from_millis(1))
            .is_empty()
    );
    assert_eq!(queue.pop_due(now + gap), vec![(destination, second)]);
    assert!(queue.is_empty());

    let idle_later = now + Duration::from_secs(5);
    queue.push(destination, vec![2u8; 40], idle_later);
    assert_eq!(queue.pop_due(idle_later).len(), 1);

    queue.set_link_floor(0);
    assert_eq!(queue.link_floor_bps(), 1);
    queue.set_link_floor(u32::MAX);
    let burst = now + Duration::from_secs(10);
    for _ in 0..3 {
        queue.push(destination, vec![3u8; 1200], burst);
    }
    assert_eq!(queue.pop_due(burst).len(), 1);
    assert_eq!(queue.pop_due(burst + Duration::from_micros(10)).len(), 2);
}

#[test]
fn retry_timers_cover_both_slow_hops_of_the_request_and_the_reply() {
    for len in [
        1,
        31,
        63,
        127,
        MAX_CHUNK_PAYLOAD,
        MAX_CHUNK_PAYLOAD + 1,
        1617,
        MAX_MESSAGE_BYTES,
    ] {
        let datagrams = split_message(route(2), 1, Some([1; COOKIE_LEN]), &vec![0u8; len])
            .expect("message fits");
        for link_bps in [SLOWEST_LINK_BPS, 48_000, 220_000, 900_000] {
            let paced: Duration = datagrams
                .iter()
                .map(|datagram| wire_time(datagram.len(), link_bps))
                .sum();
            let estimate = message_wire_time(len, link_bps);
            let slack = Duration::from_nanos(datagrams.len() as u64);
            assert!(
                estimate >= paced && estimate <= paced + slack,
                "{len} bytes at {link_bps} bps: {estimate:?} vs {paced:?}"
            );
        }
    }

    let base = Duration::from_millis(1500);
    let join = 49 + 1568;
    let budget = retry_after(base, join, join, SLOWEST_LINK_BPS);
    assert_eq!(
        budget,
        base + (message_wire_time(join, SLOWEST_LINK_BPS) * 2) * RELAY_SLOW_HOPS
    );
    assert!(budget > Duration::from_millis(3800) && budget < Duration::from_millis(3900));
    assert!(retry_after(base, 31, 31, SLOWEST_LINK_BPS) < Duration::from_millis(1700));
    assert!(retry_after(base, join, join, 900_000) < base + Duration::from_millis(70));
    assert!(
        retry_after(base, join, join, SLOWEST_LINK_BPS) > retry_after(base, join, join, 48_000)
    );
    assert_eq!(
        retry_after(Duration::MAX, usize::MAX, usize::MAX, 0),
        Duration::MAX
    );
}

#[test]
fn cookies_bind_the_address_port_and_slot_for_two_windows() {
    let t0 = Instant::now();
    let jar = CookieJar::from_secret(&SECRET, t0);
    let source = addr("192.0.2.10:50000");
    let slot = [4u8; 8];
    let cookie = jar.issue(source, &slot, t0);
    assert!(jar.verify(&cookie, source, &slot, t0));
    assert!(jar.verify(
        &cookie,
        source,
        &slot,
        t0 + COOKIE_WINDOW - Duration::from_secs(1)
    ));
    assert!(jar.verify(
        &cookie,
        source,
        &slot,
        t0 + COOKIE_WINDOW * 2 - Duration::from_secs(1)
    ));
    assert!(!jar.verify(&cookie, source, &slot, t0 + COOKIE_WINDOW * 2));
    assert!(!jar.verify(&cookie, addr("192.0.2.11:50000"), &slot, t0));
    assert!(!jar.verify(&cookie, addr("192.0.2.10:50001"), &slot, t0));
    assert!(!jar.verify(&cookie, addr("[2001:db8::10]:50000"), &slot, t0));
    assert!(!jar.verify(&cookie, source, &[5u8; 8], t0));
    assert!(jar.verify(&cookie, addr("[::ffff:192.0.2.10]:50000"), &slot, t0));
    let other_jar = CookieJar::from_secret(&[0xa5; 32], t0);
    assert!(!other_jar.verify(&cookie, source, &slot, t0));
    let mut flipped = cookie;
    for bit in 0..COOKIE_LEN * 8 {
        flipped[bit / 8] ^= 1 << (bit % 8);
        assert!(!jar.verify(&flipped, source, &slot, t0), "bit {bit}");
        flipped[bit / 8] ^= 1 << (bit % 8);
    }
    let later = jar.issue(source, &slot, t0 + COOKIE_WINDOW);
    assert_ne!(later, cookie);
    let random_jar = CookieJar::new(t0).expect("operating system entropy");
    assert!(!random_jar.verify(&cookie, source, &slot, t0));
}

#[test]
fn cookie_frames_round_trip_and_requests_carry_no_data() {
    let request = CookieFrame::Request {
        slot_id: [8; 8],
        sender_id: 513,
    };
    let challenge = CookieFrame::Challenge {
        slot_id: [8; 8],
        sender_id: 513,
        cookie: [0xee; COOKIE_LEN],
    };
    for frame in [request, challenge] {
        let encoded = frame.encode();
        assert_eq!(encoded.len(), COOKIE_FRAME_LEN);
        assert_eq!(CookieFrame::decode(&encoded).expect("decodes"), frame);
        assert!(CookieFrame::decode(&encoded[..COOKIE_FRAME_LEN - 1]).is_err());
        let mut longer = encoded.clone();
        longer.push(0);
        assert!(CookieFrame::decode(&longer).is_err());
    }
    let mut padded = request.encode();
    padded[COOKIE_FRAME_LEN - 1] = 1;
    assert!(CookieFrame::decode(&padded).is_err());
}

#[test]
fn the_gate_never_sends_more_than_it_receives_from_an_unproven_address() {
    let t0 = Instant::now();
    let gate = AddressGate::new(CookieJar::from_secret(&SECRET, t0));
    let joiner = addr("192.0.2.10:50000");
    let victim = addr("198.51.100.77:443");
    let request = CookieFrame::Request {
        slot_id: [7, 1, 2, 3, 4, 5, 6, 7],
        sender_id: 2,
    }
    .encode();

    let GateDecision::Reply(challenge) = gate.on_cookie_request(joiner, &request, t0) else {
        panic!("a well-formed request is answered");
    };
    assert!(challenge.len() <= request.len());
    let CookieFrame::Challenge { cookie, .. } = CookieFrame::decode(&challenge).expect("challenge")
    else {
        panic!("challenge frame");
    };

    let message = vec![0x33u8; 1617];
    let with_cookie = split_message(route(2), 1, Some(cookie), &message).expect("fits");
    for datagram in &with_cookie {
        let chunk = Chunk::decode(datagram).expect("valid");
        assert_eq!(
            gate.on_chunk(joiner, &chunk, datagram.len(), t0),
            GateDecision::Forward
        );
        match gate.on_chunk(victim, &chunk, datagram.len(), t0) {
            GateDecision::Reply(reply) => assert!(reply.len() <= datagram.len()),
            other => panic!("a cookie for another address must not open the gate: {other:?}"),
        }
        assert!(matches!(
            gate.on_chunk(joiner, &chunk, datagram.len(), t0 + COOKIE_WINDOW * 2),
            GateDecision::Reply(_)
        ));
    }

    for datagram in &split_message(route(9), 2, Some(cookie), &message).expect("fits") {
        let chunk = Chunk::decode(datagram).expect("valid");
        assert_eq!(
            gate.on_chunk(joiner, &chunk, datagram.len(), t0),
            GateDecision::Forward
        );
    }
    let mut elsewhere = route(2);
    elsewhere.slot_id = [9; 8];
    for datagram in &split_message(elsewhere, 3, Some(cookie), &message).expect("fits") {
        let chunk = Chunk::decode(datagram).expect("valid");
        assert!(matches!(
            gate.on_chunk(joiner, &chunk, datagram.len(), t0),
            GateDecision::Reply(_)
        ));
    }

    let without_cookie = split_message(route(2), 1, None, &message).expect("fits");
    let mut received = 0usize;
    let mut sent = 0usize;
    for datagram in without_cookie.iter().chain(with_cookie.iter()) {
        let chunk = Chunk::decode(datagram).expect("valid");
        received += datagram.len();
        match gate.on_chunk(victim, &chunk, datagram.len(), t0) {
            GateDecision::Reply(reply) => sent += reply.len(),
            GateDecision::Forward => panic!("spoofed traffic must not be forwarded"),
            GateDecision::Drop => {}
        }
    }
    assert!(
        sent <= received,
        "sent {sent} bytes for {received} received"
    );

    let tiny = split_message(route(2), 1, None, &[1])
        .expect("fits")
        .remove(0);
    assert!(tiny.len() < COOKIE_FRAME_LEN);
    let chunk = Chunk::decode(&tiny).expect("valid");
    assert_eq!(
        gate.on_chunk(victim, &chunk, tiny.len(), t0),
        GateDecision::Drop
    );
    assert_eq!(
        gate.on_cookie_request(victim, &tiny, t0),
        GateDecision::Drop
    );
    assert_eq!(
        gate.on_cookie_request(victim, &challenge, t0),
        GateDecision::Drop
    );
}

#[test]
fn two_pieces_that_disagree_about_the_length_are_harmless() {
    let source = "10.0.0.9:4000".parse().unwrap();
    let route = route(1);
    let piece = |index: u8, count: u8, len: usize| Chunk {
        route,
        message_id: 7,
        index,
        count,
        total_len: 1_160,
        cookie: None,
        payload: vec![3; len],
    };
    let now = std::time::Instant::now();
    let mut together = Reassembler::default();
    let (short, long) = (piece(0, 2, 580), piece(57, 58, 1_146));
    assert!(short.is_well_formed() && long.is_well_formed());
    assert_eq!((short.message_len(), long.message_len()), (1_160, 66_696));
    assert!(together.accept(source, short, now).is_none());
    assert!(together.accept(source, long, now).is_none());
    assert_eq!(
        together.accept(source, piece(1, 2, 580), now),
        Some(vec![3; 1_160])
    );
}

#[test]
fn every_length_has_one_reading() {
    for len in (1..=MAX_MESSAGE_BYTES)
        .step_by(7)
        .chain([65_535, 65_536, 65_537])
    {
        let parts = split_message(route(1), 1, None, &vec![0u8; len]).unwrap();
        let chunk = Chunk::decode(&parts[0]).unwrap();
        assert_eq!(chunk.message_len(), len);
    }
}
