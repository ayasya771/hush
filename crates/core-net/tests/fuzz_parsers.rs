use core_crypto::{
    CONFIRM_MAC_LEN, MICRO_SFU_HEADER_LEN, MediaCipher, MicroSfuHeader, SPAKE2_SHARE_LEN,
    SessionKey, Spake2Handshake, Spake2Role, WRAPPED_KEY_LEN, unwrap_room_key, wrap_room_key,
};
use core_net::chunk::{
    COOKIE_LEN, Chunk, MAX_DATAGRAM_BYTES, MAX_MESSAGE_BYTES, Reassembler, Route, split_message,
};
use core_net::cookie::CookieFrame;
use core_net::{CONTROL_MAGIC, ControlSignal, ReceiverTelemetry, RxLinkMonitor};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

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
}

fn random_signal(rng: &mut Rng) -> ControlSignal {
    let slot_id = rng.fill();
    let sender_id = rng.next() as u16;
    let room_id = rng.next() as u32;
    match rng.below(13) {
        0 => ControlSignal::RegisterSlot {
            slot_id,
            room_id,
            sender_id,
            version: rng.byte(),
        },
        1 => ControlSignal::JoinSlot {
            slot_id,
            sender_id,
            spake2_share: rng.fill(),
            version: rng.byte(),
        },
        2 => ControlSignal::Spake2Reply {
            slot_id,
            sender_id,
            spake2_share: rng.fill(),
        },
        3 => ControlSignal::KeyConfirm {
            slot_id,
            sender_id,
            mac: rng.fill(),
        },
        4 => ControlSignal::BurnSlot { slot_id },
        5 => ControlSignal::SlotLocked { slot_id },
        6 => ControlSignal::PunchProbe { room_id, sender_id },
        7 => ControlSignal::PunchAck { room_id, sender_id },
        8 => ControlSignal::HostConfirm {
            slot_id,
            target_sender_id: sender_id,
            host_sender_id: rng.next() as u16,
            room_id,
            epoch: rng.next(),
            participant_count: rng.next() as u16,
            host_mac: rng.fill(),
            wrapped_room_key: rng.fill(),
        },
        9 => ControlSignal::SlotExpired { slot_id },
        10 => ControlSignal::AuthFailed { slot_id, sender_id },
        11 => ControlSignal::SlotTaken { slot_id },
        _ => ControlSignal::UpdateNeeded {
            slot_id,
            sender_id,
            version: rng.byte(),
        },
    }
}

fn random_route(rng: &mut Rng, kind: u8) -> Route {
    Route {
        slot_id: rng.fill(),
        sender_id: rng.next() as u16,
        kind,
    }
}

fn random_cookie(rng: &mut Rng) -> Option<[u8; COOKIE_LEN]> {
    if rng.below(2) == 0 {
        Some(rng.fill())
    } else {
        None
    }
}

fn mutate(rng: &mut Rng, mut bytes: Vec<u8>) -> Vec<u8> {
    for _ in 0..=rng.below(4) {
        match rng.below(6) {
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
            4 if bytes.len() > 4 => bytes[4] = rng.below(20) as u8,
            _ => {}
        }
    }
    bytes
}

fn media_cipher() -> MediaCipher {
    MediaCipher::new(&SessionKey::from_bytes([7u8; 32]))
}

fn check_every_parser(bytes: &[u8], cipher: &MediaCipher) {
    if let Ok(signal) = ControlSignal::decode(bytes) {
        assert_eq!(ControlSignal::decode(&signal.encode()).ok(), Some(signal));
    }
    if let Ok(frame) = CookieFrame::decode(bytes) {
        assert_eq!(frame.encode(), bytes);
    }
    if let Ok(chunk) = Chunk::decode(bytes) {
        assert!(bytes.len() <= MAX_DATAGRAM_BYTES);
        assert!(chunk.is_well_formed());
        assert_eq!(chunk.encode(), bytes);
    }
    if let Ok(header) = MicroSfuHeader::from_bytes(bytes) {
        assert_eq!(header.to_bytes()[..], bytes[..MICRO_SFU_HEADER_LEN]);
    }
    if let Ok((header, plain)) = cipher.open_packet(bytes) {
        assert_eq!(
            cipher.seal_packet(header, &plain).ok().as_deref(),
            Some(bytes)
        );
    }
    if let Ok(report) = ReceiverTelemetry::decode(bytes) {
        assert_eq!(report.encode()[..14], bytes[..14]);
    }
}

fn source(index: usize) -> SocketAddr {
    SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, (index % 4) as u8)),
        4000 + (index / 4 % 2) as u16,
    )
}

#[test]
fn random_datagrams_never_crash_a_parser() {
    let mut rng = Rng::new(0x0123_4567_89ab_cdef);
    let cipher = media_cipher();
    for _ in 0..20_000 {
        let len = rng.below(MAX_DATAGRAM_BYTES + 100);
        let mut bytes = rng.bytes(len);
        if bytes.len() >= 5 && rng.below(2) == 0 {
            bytes[..4].copy_from_slice(&CONTROL_MAGIC);
            bytes[4] = rng.below(20) as u8;
        }
        check_every_parser(&bytes, &cipher);
    }
}

#[test]
fn damaged_frames_decode_only_to_their_canonical_form() {
    let mut rng = Rng::new(0xfeed_f00d_dead_beef);
    let cipher = media_cipher();
    for _ in 0..20_000 {
        let valid = match rng.below(4) {
            0 => random_signal(&mut rng).encode(),
            1 => {
                let slot_id = rng.fill();
                let sender_id = rng.next() as u16;
                if rng.below(2) == 0 {
                    CookieFrame::Request { slot_id, sender_id }.encode()
                } else {
                    CookieFrame::Challenge {
                        slot_id,
                        sender_id,
                        cookie: rng.fill(),
                    }
                    .encode()
                }
            }
            2 => {
                let message = random_signal(&mut rng).encode();
                let route = random_route(&mut rng, message[4]);
                let cookie = random_cookie(&mut rng);
                let mut datagrams = split_message(route, rng.next() as u32, cookie, &message)
                    .expect("a control message fits");
                datagrams.swap_remove(0)
            }
            _ => {
                let header = MicroSfuHeader {
                    room_id: rng.next() as u32,
                    sender_id: rng.next() as u16,
                    stream_tier: rng.byte(),
                    media_kind: rng.byte() % 9,
                    seq_num: rng.next() as u32,
                };
                let payload_len = rng.below(200);
                let payload = rng.bytes(payload_len);
                cipher
                    .seal_packet(header, &payload)
                    .expect("a media packet seals")
            }
        };
        check_every_parser(&valid, &cipher);
        let damaged = mutate(&mut rng, valid);
        check_every_parser(&damaged, &cipher);
    }
}

#[test]
fn every_control_message_survives_the_trip_through_chunks() {
    let mut rng = Rng::new(0x5151_0707_1d1d_0000);
    let mut reassembler = Reassembler::default();
    let now = Instant::now();
    for round in 0..5_000u32 {
        let signal = random_signal(&mut rng);
        let message = signal.encode();
        assert_eq!(ControlSignal::decode(&message).ok(), Some(signal.clone()));
        let route = random_route(&mut rng, message[4]);
        let cookie = random_cookie(&mut rng);
        let mut rebuilt = None;
        for datagram in split_message(route, round, cookie, &message).expect("it fits") {
            let chunk = Chunk::decode(&datagram).expect("a chunk we made decodes");
            assert_eq!(chunk.cookie, cookie);
            rebuilt = reassembler.accept(source(0), chunk, now);
        }
        assert_eq!(rebuilt.as_deref(), Some(message.as_slice()));
    }
    assert_eq!(reassembler.pending_count(), 0);
}

#[test]
fn reassembly_stays_bounded_under_a_storm_of_chunks() {
    const MAX_PENDING: usize = 6;
    const PER_SOURCE: usize = 2;
    let mut rng = Rng::new(0x0bad_cafe_0bad_cafe);
    let mut reassembler = Reassembler::new(MAX_PENDING, PER_SOURCE, Duration::from_secs(10));
    let mut now = Instant::now();
    for _ in 0..20_000 {
        match rng.below(10) {
            0 => {
                now += Duration::from_millis(rng.below(3_000) as u64);
                reassembler.expire(now);
            }
            1..=6 => {
                let total = 1 + rng.below(MAX_MESSAGE_BYTES);
                let message = vec![rng.byte(); total];
                let route = Route {
                    slot_id: [rng.below(3) as u8; 8],
                    sender_id: rng.below(3) as u16,
                    kind: rng.below(3) as u8,
                };
                let cookie = random_cookie(&mut rng);
                let datagrams =
                    split_message(route, rng.below(4) as u32, cookie, &message).expect("it fits");
                let from = source(rng.below(8));
                let mut chunks: Vec<Chunk> = datagrams
                    .iter()
                    .map(|datagram| Chunk::decode(datagram).expect("a chunk we made decodes"))
                    .collect();
                if rng.below(2) == 0 {
                    chunks.reverse();
                }
                for chunk in chunks {
                    if rng.below(4) == 0 {
                        continue;
                    }
                    if let Some(done) = reassembler.accept(from, chunk, now) {
                        assert_eq!(done.len(), total);
                    }
                }
            }
            _ => {
                let len = 1 + rng.below(MAX_MESSAGE_BYTES);
                let message = rng.bytes(len);
                let kind = rng.byte();
                let route = random_route(&mut rng, kind);
                let datagrams =
                    split_message(route, rng.next() as u32, None, &message).expect("it fits");
                let damaged = mutate(&mut rng, datagrams[0].clone());
                if let Ok(chunk) = Chunk::decode(&damaged) {
                    let total = usize::from(chunk.total_len);
                    if let Some(done) = reassembler.accept(source(rng.below(8)), chunk, now) {
                        assert_eq!(done.len(), total);
                    }
                }
            }
        }
        assert!(reassembler.pending_count() <= MAX_PENDING);
        assert!(reassembler.pending_bytes() <= MAX_PENDING * MAX_MESSAGE_BYTES);
    }
}

#[test]
fn a_sequence_number_half_the_counter_away_is_ignored_without_a_panic() {
    let start = Instant::now();
    let mut monitor = RxLinkMonitor::new(start);
    monitor.on_packet(3, 0, 0x0000_00c8, 120, start);
    monitor.on_packet(3, 0, 0x8000_00c8, 120, start + Duration::from_millis(20));
    monitor.on_packet(4, 1, 0x8000_00c8, 120, start + Duration::from_millis(40));
    monitor.on_packet(4, 1, 0x0000_00c8, 120, start + Duration::from_millis(60));
    let report = monitor.snapshot_and_reset(start + Duration::from_millis(80));
    assert_eq!(report.packet_loss_bps, 0);
    assert_eq!(report.highest_seq, 0x8000_00c8);
}

#[test]
fn the_link_monitor_takes_any_sequence_numbers() {
    let mut rng = Rng::new(0x7e1e_3e7e_1e3e_7e1e);
    let start = Instant::now();
    let mut now = start;
    let mut monitor = RxLinkMonitor::new(start);
    let mut last = [0u32; 4];
    for _ in 0..50_000 {
        let stream = rng.below(4);
        let seq = match rng.below(8) {
            0 => last[stream].wrapping_add(0x8000_0000),
            1 => last[stream].wrapping_sub(rng.below(70) as u32),
            2 => rng.next() as u32,
            3 => u32::MAX - rng.below(3) as u32,
            _ => last[stream].wrapping_add(1 + rng.below(3) as u32),
        };
        last[stream] = seq;
        now += Duration::from_millis(rng.below(250) as u64);
        monitor.on_packet(
            stream as u16,
            [0, 1, 6, 7][stream],
            seq,
            rng.below(1_400),
            now,
        );
        if rng.below(200) == 0 {
            let report = monitor.snapshot_and_reset(now);
            assert!(report.packet_loss_bps <= 10_000);
            assert!(report.jitter_ms <= 2_000);
        }
    }
}

#[test]
fn the_code_handshake_turns_away_random_shares_confirmations_and_wrapped_keys() {
    let mut rng = Rng::new(0x5ba1_e5ba_1e5b_a1e5);
    let mut edge_shares = vec![
        [0u8; SPAKE2_SHARE_LEN],
        [0xffu8; SPAKE2_SHARE_LEN],
        [0x04u8; SPAKE2_SHARE_LEN],
    ];
    for prefix in [0x02u8, 0x03] {
        let mut share = [0u8; SPAKE2_SHARE_LEN];
        share[0] = prefix;
        edge_shares.push(share);
        let mut share = [0xffu8; SPAKE2_SHARE_LEN];
        share[0] = prefix;
        edge_shares.push(share);
    }
    for round in 0..24 {
        let role = if round % 2 == 0 {
            Spake2Role::Host
        } else {
            Spake2Role::Joiner
        };
        let (mut handshake, _) =
            Spake2Handshake::start_with_secret(role, b"fuzz-meeting-code").expect("start");
        let share = match edge_shares.get(round) {
            Some(share) => *share,
            None => {
                let mut share: [u8; SPAKE2_SHARE_LEN] = rng.fill();
                share[0] = 0x02 | (rng.byte() & 1);
                share
            }
        };
        if handshake.process_peer_share(&share).is_ok() {
            let mac: [u8; CONFIRM_MAC_LEN] = rng.fill();
            assert!(handshake.verify_peer_confirmation(&mac).is_err());
        }
        let key = SessionKey::from_bytes(rng.fill());
        let wrapped: [u8; WRAPPED_KEY_LEN] = rng.fill();
        assert!(unwrap_room_key(&key, &wrapped, rng.next() as u32, rng.next()).is_err());
    }
    let key = SessionKey::from_bytes([9u8; 32]);
    let room_key = SessionKey::from_bytes([5u8; 32]);
    let wrapped = wrap_room_key(&key, &room_key, 42, 7).expect("wrap");
    assert!(unwrap_room_key(&key, &wrapped, 42, 7).is_ok());
    for bit in 0..WRAPPED_KEY_LEN * 8 {
        let mut damaged = wrapped;
        damaged[bit / 8] ^= 1 << (bit % 8);
        assert!(unwrap_room_key(&key, &damaged, 42, 7).is_err());
    }
    assert!(unwrap_room_key(&key, &wrapped, 43, 7).is_err());
    assert!(unwrap_room_key(&key, &wrapped, 42, 8).is_err());
}
