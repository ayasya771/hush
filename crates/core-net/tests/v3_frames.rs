use core_net::chunk::{
    COOKIE_LEN, Chunk, MAX_CHUNKS, MAX_DATAGRAM_BYTES, MAX_MESSAGE_BYTES, Reassembler, Route,
    split_message,
};
use core_net::hushv3::{
    HUSH_BROADCAST, HUSH_FRAME_COMMIT, HUSH_FRAME_HEADER_BYTES, HUSH_FRAME_KEY_PACKAGE,
    HUSH_FRAME_MAX_PAYLOAD, HUSH_FRAME_PAKE_ANSWER, HUSH_FRAME_PAKE_OFFER, HUSH_FRAME_PAKE_SEAL,
    HUSH_FRAME_WELCOME,
};
use core_net::relay_link::route_slot;
use core_net::{CONTROL_MAGIC, ControlSignal};
use std::net::SocketAddr;
use std::time::Instant;

const SLOT: [u8; 8] = [0x91; 8];
const ROOM: u32 = 0x1020_3040;
const SENDER: u16 = 0x5060;
const TARGET: u16 = 0x7080;

fn payload(len: usize) -> Vec<u8> {
    let mut state = 0x91e2_6a43u64;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

fn signal(kind: u8, len: usize) -> ControlSignal {
    let payload = payload(len);
    match kind {
        HUSH_FRAME_PAKE_OFFER => ControlSignal::PakeInit {
            slot_id: SLOT,
            room_id: ROOM,
            sender_id: SENDER,
            target_sender_id: HUSH_BROADCAST,
            payload,
        },
        HUSH_FRAME_PAKE_ANSWER => ControlSignal::PakeResp {
            slot_id: SLOT,
            room_id: ROOM,
            sender_id: SENDER,
            target_sender_id: TARGET,
            payload,
        },
        HUSH_FRAME_PAKE_SEAL => ControlSignal::PakeFin {
            slot_id: SLOT,
            room_id: ROOM,
            sender_id: SENDER,
            target_sender_id: TARGET,
            payload,
        },
        HUSH_FRAME_KEY_PACKAGE => ControlSignal::KeyPackage {
            slot_id: SLOT,
            room_id: ROOM,
            sender_id: SENDER,
            target_sender_id: TARGET,
            payload,
        },
        HUSH_FRAME_WELCOME => ControlSignal::Welcome {
            slot_id: SLOT,
            room_id: ROOM,
            sender_id: SENDER,
            target_sender_id: TARGET,
            payload,
        },
        HUSH_FRAME_COMMIT => ControlSignal::Commit {
            slot_id: SLOT,
            room_id: ROOM,
            sender_id: SENDER,
            target_sender_id: HUSH_BROADCAST,
            payload,
        },
        _ => unreachable!(),
    }
}

const KINDS: [u8; 6] = [
    HUSH_FRAME_PAKE_OFFER,
    HUSH_FRAME_PAKE_ANSWER,
    HUSH_FRAME_PAKE_SEAL,
    HUSH_FRAME_KEY_PACKAGE,
    HUSH_FRAME_WELCOME,
    HUSH_FRAME_COMMIT,
];

#[test]
fn every_v3_frame_round_trips_at_boundary_sizes() {
    for kind in KINDS {
        for len in [0, 1, 97, 1759, HUSH_FRAME_MAX_PAYLOAD] {
            let original = signal(kind, len);
            let encoded = original.encode();
            assert_eq!(encoded[..4], CONTROL_MAGIC);
            assert_eq!(encoded[4], kind);
            assert_eq!(encoded.len(), HUSH_FRAME_HEADER_BYTES + len);
            assert_eq!(ControlSignal::decode(&encoded).unwrap(), original);
        }
    }
}

#[test]
fn malformed_v3_frames_are_rejected() {
    for kind in KINDS {
        let encoded = signal(kind, 193).encode();
        for len in 0..encoded.len() {
            assert!(
                ControlSignal::decode(&encoded[..len]).is_err(),
                "kind {kind} len {len}"
            );
        }
        let mut extra = encoded.clone();
        extra.push(0);
        assert!(ControlSignal::decode(&extra).is_err());
        let mut magic = encoded.clone();
        magic[0] ^= 1;
        assert!(ControlSignal::decode(&magic).is_err());
        let mut kind_byte = encoded.clone();
        kind_byte[4] = 23;
        assert!(ControlSignal::decode(&kind_byte).is_err());
        let mut length = encoded.clone();
        length[HUSH_FRAME_HEADER_BYTES - 1] ^= 1;
        assert!(ControlSignal::decode(&length).is_err());
    }
}

#[test]
fn the_largest_v3_message_crosses_sixteen_mtu_safe_chunks() {
    let original = signal(HUSH_FRAME_WELCOME, HUSH_FRAME_MAX_PAYLOAD);
    let encoded = original.encode();
    assert_eq!(encoded.len(), MAX_MESSAGE_BYTES);
    let route = Route {
        slot_id: route_slot(&original),
        sender_id: SENDER,
        kind: HUSH_FRAME_WELCOME,
    };
    let datagrams = split_message(route, 77, Some([0x44; COOKIE_LEN]), &encoded).unwrap();
    assert_eq!(datagrams.len(), MAX_CHUNKS);
    assert!(datagrams.iter().all(|d| d.len() <= MAX_DATAGRAM_BYTES));

    let source: SocketAddr = "192.0.2.44:5000".parse().unwrap();
    let now = Instant::now();
    let mut reassembler = Reassembler::default();
    let mut completed = None;
    for (position, datagram) in datagrams.iter().rev().enumerate() {
        let chunk = Chunk::decode(datagram).unwrap();
        let result = reassembler.accept(source, chunk, now);
        if position + 1 == datagrams.len() {
            completed = result;
        } else {
            assert!(result.is_none());
        }
    }
    assert_eq!(reassembler.pending_count(), 0);
    assert_eq!(completed.unwrap(), encoded);
}
