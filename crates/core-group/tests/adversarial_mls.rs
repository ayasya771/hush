use core_crypto::{SessionKey, open_pake_payload, seal_pake_payload};
use core_group::MeetingPeer;

const ALICE_ID: u16 = 11;
const BOB_ID: u16 = 22;
const CAROL_ID: u16 = 33;

fn next_u64(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

fn fill_prng(state: &mut u64, buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = next_u64(state) as u8;
    }
}

#[test]
fn hostile_and_mutated_mls_and_v3_frames_never_panic_or_corrupt_state() {
    let mut rng = 0x5e70_cafe_1024_0014u64;
    let mut alice = MeetingPeer::new(ALICE_ID)
        .unwrap()
        .create_meeting()
        .unwrap();
    let bob_peer = MeetingPeer::new(BOB_ID).unwrap();
    let bob_kp = bob_peer.key_package_bytes().unwrap();

    for len in [0usize, 1, 2, 12, 15, 16, 17, 32, 64, 512, 1665] {
        let mut junk = vec![0u8; len];
        fill_prng(&mut rng, &mut junk);
        assert!(alice.add_member(&junk).is_err());
        assert!(alice.process_commit(&junk).is_err());
        assert!(alice.open_media(&junk).is_err());
        assert!(bob_peer.join_meeting(&junk).is_err());
    }

    for i in 0..128usize {
        let mut bad_kp = bob_kp.clone();
        let pos = (next_u64(&mut rng) as usize) % bad_kp.len();
        bad_kp[pos] ^= 1 << (i % 8);
        assert!(alice.add_member(&bad_kp).is_err());
    }

    let (_, w_bob) = alice.add_member(&bob_kp).unwrap();
    for i in 0..64usize {
        let mut bad_w = w_bob.clone();
        let pos = (next_u64(&mut rng) as usize) % bad_w.len();
        bad_w[pos] ^= 1 << (i % 8);
        assert!(bob_peer.join_meeting(&bad_w).is_err());
    }
    let mut bob = bob_peer.join_meeting(&w_bob).unwrap();

    let pkt = alice.seal_media(9, 2, 0, 1, b"frame").unwrap();
    for pos in 0..pkt.len() {
        let mut bad = pkt.clone();
        bad[pos] ^= 0x01;
        assert!(bob.open_media(&bad).is_err());
    }
    for cut in 0..pkt.len() {
        assert!(bob.open_media(&pkt[..cut]).is_err());
    }
    assert_eq!(bob.open_media(&pkt).unwrap().1, b"frame");

    let carol_peer = MeetingPeer::new(CAROL_ID).unwrap();
    let (c_carol, w_carol) = alice
        .add_member(&carol_peer.key_package_bytes().unwrap())
        .unwrap();
    for i in 0..64usize {
        let mut bad_c = c_carol.clone();
        let pos = (next_u64(&mut rng) as usize) % bad_c.len();
        bad_c[pos] ^= 1 << (i % 8);
        assert!(bob.process_commit(&bad_c).is_err());
    }
    assert!(bob.process_commit(&c_carol).unwrap());
    assert!(bob.process_commit(&c_carol).is_err());
    let carol = carol_peer.join_meeting(&w_carol).unwrap();
    assert_eq!(alice.security_code().unwrap(), bob.security_code().unwrap());
    assert_eq!(
        alice.security_code().unwrap(),
        carol.security_code().unwrap()
    );
}

#[test]
fn a_duplicate_sender_id_key_package_is_refused() {
    let mut alice = MeetingPeer::new(ALICE_ID)
        .unwrap()
        .create_meeting()
        .unwrap();
    let bob = MeetingPeer::new(BOB_ID).unwrap();
    let impostor = MeetingPeer::new(BOB_ID).unwrap();
    alice.add_member(&bob.key_package_bytes().unwrap()).unwrap();
    assert!(
        alice
            .add_member(&impostor.key_package_bytes().unwrap())
            .is_err()
    );
    assert_eq!(alice.member_count(), 2);
}

#[test]
fn pake_payload_aead_enforces_key_slot_sender_direction_and_integrity() {
    let key = SessionKey::from_bytes([0x33; 32]);
    let other_key = SessionKey::from_bytes([0x44; 32]);
    let slot = [0x10; 8];
    let other_slot = [0x11; 8];

    let ct = seal_pake_payload(&key, &slot, 7, 1, b"mls-key-package").unwrap();
    assert_eq!(
        open_pake_payload(&key, &slot, 7, 1, &ct).unwrap(),
        b"mls-key-package"
    );
    assert!(open_pake_payload(&other_key, &slot, 7, 1, &ct).is_err());
    assert!(open_pake_payload(&key, &other_slot, 7, 1, &ct).is_err());
    assert!(open_pake_payload(&key, &slot, 8, 1, &ct).is_err());
    assert!(open_pake_payload(&key, &slot, 7, 2, &ct).is_err());
    for pos in 0..ct.len() {
        let mut bad = ct.clone();
        bad[pos] ^= 0x80;
        assert!(open_pake_payload(&key, &slot, 7, 1, &bad).is_err());
    }
}
