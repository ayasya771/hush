use core_crypto::{MICRO_SFU_HEADER_LEN, PinCode, SessionKey};
use core_net::MeetingSession;
use std::time::Instant;

const CODE: &str = "Ab3$kP";
const ROOM: u32 = 0x0b0b;
const HOST_ID: u16 = 0x0101;
const ROOM_KEY: [u8; 32] = [9; 32];

fn waiting_host(now: Instant) -> MeetingSession {
    MeetingSession::new_waiting_with_pin(ROOM, HOST_ID, PinCode::parse(CODE).expect("code"), now)
}

fn host_in_meeting(now: Instant) -> MeetingSession {
    let mut host = waiting_host(now);
    host.activate_session(SessionKey::from_bytes(ROOM_KEY), now)
        .expect("activate");
    host
}

fn member(sender_id: u16, room_key: [u8; 32], now: Instant) -> MeetingSession {
    let mut joiner = MeetingSession::new_waiting(0, sender_id, now).expect("rng");
    joiner
        .join_active_session(ROOM, SessionKey::from_bytes(room_key), 0, 2, now)
        .expect("join");
    joiner
}

fn media_from(sender: &MeetingSession, seq: u32) -> Vec<u8> {
    sender
        .seal_direct(0, 0, seq, b"twenty milliseconds of voice")
        .expect("seal")
        .expect("a key")
}

fn taken(session: &MeetingSession, ids: &[u16]) -> Vec<u16> {
    ids.iter()
        .copied()
        .filter(|&id| session.sender_id_in_use(id))
        .collect()
}

#[test]
fn a_session_counts_its_own_id_as_taken_and_nothing_else() {
    let now = Instant::now();
    let host = waiting_host(now);
    assert!(host.sender_id_in_use(HOST_ID));
    assert_eq!(
        taken(&host, &[0, 1, HOST_ID - 1, HOST_ID + 1, u16::MAX]),
        []
    );

    let host = host_in_meeting(now);
    assert!(host.sender_id_in_use(HOST_ID));
    assert_eq!(
        taken(&host, &[0, 1, HOST_ID - 1, HOST_ID + 1, u16::MAX]),
        []
    );

    let joiner = member(0x7777, ROOM_KEY, now);
    assert!(joiner.sender_id_in_use(0x7777));
    assert!(!joiner.sender_id_in_use(HOST_ID));
}

#[test]
fn an_admitted_member_keeps_its_id_taken_after_it_leaves() {
    let now = Instant::now();
    let mut host = host_in_meeting(now);
    host.note_sender_id(7);
    host.on_participant_joined(7);
    host.note_sender_id(8);
    host.on_participant_joined(8);
    assert_eq!(taken(&host, &[6, 7, 8, 9]), [7, 8]);

    host.on_participant_left(7);
    host.on_participant_left(8);
    assert_eq!(taken(&host, &[6, 7, 8, 9]), [7, 8]);

    host.rotate_mutual_pin(now).expect("rotate");
    assert_eq!(taken(&host, &[6, 7, 8, 9]), [7, 8]);
}

#[test]
fn an_id_noted_before_the_meeting_key_exists_stays_taken() {
    let now = Instant::now();
    let mut host = waiting_host(now);
    host.note_sender_id(0x0202);
    host.activate_session(SessionKey::from_bytes(ROOM_KEY), now)
        .expect("activate");
    assert!(host.sender_id_in_use(0x0202));
    assert!(host.sender_id_in_use(HOST_ID));
}

#[test]
fn a_member_whose_media_opens_has_its_id_taken() {
    let now = Instant::now();
    let mut host = host_in_meeting(now);
    let first = member(0x3131, ROOM_KEY, now);
    let second = member(0x4242, ROOM_KEY, now);
    assert_eq!(taken(&host, &[0x3131, 0x4242]), []);

    let (header, plain) = host
        .decrypt_incoming(&media_from(&first, 1))
        .expect("opens")
        .expect("a key");
    assert_eq!(header.sender_id, 0x3131);
    assert_eq!(plain, b"twenty milliseconds of voice");
    assert_eq!(taken(&host, &[0x3131, 0x4242]), [0x3131]);

    let mut relayed_through_another_member = member(0x5555, ROOM_KEY, now);
    relayed_through_another_member
        .decrypt_incoming(&media_from(&second, 9))
        .expect("opens")
        .expect("a key");
    assert_eq!(
        taken(&relayed_through_another_member, &[0x3131, 0x4242, 0x5555]),
        [0x4242, 0x5555]
    );
}

#[test]
fn a_new_meeting_forgets_the_ids_of_the_last_one() {
    let now = Instant::now();
    let mut host = host_in_meeting(now);
    host.note_sender_id(0x0a0a);
    host.decrypt_incoming(&media_from(&member(0x0c0c, ROOM_KEY, now), 1))
        .expect("opens")
        .expect("a key");
    assert_eq!(taken(&host, &[0x0a0a, 0x0c0c]), [0x0a0a, 0x0c0c]);
    drop(host);

    let next = host_in_meeting(now);
    assert_eq!(taken(&next, &[0x0a0a, 0x0c0c]), []);
}

#[test]
fn packets_that_do_not_open_take_no_id() {
    let now = Instant::now();
    let mut host = host_in_meeting(now);
    let honest = member(0x6161, ROOM_KEY, now);
    let outsider = member(0x6262, [3; 32], now);
    let packet = media_from(&honest, 4);

    let mut damaged = packet.clone();
    let last = damaged.len() - 1;
    damaged[last] ^= 0x01;
    assert!(host.decrypt_incoming(&damaged).is_err());

    let mut renamed = packet.clone();
    renamed[4..6].copy_from_slice(&0x6363u16.to_be_bytes());
    assert!(host.decrypt_incoming(&renamed).is_err());

    assert!(host.decrypt_incoming(&media_from(&outsider, 4)).is_err());

    let mut clipped = packet.clone();
    clipped.truncate(MICRO_SFU_HEADER_LEN + 15);
    assert!(host.decrypt_incoming(&clipped).is_err());

    assert_eq!(
        host.decrypt_incoming(&packet[..MICRO_SFU_HEADER_LEN - 1])
            .expect("too short"),
        None
    );

    let mut not_yet_in_a_meeting = waiting_host(now);
    assert_eq!(
        not_yet_in_a_meeting
            .decrypt_incoming(&packet)
            .expect("no key yet"),
        None
    );
    assert!(!not_yet_in_a_meeting.sender_id_in_use(0x6161));

    assert_eq!(taken(&host, &[0x6161, 0x6262, 0x6363]), []);

    host.decrypt_incoming(&packet)
        .expect("opens")
        .expect("a key");
    assert_eq!(taken(&host, &[0x6161, 0x6262, 0x6363]), [0x6161]);
}
