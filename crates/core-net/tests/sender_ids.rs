use core_crypto::{PinCode, SessionKey};
use core_group::v3::{HushGuest, HushHost, bind_public_context, seal_key_package, seal_welcome};
use core_net::MeetingSession;
use std::time::Instant;

const CODE: &str = "Ab3$kP";
const ROOM: u32 = 0x0b0b;
const HOST_ID: u16 = 0x0101;
const GUEST_ID: u16 = 0x0202;
const SLOT: [u8; 8] = [0x51; 8];
const ROOM_KEY: [u8; 32] = [9; 32];

fn waiting_host(now: Instant) -> MeetingSession {
    MeetingSession::new_waiting_with_pin(ROOM, HOST_ID, PinCode::parse(CODE).expect("code"), now)
}

fn host_in_meeting(now: Instant) -> MeetingSession {
    let mut host = waiting_host(now);
    host.open_live_session(SessionKey::from_bytes(ROOM_KEY), now)
        .expect("activate");
    host
}

fn taken(session: &MeetingSession, ids: &[u16]) -> Vec<u16> {
    ids.iter()
        .copied()
        .filter(|&id| session.sender_id_in_use(id))
        .collect()
}

fn context() -> Vec<u8> {
    bind_public_context(3, &SLOT, GUEST_ID, HOST_ID)
}

fn group_pair() -> (HushHost, HushGuest, SessionKey) {
    let mut rng = core_crypto::pq_mlkem1024::OsEntropy;
    let mut host = HushHost::new(HOST_ID).expect("host");
    let mut guest = HushGuest::new(GUEST_ID).expect("guest");
    let ctx = context();
    let offer = guest
        .initiate(b"123456", &ctx, b"", &mut rng)
        .expect("offer");
    let answer = host
        .respond(b"123456", &ctx, b"", &offer, &mut rng)
        .expect("answer");
    let (guest_key, seal) = guest
        .finish(b"123456", &ctx, &answer, &mut rng)
        .expect("seal");
    let host_key = host.finish(&seal, &mut rng).expect("confirm");
    assert!(guest_key.constant_time_eq(&host_key));

    let key_package = guest.session().key_package().expect("key package");
    let sealed = seal_key_package(&guest_key, &SLOT, GUEST_ID, &key_package).expect("seal");
    let opened =
        core_group::v3::open_key_package(&host_key, &SLOT, GUEST_ID, &sealed).expect("open");
    let (_commit, welcome) = host.session_mut().add_member(&opened).expect("add");
    let sealed_welcome = seal_welcome(&host_key, &SLOT, HOST_ID, &welcome).expect("seal");
    let opened_welcome =
        core_group::v3::open_welcome(&guest_key, &SLOT, HOST_ID, &sealed_welcome).expect("open");
    guest
        .session_mut()
        .join_group(&opened_welcome)
        .expect("join");
    (host, guest, host_key)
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
}

#[test]
fn an_id_noted_before_the_meeting_key_exists_stays_taken() {
    let now = Instant::now();
    let mut host = waiting_host(now);
    host.note_sender_id(GUEST_ID);
    host.open_live_session(SessionKey::from_bytes(ROOM_KEY), now)
        .expect("activate");
    assert!(host.sender_id_in_use(GUEST_ID));
    assert!(host.sender_id_in_use(HOST_ID));
}

#[test]
fn a_group_member_has_its_id_taken_once_the_roster_names_it() {
    let now = Instant::now();
    let host = host_in_meeting(now);
    let (group, _guest, _key) = group_pair();
    assert_eq!(group.session().member_count(), 2);
    assert_eq!(taken(&host, &[HOST_ID, GUEST_ID]), [HOST_ID]);
}

#[test]
fn a_new_meeting_forgets_the_ids_of_the_last_one() {
    let now = Instant::now();
    let mut host = host_in_meeting(now);
    host.note_sender_id(0x0a0a);
    assert_eq!(taken(&host, &[0x0a0a]), [0x0a0a]);
    drop(host);

    let next = host_in_meeting(now);
    assert_eq!(taken(&next, &[0x0a0a]), []);
}

#[test]
fn media_from_a_member_that_is_not_in_the_group_never_opens() {
    let (host, guest, _key) = group_pair();
    let outsider = HushHost::new(0x6363).expect("outsider");
    let packet = outsider
        .session()
        .seal_media(ROOM, 0, 0, 1, b"voice from an outsider")
        .expect("seal");
    assert!(guest.session().open_media(&packet).is_err());
    assert!(host.session().open_media(&packet).is_err());
}

#[test]
fn media_from_a_group_member_opens_only_for_the_members() {
    let (host, guest, _key) = group_pair();
    let packet = host
        .session()
        .seal_media(ROOM, 0, 0, 1, b"voice from the host")
        .expect("seal");
    let (header, plain) = guest.session().open_media(&packet).expect("opens");
    assert_eq!(header.sender_id, HOST_ID);
    assert_eq!(plain, b"voice from the host");
}
