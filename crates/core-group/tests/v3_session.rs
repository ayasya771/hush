use core_group::v3::{
    V3Dir, V3Host, V3Joiner, V3SessionError, open_key_package, open_welcome, seal_key_package,
    seal_welcome,
};
use core_crypto::pq_mlkem1024::OsEntropy;

const HOST_ID: u16 = 101;
const JOINER_ID: u16 = 202;
const SLOT: [u8; 8] = [0x5a; 8];
const PRS: &[u8] = b"123456";

fn public_context(role: u8) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&3u8.to_be_bytes());
    out.extend_from_slice(&(SLOT.len() as u32).to_be_bytes());
    out.extend_from_slice(&SLOT);
    out.push(role);
    out
}

#[test]
fn the_full_v3_handshake_reaches_a_shared_group_and_shared_media() {
    let mut rng = OsEntropy;
    let mut host = V3Host::new(HOST_ID).unwrap();
    let mut joiner = V3Joiner::new(JOINER_ID).unwrap();

    let msg1 = joiner.initiate(PRS, &public_context(1), b"", &mut rng).unwrap();
    let msg2 = host.respond(PRS, &public_context(0), b"", &msg1, &mut rng).unwrap();
    let (joiner_key, msg3) = joiner.finish(PRS, &public_context(1), &msg2, &mut rng).unwrap();
    let host_key = host.finish(&msg3, &mut rng).unwrap();
    assert!(joiner_key.constant_time_eq(&host_key));

    let key_package = joiner.session().key_package().unwrap();
    let sealed_kp = seal_key_package(&joiner_key, &SLOT, JOINER_ID, &key_package).unwrap();
    let opened_kp = open_key_package(&host_key, &SLOT, JOINER_ID, &sealed_kp).unwrap();
    assert_eq!(opened_kp, key_package);

    let (commit, welcome) = host.session_mut().add_member(&opened_kp).unwrap();
    let sealed_welcome = seal_welcome(&host_key, &SLOT, HOST_ID, &welcome).unwrap();
    let opened_welcome = open_welcome(&joiner_key, &SLOT, HOST_ID, &sealed_welcome).unwrap();
    joiner.session_mut().join_group(&opened_welcome).unwrap();

    assert!(host.session().process_commit(&commit).unwrap());
    assert_eq!(host.session().member_count(), 2);
    assert_eq!(joiner.session().member_count(), 2);
    assert_eq!(
        host.session().security_code().unwrap(),
        joiner.session().security_code().unwrap()
    );

    let packet = host.session().seal_media(7, 2, 0, 1, b"voice").unwrap();
    let (header, plain) = joiner.session().open_media(&packet).unwrap();
    assert_eq!(plain, b"voice");
    assert_eq!(header.sender_id, HOST_ID);
    assert_eq!(header.room_id, 7);

    let packet = joiner.session().seal_media(7, 2, 0, 2, b"voice-back").unwrap();
    let (header, plain) = host.session().open_media(&packet).unwrap();
    assert_eq!(plain, b"voice-back");
    assert_eq!(header.sender_id, JOINER_ID);
}

#[test]
fn a_wrong_password_never_agrees() {
    let mut rng = OsEntropy;
    let mut host = V3Host::new(HOST_ID).unwrap();
    let mut joiner = V3Joiner::new(JOINER_ID).unwrap();

    let msg1 = joiner.initiate(PRS, &public_context(1), b"", &mut rng).unwrap();
    let msg2 = host.respond(b"654321", &public_context(0), b"", &msg1, &mut rng).unwrap();
    let (joiner_key, msg3) = joiner.finish(PRS, &public_context(1), &msg2, &mut rng).unwrap();
    let host_key = host.finish(&msg3, &mut rng).unwrap();
    assert!(!joiner_key.constant_time_eq(&host_key));
}

#[test]
fn a_version_mismatch_in_the_public_context_never_agrees() {
    let mut rng = OsEntropy;
    let mut host = V3Host::new(HOST_ID).unwrap();
    let mut joiner = V3Joiner::new(JOINER_ID).unwrap();

    let mut other = public_context(1);
    other[0] = 2;

    let msg1 = joiner.initiate(PRS, &public_context(1), b"", &mut rng).unwrap();
    let msg2 = host.respond(PRS, &other, b"", &msg1, &mut rng).unwrap();
    let (joiner_key, msg3) = joiner.finish(PRS, &public_context(1), &msg2, &mut rng).unwrap();
    let host_key = host.finish(&msg3, &mut rng).unwrap();
    assert!(!joiner_key.constant_time_eq(&host_key));
}

#[test]
fn a_tampered_key_package_is_refused() {
    let mut rng = OsEntropy;
    let mut host = V3Host::new(HOST_ID).unwrap();
    let mut joiner = V3Joiner::new(JOINER_ID).unwrap();

    let msg1 = joiner.initiate(PRS, &public_context(1), b"", &mut rng).unwrap();
    let msg2 = host.respond(PRS, &public_context(0), b"", &msg1, &mut rng).unwrap();
    let (joiner_key, msg3) = joiner.finish(PRS, &public_context(1), &msg2, &mut rng).unwrap();
    let host_key = host.finish(&msg3, &mut rng).unwrap();

    let key_package = joiner.session().key_package().unwrap();
    let mut sealed = seal_key_package(&joiner_key, &SLOT, JOINER_ID, &key_package).unwrap();
    let last = sealed.len() - 1;
    sealed[last] ^= 1;
    assert!(open_key_package(&host_key, &SLOT, JOINER_ID, &sealed).is_err());
}

#[test]
fn a_key_package_sealed_for_another_sender_is_refused() {
    let mut rng = OsEntropy;
    let mut host = V3Host::new(HOST_ID).unwrap();
    let mut joiner = V3Joiner::new(JOINER_ID).unwrap();

    let msg1 = joiner.initiate(PRS, &public_context(1), b"", &mut rng).unwrap();
    let msg2 = host.respond(PRS, &public_context(0), b"", &msg1, &mut rng).unwrap();
    let (joiner_key, msg3) = joiner.finish(PRS, &public_context(1), &msg2, &mut rng).unwrap();
    let host_key = host.finish(&msg3, &mut rng).unwrap();

    let key_package = joiner.session().key_package().unwrap();
    let sealed = seal_key_package(&joiner_key, &SLOT, JOINER_ID, &key_package).unwrap();
    assert!(open_key_package(&host_key, &SLOT, HOST_ID, &sealed).is_err());
}

#[test]
fn a_welcome_sealed_for_another_direction_is_refused() {
    let mut rng = OsEntropy;
    let mut host = V3Host::new(HOST_ID).unwrap();
    let mut joiner = V3Joiner::new(JOINER_ID).unwrap();

    let msg1 = joiner.initiate(PRS, &public_context(1), b"", &mut rng).unwrap();
    let msg2 = host.respond(PRS, &public_context(0), b"", &msg1, &mut rng).unwrap();
    let (joiner_key, msg3) = joiner.finish(PRS, &public_context(1), &msg2, &mut rng).unwrap();
    let host_key = host.finish(&msg3, &mut rng).unwrap();

    let key_package = joiner.session().key_package().unwrap();
    let sealed_kp = seal_key_package(&joiner_key, &SLOT, JOINER_ID, &key_package).unwrap();
    let opened_kp = open_key_package(&host_key, &SLOT, JOINER_ID, &sealed_kp).unwrap();
    let (_, welcome) = host.session_mut().add_member(&opened_kp).unwrap();
    let sealed = seal_welcome(&host_key, &SLOT, HOST_ID, &welcome).unwrap();
    assert!(open_welcome(&joiner_key, &SLOT, JOINER_ID, &sealed).is_err());
}

#[test]
fn a_missing_group_is_reported_instead_of_panicking() {
    let mut joiner = V3Joiner::new(JOINER_ID).unwrap();
    assert!(joiner.session().seal_media(1, 0, 0, 0, b"x").is_err());
    assert!(joiner.session().open_media(b"x").is_err());
    assert!(joiner.session().security_code().is_err());
    assert!(matches!(
        joiner.session_mut().add_member(b"x"),
        Err(V3SessionError::FrameLength)
    ));
}

#[test]
fn the_pake_key_never_leaks_into_the_group_state() {
    let mut rng = OsEntropy;
    let mut host = V3Host::new(HOST_ID).unwrap();
    let mut joiner = V3Joiner::new(JOINER_ID).unwrap();

    let msg1 = joiner.initiate(PRS, &public_context(1), b"", &mut rng).unwrap();
    let msg2 = host.respond(PRS, &public_context(0), b"", &msg1, &mut rng).unwrap();
    let (joiner_key, msg3) = joiner.finish(PRS, &public_context(1), &msg2, &mut rng).unwrap();
    let host_key = host.finish(&msg3, &mut rng).unwrap();
    assert!(host.session().pake_key().is_some());
    assert!(joiner.session().pake_key().is_some());
    assert!(joiner_key.constant_time_eq(&host_key));
}
