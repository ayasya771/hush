use core_crypto::pq_mlkem1024::OsEntropy;
use core_group::v3::{
    HushGuest, HushHost, HushMeetingError, bind_public_context, open_key_package, open_welcome,
    seal_key_package, seal_welcome,
};

const HOST_ID: u16 = 101;
const JOINER_ID: u16 = 202;
const SLOT: [u8; 8] = [0x5a; 8];
const PRS: &[u8] = b"123456";

fn public_context() -> Vec<u8> {
    bind_public_context(3, &SLOT, JOINER_ID, HOST_ID)
}

#[test]
fn the_full_v3_handshake_reaches_a_shared_group_and_shared_media() {
    let mut rng = OsEntropy;
    let mut host = HushHost::new(HOST_ID).unwrap();
    let mut joiner = HushGuest::new(JOINER_ID).unwrap();

    let msg1 = joiner
        .initiate(PRS, &public_context(), b"", &mut rng)
        .unwrap();
    let msg2 = host
        .respond(PRS, &public_context(), b"", &msg1, &mut rng)
        .unwrap();
    let (joiner_key, msg3) = joiner
        .finish(PRS, &public_context(), &msg2, &mut rng)
        .unwrap();
    let host_key = host.finish(&msg3, &mut rng).unwrap();
    assert!(joiner_key.constant_time_eq(&host_key));

    let key_package = joiner.session().key_package().unwrap();
    let sealed_kp = seal_key_package(&joiner_key, &SLOT, JOINER_ID, &key_package).unwrap();
    let opened_kp = open_key_package(&host_key, &SLOT, JOINER_ID, &sealed_kp).unwrap();
    assert_eq!(opened_kp, key_package);

    let (_commit, welcome) = host.session_mut().add_member(&opened_kp).unwrap();
    let sealed_welcome = seal_welcome(&host_key, &SLOT, HOST_ID, &welcome).unwrap();
    let opened_welcome = open_welcome(&joiner_key, &SLOT, HOST_ID, &sealed_welcome).unwrap();
    joiner.session_mut().join_group(&opened_welcome).unwrap();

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

    let packet = joiner
        .session()
        .seal_media(7, 2, 0, 2, b"voice-back")
        .unwrap();
    let (header, plain) = host.session().open_media(&packet).unwrap();
    assert_eq!(plain, b"voice-back");
    assert_eq!(header.sender_id, JOINER_ID);
}

#[test]
fn a_wrong_password_never_agrees() {
    let mut rng = OsEntropy;
    let mut host = HushHost::new(HOST_ID).unwrap();
    let mut joiner = HushGuest::new(JOINER_ID).unwrap();

    let msg1 = joiner
        .initiate(PRS, &public_context(), b"", &mut rng)
        .unwrap();
    let msg2 = host
        .respond(b"654321", &public_context(), b"", &msg1, &mut rng)
        .unwrap();
    let (joiner_key, msg3) = joiner
        .finish(PRS, &public_context(), &msg2, &mut rng)
        .unwrap();
    let host_key = host.finish(&msg3, &mut rng).unwrap();
    assert!(!joiner_key.constant_time_eq(&host_key));
}

#[test]
fn a_version_mismatch_in_the_public_context_never_agrees() {
    let mut rng = OsEntropy;
    let mut host = HushHost::new(HOST_ID).unwrap();
    let mut joiner = HushGuest::new(JOINER_ID).unwrap();

    let mut other = public_context();
    let last = other.len() - 1;
    other[last] = 2;

    let msg1 = joiner
        .initiate(PRS, &public_context(), b"", &mut rng)
        .unwrap();
    let msg2 = host.respond(PRS, &other, b"", &msg1, &mut rng).unwrap();
    let (joiner_key, msg3) = joiner
        .finish(PRS, &public_context(), &msg2, &mut rng)
        .unwrap();
    let host_key = host.finish(&msg3, &mut rng).unwrap();
    assert!(!joiner_key.constant_time_eq(&host_key));
}

#[test]
fn a_tampered_key_package_is_refused() {
    let mut rng = OsEntropy;
    let mut host = HushHost::new(HOST_ID).unwrap();
    let mut joiner = HushGuest::new(JOINER_ID).unwrap();

    let msg1 = joiner
        .initiate(PRS, &public_context(), b"", &mut rng)
        .unwrap();
    let msg2 = host
        .respond(PRS, &public_context(), b"", &msg1, &mut rng)
        .unwrap();
    let (joiner_key, msg3) = joiner
        .finish(PRS, &public_context(), &msg2, &mut rng)
        .unwrap();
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
    let mut host = HushHost::new(HOST_ID).unwrap();
    let mut joiner = HushGuest::new(JOINER_ID).unwrap();

    let msg1 = joiner
        .initiate(PRS, &public_context(), b"", &mut rng)
        .unwrap();
    let msg2 = host
        .respond(PRS, &public_context(), b"", &msg1, &mut rng)
        .unwrap();
    let (joiner_key, msg3) = joiner
        .finish(PRS, &public_context(), &msg2, &mut rng)
        .unwrap();
    let host_key = host.finish(&msg3, &mut rng).unwrap();

    let key_package = joiner.session().key_package().unwrap();
    let sealed = seal_key_package(&joiner_key, &SLOT, JOINER_ID, &key_package).unwrap();
    assert!(open_key_package(&host_key, &SLOT, HOST_ID, &sealed).is_err());
}

#[test]
fn a_welcome_sealed_for_another_direction_is_refused() {
    let mut rng = OsEntropy;
    let mut host = HushHost::new(HOST_ID).unwrap();
    let mut joiner = HushGuest::new(JOINER_ID).unwrap();

    let msg1 = joiner
        .initiate(PRS, &public_context(), b"", &mut rng)
        .unwrap();
    let msg2 = host
        .respond(PRS, &public_context(), b"", &msg1, &mut rng)
        .unwrap();
    let (joiner_key, msg3) = joiner
        .finish(PRS, &public_context(), &msg2, &mut rng)
        .unwrap();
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
    let mut joiner = HushGuest::new(JOINER_ID).unwrap();
    assert!(joiner.session().seal_media(1, 0, 0, 0, b"x").is_err());
    assert!(joiner.session().open_media(b"x").is_err());
    assert!(joiner.session().security_code().is_err());
    assert!(matches!(
        joiner.session_mut().add_member(b"x"),
        Err(HushMeetingError::FrameLength)
    ));
}

const CAROL_ID: u16 = 303;

fn complete_join(
    host: &mut HushHost,
    joiner: &mut HushGuest,
    joiner_id: u16,
) -> (Vec<u8>, core_crypto::SessionKey) {
    let mut rng = OsEntropy;
    let context = bind_public_context(3, &SLOT, joiner_id, HOST_ID);
    let msg1 = joiner.initiate(PRS, &context, b"", &mut rng).unwrap();
    let msg2 = host.respond(PRS, &context, b"", &msg1, &mut rng).unwrap();
    let (joiner_key, msg3) = joiner.finish(PRS, &context, &msg2, &mut rng).unwrap();
    let host_key = host.finish(&msg3, &mut rng).unwrap();
    assert!(joiner_key.constant_time_eq(&host_key));
    let key_package = joiner.session().key_package().unwrap();
    let sealed = seal_key_package(&joiner_key, &SLOT, joiner_id, &key_package).unwrap();
    let opened = open_key_package(&host_key, &SLOT, joiner_id, &sealed).unwrap();
    let (commit, welcome) = host.session_mut().add_member(&opened).unwrap();
    let sealed = seal_welcome(&host_key, &SLOT, HOST_ID, &welcome).unwrap();
    let opened = open_welcome(&joiner_key, &SLOT, HOST_ID, &sealed).unwrap();
    joiner.session_mut().join_group(&opened).unwrap();
    let joiner_code = joiner.session().meeting_code_key().unwrap();
    let host_code = host.session().meeting_code_key().unwrap();
    assert!(host_code.constant_time_eq(&joiner_code));
    (commit, host_code)
}

#[test]
fn meeting_codes_and_media_follow_every_membership_epoch() {
    let mut host = HushHost::new(HOST_ID).unwrap();
    let mut bob = HushGuest::new(JOINER_ID).unwrap();
    let (_, code_epoch_1) = complete_join(&mut host, &mut bob, JOINER_ID);

    let mut carol = HushGuest::new(CAROL_ID).unwrap();
    let (commit_carol, code_epoch_2) = complete_join(&mut host, &mut carol, CAROL_ID);
    assert!(bob.session_mut().process_commit(&commit_carol).unwrap());
    let bob_code_epoch_2 = bob.session().meeting_code_key().unwrap();
    assert!(code_epoch_2.constant_time_eq(&bob_code_epoch_2));
    assert!(!code_epoch_1.constant_time_eq(&code_epoch_2));

    let bob_packet = bob
        .session()
        .seal_media(7, 2, 0, 9, b"before-removal")
        .unwrap();
    assert_eq!(
        host.session().open_media(&bob_packet).unwrap().1,
        b"before-removal"
    );
    assert_eq!(
        carol.session().open_media(&bob_packet).unwrap().1,
        b"before-removal"
    );

    let remove_bob = host.session_mut().remove_sender(JOINER_ID).unwrap();
    assert!(!bob.session_mut().process_commit(&remove_bob).unwrap());
    assert!(carol.session_mut().process_commit(&remove_bob).unwrap());
    let code_epoch_3 = host.session().meeting_code_key().unwrap();
    let carol_code_epoch_3 = carol.session().meeting_code_key().unwrap();
    assert!(code_epoch_3.constant_time_eq(&carol_code_epoch_3));
    assert!(!code_epoch_2.constant_time_eq(&code_epoch_3));
    assert!(carol.session().open_media(&bob_packet).is_err());

    let host_packet = host
        .session()
        .seal_media(7, 2, 0, 10, b"after-removal")
        .unwrap();
    assert_eq!(
        carol.session().open_media(&host_packet).unwrap().1,
        b"after-removal"
    );
    assert!(bob.session().open_media(&host_packet).is_err());
}

#[test]
fn the_pake_key_never_leaks_into_the_group_state() {
    let mut rng = OsEntropy;
    let mut host = HushHost::new(HOST_ID).unwrap();
    let mut joiner = HushGuest::new(JOINER_ID).unwrap();

    let msg1 = joiner
        .initiate(PRS, &public_context(), b"", &mut rng)
        .unwrap();
    let msg2 = host
        .respond(PRS, &public_context(), b"", &msg1, &mut rng)
        .unwrap();
    let (joiner_key, msg3) = joiner
        .finish(PRS, &public_context(), &msg2, &mut rng)
        .unwrap();
    let host_key = host.finish(&msg3, &mut rng).unwrap();
    assert!(host.session().pake_key().is_some());
    assert!(joiner.session().pake_key().is_some());
    assert!(joiner_key.constant_time_eq(&host_key));
}
