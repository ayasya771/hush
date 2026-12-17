#![no_main]

use core_crypto::pq_mlkem1024::OsEntropy;
use core_group::v3::{
    HushGuest, HushHost, bind_public_context, open_key_package, open_welcome, seal_key_package,
    seal_welcome,
};
use libfuzzer_sys::fuzz_target;

const SLOT: [u8; 8] = [0x51; 8];
const HOST_ID: u16 = 1;
const GUEST_ID: u16 = 2;

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }
    let context = bind_public_context(
        3,
        &SLOT,
        u16::from_be_bytes([data[0], data[1]]),
        u16::from_be_bytes([data[2], data[3]]),
    );
    let mut rng = OsEntropy;
    let mut host = HushHost::new(HOST_ID).expect("host");
    let mut guest = HushGuest::new(GUEST_ID).expect("guest");
    let offer = guest.initiate(b"fuzz-meeting-code", &context, b"", &mut rng);
    let Ok(offer) = offer else {
        return;
    };
    let Ok(answer) = host.respond(b"fuzz-meeting-code", &context, b"", &offer, &mut rng) else {
        return;
    };
    let Ok((guest_key, seal)) = guest.finish(b"fuzz-meeting-code", &context, &answer, &mut rng)
    else {
        return;
    };
    let Ok(host_key) = host.finish(&seal, &mut rng) else {
        return;
    };
    assert!(guest_key.constant_time_eq(&host_key));

    let Ok(key_package) = guest.session().key_package() else {
        return;
    };
    let Ok(sealed) = seal_key_package(&guest_key, &SLOT, GUEST_ID, &key_package) else {
        return;
    };
    let opened =
        open_key_package(&host_key, &SLOT, GUEST_ID, &sealed).expect("the sealed package opens");
    assert_eq!(opened, key_package);
    assert!(open_key_package(&guest_key, &SLOT, HOST_ID, &sealed).is_err());

    let Ok((commit, welcome)) = host.session_mut().add_member(&opened) else {
        return;
    };
    let Ok(sealed_welcome) = seal_welcome(&host_key, &SLOT, HOST_ID, &welcome) else {
        return;
    };
    let opened_welcome = open_welcome(&guest_key, &SLOT, HOST_ID, &sealed_welcome)
        .expect("the sealed welcome opens");
    assert!(guest.session_mut().join_group(&opened_welcome).is_ok());
    assert_eq!(host.session().epoch(), guest.session().epoch());
    assert!(host.session_mut().process_commit(&commit).is_err());
});
