#![no_main]

use core_crypto::cpace_oquake::cpace_oquake_answer;
use core_crypto::mlkem1024_p384::{MlKem1024P384Ciphertext, MlKem1024P384EncapsKey};
use core_crypto::oquake::DST_CPACEOQUAKE_P384_1024;
use core_crypto::pq_mlkem1024::OsEntropy;
use core_crypto::SessionKey;
use core_group::v3::{
    HushGuest, HushHost, bind_public_context, open_key_package, open_welcome, seal_key_package,
    seal_welcome,
};
use libfuzzer_sys::fuzz_target;

const SLOT: [u8; 8] = [0x51; 8];
const HOST_ID: u16 = 1;
const GUEST_ID: u16 = 2;

fuzz_target!(|data: &[u8]| {
    let mut rng = OsEntropy;
    let ctx = bind_public_context(4, &SLOT, GUEST_ID, HOST_ID);

    // 1. Fuzz malformed CPaceOQUAKE / ML-KEM-P384 / AEAD / MLS bytes directly.
    let _ = MlKem1024P384EncapsKey::from_bytes(data);
    let _ = MlKem1024P384Ciphertext::from_bytes(data);
    let _ = cpace_oquake_answer(&DST_CPACEOQUAKE_P384_1024, b"123456", &ctx, &[], data, &mut rng);

    let key = SessionKey::from_bytes([0x5a; 32]);
    let _ = open_key_package(&key, &SLOT, GUEST_ID, data);
    let _ = open_welcome(&key, &SLOT, HOST_ID, data);

    if let Ok(mut host) = HushHost::new(HOST_ID) {
        let _ = host.finish(data, &mut rng);
        let _ = host.session_mut().add_member(data);
        let _ = host.session_mut().process_commit(data);
    }
    if let Ok(mut guest) = HushGuest::new(GUEST_ID) {
        let _ = guest.finish(b"123456", &ctx, data, &mut rng);
        let _ = guest.session_mut().join_group(data);
    }

    // 2. Round-trip sanity check mutated handshake when prefix has selector byte.
    if data.len() >= 4 {
        let context = bind_public_context(
            4,
            &SLOT,
            u16::from_be_bytes([data[0], data[1]]),
            u16::from_be_bytes([data[2], data[3]]),
        );
        let mut host = HushHost::new(HOST_ID).expect("host");
        let mut guest = HushGuest::new(GUEST_ID).expect("guest");
        if let Ok(offer) = guest.initiate(b"fuzz-meeting-code", &context, b"", &mut rng)
            && let Ok(answer) = host.respond(b"fuzz-meeting-code", &context, b"", &offer, &mut rng)
            && let Ok((g_key, seal)) = guest.finish(b"fuzz-meeting-code", &context, &answer, &mut rng)
            && let Ok(h_key) = host.finish(&seal, &mut rng)
            && g_key.constant_time_eq(&h_key)
            && let Ok(kp) = guest.session().key_package()
            && let Ok(sealed) = seal_key_package(&g_key, &SLOT, GUEST_ID, &kp)
            && let Ok(opened) = open_key_package(&h_key, &SLOT, GUEST_ID, &sealed)
            && let Ok((commit, welcome)) = host.session_mut().add_member(&opened)
            && let Ok(sw) = seal_welcome(&h_key, &SLOT, HOST_ID, &welcome)
            && let Ok(ow) = open_welcome(&g_key, &SLOT, HOST_ID, &sw)
        {
            let _ = guest.session_mut().join_group(&ow);
            let _ = host.session_mut().process_commit(&commit);
        }
    }
});
