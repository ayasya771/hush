#![no_main]

use core_crypto::{
    CONFIRM_MAC_LEN, SPAKE2_SHARE_LEN, SessionKey, Spake2Handshake, Spake2Role, WRAPPED_KEY_LEN,
    unwrap_room_key,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 1 + SPAKE2_SHARE_LEN {
        return;
    }
    let role = if data[0] & 1 == 0 {
        Spake2Role::Host
    } else {
        Spake2Role::Joiner
    };
    let mut share = [0u8; SPAKE2_SHARE_LEN];
    share.copy_from_slice(&data[1..1 + SPAKE2_SHARE_LEN]);
    let rest = &data[1 + SPAKE2_SHARE_LEN..];
    let (mut handshake, _) =
        Spake2Handshake::start_with_secret(role, b"fuzz-meeting-code").expect("start");
    if handshake.process_peer_share(&share).is_ok() && rest.len() >= CONFIRM_MAC_LEN {
        let mut mac = [0u8; CONFIRM_MAC_LEN];
        mac.copy_from_slice(&rest[..CONFIRM_MAC_LEN]);
        assert!(handshake.verify_peer_confirmation(&mac).is_err());
    }
    if rest.len() >= WRAPPED_KEY_LEN + 12 {
        let mut wrapped = [0u8; WRAPPED_KEY_LEN];
        wrapped.copy_from_slice(&rest[..WRAPPED_KEY_LEN]);
        let tail = &rest[WRAPPED_KEY_LEN..];
        let room_id = u32::from_be_bytes([tail[0], tail[1], tail[2], tail[3]]);
        let epoch = u64::from_be_bytes([
            tail[4], tail[5], tail[6], tail[7], tail[8], tail[9], tail[10], tail[11],
        ]);
        assert!(
            unwrap_room_key(&SessionKey::from_bytes([9u8; 32]), &wrapped, room_id, epoch).is_err()
        );
    }
});
