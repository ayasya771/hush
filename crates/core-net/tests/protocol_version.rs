use core_crypto::SPAKE2_SHARE_LEN;
use core_net::{
    CONTROL_MAGIC, CONTROL_MAGIC_V3, ControlSignal, LEGACY_PROTOCOL_VERSION, PROTOCOL_VERSION,
    hushv3, peek_frame_version,
};

const SLOT: [u8; 8] = [0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe];

fn register(version: u8) -> ControlSignal {
    ControlSignal::RegisterSlot {
        slot_id: SLOT,
        room_id: 0x0102_0304,
        sender_id: 0x0506,
        version,
    }
}

fn join(version: u8) -> ControlSignal {
    let mut spake2_share = [0u8; SPAKE2_SHARE_LEN];
    for (i, byte) in spake2_share.iter_mut().enumerate() {
        *byte = i as u8 ^ 0x5a;
    }
    ControlSignal::JoinSlot {
        slot_id: SLOT,
        sender_id: 0x0708,
        spake2_share,
        version,
    }
}

fn update(version: u8) -> ControlSignal {
    ControlSignal::UpdateNeeded {
        slot_id: SLOT,
        sender_id: 0x090a,
        version,
    }
}

fn old_layout(kind: u8, fields: &[&[u8]]) -> Vec<u8> {
    let mut out = CONTROL_MAGIC.to_vec();
    out.push(kind);
    for field in fields {
        out.extend_from_slice(field);
    }
    out
}

#[test]
fn this_release_is_version_4_and_old_apps_are_version_0() {
    assert_eq!(PROTOCOL_VERSION, 4);
    assert_eq!(LEGACY_PROTOCOL_VERSION, 0);
}

#[test]
fn legacy_v3_frames_are_probed_for_explicit_upgrade_notice() {
    let mut reg_v3 = CONTROL_MAGIC_V3.to_vec();
    reg_v3.push(1);
    reg_v3.extend_from_slice(&SLOT);
    reg_v3.extend_from_slice(&0x0102_0304u32.to_be_bytes());
    reg_v3.extend_from_slice(&0x0506u16.to_be_bytes());
    reg_v3.push(3);
    assert_eq!(peek_frame_version(&reg_v3), Some((3, SLOT, 0x0506)));
    let notice = hushv3::encode_v3_update_needed(&SLOT, 0x0506, PROTOCOL_VERSION);
    assert_eq!(&notice[..4], &CONTROL_MAGIC_V3);
    assert_eq!(notice[15], PROTOCOL_VERSION);
}

#[test]
fn the_version_is_the_last_byte_of_register_and_join() {
    let reg = register(PROTOCOL_VERSION).encode();
    assert_eq!(reg.len(), 20);
    assert_eq!(reg[19], PROTOCOL_VERSION);
    let joined = join(PROTOCOL_VERSION).encode();
    assert_eq!(joined.len(), 15 + SPAKE2_SHARE_LEN + 1);
    assert_eq!(joined[15 + SPAKE2_SHARE_LEN], PROTOCOL_VERSION);
    let notice = update(7).encode();
    assert_eq!(notice.len(), 16);
    assert_eq!(notice[..4], CONTROL_MAGIC);
    assert_eq!(notice[4], 16);
    assert_eq!(notice[15], 7);
}

#[test]
fn every_version_survives_a_round_trip() {
    for version in [0u8, 1, 2, 3, 0x7f, 0xff] {
        for signal in [register(version), join(version), update(version)] {
            assert_eq!(ControlSignal::decode(&signal.encode()).unwrap(), signal);
        }
    }
}

#[test]
fn new_frames_start_with_the_old_layout_so_old_readers_see_the_same_fields() {
    let old_register = old_layout(
        1,
        &[
            &SLOT,
            &0x0102_0304u32.to_be_bytes(),
            &0x0506u16.to_be_bytes(),
        ],
    );
    let new_register = register(PROTOCOL_VERSION).encode();
    assert_eq!(&new_register[..new_register.len() - 1], &old_register[..]);

    let ControlSignal::JoinSlot { spake2_share, .. } = join(PROTOCOL_VERSION) else {
        unreachable!()
    };
    let old_join = old_layout(2, &[&SLOT, &0x0708u16.to_be_bytes(), &spake2_share]);
    let new_join = join(PROTOCOL_VERSION).encode();
    assert_eq!(&new_join[..new_join.len() - 1], &old_join[..]);
}

#[test]
fn frames_without_the_version_byte_read_as_version_0() {
    for (with, legacy) in [
        (
            register(PROTOCOL_VERSION),
            register(LEGACY_PROTOCOL_VERSION),
        ),
        (join(PROTOCOL_VERSION), join(LEGACY_PROTOCOL_VERSION)),
    ] {
        let mut bytes = with.encode();
        bytes.pop();
        assert_eq!(ControlSignal::decode(&bytes).unwrap(), legacy);
    }
}

#[test]
fn a_short_update_notice_is_rejected() {
    let bytes = update(PROTOCOL_VERSION).encode();
    for len in 0..bytes.len() {
        assert!(
            ControlSignal::decode(&bytes[..len]).is_err(),
            "length {len}"
        );
    }
}

#[test]
fn every_truncation_of_every_frame_decodes_or_fails_without_a_panic() {
    for signal in [register(1), join(1), update(1)] {
        let bytes = signal.encode();
        for len in 0..=bytes.len() {
            let _ = ControlSignal::decode(&bytes[..len]);
        }
        let mut longer = bytes.clone();
        longer.extend_from_slice(&[0xff; 40]);
        assert_eq!(ControlSignal::decode(&longer).unwrap(), signal);
    }
}
