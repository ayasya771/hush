#![forbid(unsafe_code)]

pub const HUSH_FRAME_PAKE_OFFER: u8 = 17;
pub const HUSH_FRAME_PAKE_ANSWER: u8 = 18;
pub const HUSH_FRAME_PAKE_SEAL: u8 = 19;
pub const HUSH_FRAME_KEY_PACKAGE: u8 = 20;
pub const HUSH_FRAME_WELCOME: u8 = 21;
pub const HUSH_FRAME_COMMIT: u8 = 22;

// Protocol v4 header: magic(4) | type(1) | slot_id(8) | room_id(4) | sender_id(2) | target(2) | version(1) | len(u32 = 4)
pub const HUSH_FRAME_HEADER_BYTES: usize = 26;
pub const HUSH_FRAME_MAX_PAYLOAD: usize = crate::chunk::MAX_MESSAGE_BYTES - HUSH_FRAME_HEADER_BYTES;
pub const HUSH_BROADCAST: u16 = 0;

pub struct HushFrame<'a> {
    pub frame_type: u8,
    pub slot_id: [u8; 8],
    pub room_id: u32,
    pub sender_id: u16,
    pub target_sender_id: u16,
    pub version: u8,
    pub payload: &'a [u8],
}

impl<'a> HushFrame<'a> {
    pub fn is_pake_init(&self) -> bool {
        self.frame_type == HUSH_FRAME_PAKE_OFFER
    }

    pub fn is_pake_resp(&self) -> bool {
        self.frame_type == HUSH_FRAME_PAKE_ANSWER
    }

    pub fn is_pake_fin(&self) -> bool {
        self.frame_type == HUSH_FRAME_PAKE_SEAL
    }

    pub fn is_key_package(&self) -> bool {
        self.frame_type == HUSH_FRAME_KEY_PACKAGE
    }

    pub fn is_welcome(&self) -> bool {
        self.frame_type == HUSH_FRAME_WELCOME
    }

    pub fn is_commit(&self) -> bool {
        self.frame_type == HUSH_FRAME_COMMIT
    }
}

pub fn encode(
    frame_type: u8,
    slot_id: &[u8; 8],
    room_id: u32,
    sender_id: u16,
    target_sender_id: u16,
    payload: &[u8],
) -> Vec<u8> {
    encode_with_version(
        frame_type,
        slot_id,
        room_id,
        sender_id,
        target_sender_id,
        crate::PROTOCOL_VERSION,
        payload,
    )
}

pub fn encode_with_version(
    frame_type: u8,
    slot_id: &[u8; 8],
    room_id: u32,
    sender_id: u16,
    target_sender_id: u16,
    version: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(HUSH_FRAME_HEADER_BYTES + payload.len());
    out.extend_from_slice(&crate::CONTROL_MAGIC);
    out.push(frame_type);
    out.extend_from_slice(slot_id);
    out.extend_from_slice(&room_id.to_be_bytes());
    out.extend_from_slice(&sender_id.to_be_bytes());
    out.extend_from_slice(&target_sender_id.to_be_bytes());
    out.push(version);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

pub fn payload_fits(payload_len: usize) -> bool {
    payload_len <= HUSH_FRAME_MAX_PAYLOAD
}

pub fn decode(buf: &[u8]) -> Option<HushFrame<'_>> {
    if buf.len() < HUSH_FRAME_HEADER_BYTES
        || buf[..4] != crate::CONTROL_MAGIC
        || !matches!(
            buf[4],
            HUSH_FRAME_PAKE_OFFER
                | HUSH_FRAME_PAKE_ANSWER
                | HUSH_FRAME_PAKE_SEAL
                | HUSH_FRAME_KEY_PACKAGE
                | HUSH_FRAME_WELCOME
                | HUSH_FRAME_COMMIT
        )
    {
        return None;
    }
    let slot_id = crate::read_array(buf, 5);
    let room_id = crate::read_u32(buf, 13);
    let sender_id = crate::read_u16(buf, 17);
    let target_sender_id = crate::read_u16(buf, 19);
    let version = buf[21];
    let declared_len = crate::read_u32(buf, 22) as usize;
    let payload_len = buf.len() - HUSH_FRAME_HEADER_BYTES;
    if !payload_fits(payload_len) || declared_len != payload_len {
        return None;
    }
    Some(HushFrame {
        frame_type: buf[4],
        slot_id,
        room_id,
        sender_id,
        target_sender_id,
        version,
        payload: &buf[HUSH_FRAME_HEADER_BYTES..],
    })
}

/// Identifies a legacy v3 (`P2C3`) or mismatched handshake initiation frame
/// so receivers and relays reply with an actionable `UpdateNeeded` notice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LegacyV3Probe {
    pub slot_id: [u8; 8],
    pub sender_id: u16,
    pub version: u8,
}

pub fn decode_v3_probe(buf: &[u8]) -> Option<LegacyV3Probe> {
    if buf.len() < 11 || buf[..4] != crate::CONTROL_MAGIC_V3 {
        return None;
    }
    match buf[4] {
        1 if buf.len() >= 19 => Some(LegacyV3Probe {
            slot_id: crate::read_array(buf, 5),
            sender_id: crate::read_u16(buf, 17),
            version: buf.get(19).copied().unwrap_or(3),
        }),
        2 if buf.len() >= 15 => Some(LegacyV3Probe {
            slot_id: crate::read_array(buf, 5),
            sender_id: crate::read_u16(buf, 13),
            version: buf
                .get(15 + core_crypto::SPAKE2_SHARE_LEN)
                .copied()
                .unwrap_or(3),
        }),
        HUSH_FRAME_PAKE_OFFER if buf.len() >= 23 => Some(LegacyV3Probe {
            slot_id: crate::read_array(buf, 5),
            sender_id: crate::read_u16(buf, 17),
            version: 3,
        }),
        _ => None,
    }
}

pub fn encode_v3_update_needed(slot_id: &[u8; 8], sender_id: u16, version: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    out.extend_from_slice(&crate::CONTROL_MAGIC_V3);
    out.push(16);
    out.extend_from_slice(slot_id);
    out.extend_from_slice(&sender_id.to_be_bytes());
    out.push(version);
    out
}
