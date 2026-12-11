#![forbid(unsafe_code)]

pub const HUSH_FRAME_PAKE_OFFER: u8 = 17;
pub const HUSH_FRAME_PAKE_ANSWER: u8 = 18;
pub const HUSH_FRAME_PAKE_SEAL: u8 = 19;
pub const HUSH_FRAME_KEY_PACKAGE: u8 = 20;
pub const HUSH_FRAME_WELCOME: u8 = 21;
pub const HUSH_FRAME_COMMIT: u8 = 22;

pub const HUSH_FRAME_HEADER_BYTES: usize = 23;
pub const HUSH_FRAME_MAX_PAYLOAD: usize = crate::chunk::MAX_MESSAGE_BYTES - HUSH_FRAME_HEADER_BYTES;
pub const HUSH_BROADCAST: u16 = 0;

pub struct HushFrame<'a> {
    pub frame_type: u8,
    pub slot_id: [u8; 8],
    pub room_id: u32,
    pub sender_id: u16,
    pub target_sender_id: u16,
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
    let mut out = Vec::with_capacity(HUSH_FRAME_HEADER_BYTES + payload.len());
    out.extend_from_slice(&crate::CONTROL_MAGIC);
    out.push(frame_type);
    out.extend_from_slice(slot_id);
    out.extend_from_slice(&room_id.to_be_bytes());
    out.extend_from_slice(&sender_id.to_be_bytes());
    out.extend_from_slice(&target_sender_id.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

pub fn payload_fits(payload_len: usize) -> bool {
    payload_len <= HUSH_FRAME_MAX_PAYLOAD && payload_len <= usize::from(u16::MAX)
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
    let mut slot_id = [0u8; 8];
    slot_id.copy_from_slice(&buf[5..13]);
    let room_id = u32::from_be_bytes([buf[13], buf[14], buf[15], buf[16]]);
    let sender_id = u16::from_be_bytes([buf[17], buf[18]]);
    let target_sender_id = u16::from_be_bytes([buf[19], buf[20]]);
    let payload_len = usize::from(u16::from_be_bytes([buf[21], buf[22]]));
    if buf.len() != HUSH_FRAME_HEADER_BYTES + payload_len {
        return None;
    }
    Some(HushFrame {
        frame_type: buf[4],
        slot_id,
        room_id,
        sender_id,
        target_sender_id,
        payload: &buf[HUSH_FRAME_HEADER_BYTES..],
    })
}
