use std::collections::HashMap;
pub mod cpace_oquake;
pub mod cpace_p384;
pub mod mlkem1024_p384;
pub mod oquake;
pub mod pq_mlkem1024;
use chacha20poly1305::aead::{Aead, AeadInPlace, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use sha2::{Digest, Sha384};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const PIN_LEN: usize = 6;
pub const PIN_NAMEPLATE_LEN: usize = 2;
pub const MAX_AUTH_ATTEMPTS: u8 = 3;
pub const MICRO_SFU_HEADER_LEN: usize = 12;
pub const WRAPPED_KEY_LEN: usize = 48;
pub const SPAKE2_SHARE_LEN: usize = 49;
pub const CONFIRM_MAC_LEN: usize = 48;
pub const ORG_REJOIN_SECRET_LEN: usize = 48;
pub const PIN_ALPHABET: &[u8; 78] =
    b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%^&*()-_=+[]{}?:;/";

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("os csprng failure")]
    RngFailure,
    #[error("invalid pin character or length")]
    InvalidPin,
    #[error("slot locked after maximum failed attempts")]
    SlotLocked,
    #[error("hkdf expansion failure")]
    KdfFailure,
    #[error("aead encryption or authentication failure")]
    AeadFailure,
    #[error("invalid routing header length")]
    InvalidHeader,
    #[error("invalid elliptic curve point")]
    InvalidCurvePoint,
    #[error("spake2 key confirmation mismatch")]
    KeyConfirmationFailed,
}

#[derive(Zeroize, ZeroizeOnDrop, Clone)]
pub struct SessionKey([u8; 32]);

impl SessionKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn constant_time_eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PinCode(String);

impl PinCode {
    pub fn generate() -> Result<Self, CryptoError> {
        let mut out = Zeroizing::new(String::with_capacity(PIN_LEN));
        let limit = (u8::MAX / 78) * 78;
        let mut byte = Zeroizing::new([0u8; 1]);
        while out.len() < PIN_LEN {
            getrandom::fill(&mut byte[..]).map_err(|_| CryptoError::RngFailure)?;
            if byte[0] < limit {
                out.push(pin_char(byte[0] % 78) as char);
            }
        }
        Ok(Self(core::mem::take(&mut *out)))
    }

    pub fn parse(raw: &str) -> Result<Self, CryptoError> {
        let bytes = raw.as_bytes();
        if bytes.len() != PIN_LEN {
            return Err(CryptoError::InvalidPin);
        }
        let valid = bytes
            .iter()
            .fold(Choice::from(1), |valid, &byte| valid & is_pin_char(byte));
        if !bool::from(valid) {
            return Err(CryptoError::InvalidPin);
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn pin_char(index: u8) -> u8 {
    let mut selected = 0u8;
    for (position, candidate) in PIN_ALPHABET.iter().enumerate() {
        selected.conditional_assign(candidate, (position as u8).ct_eq(&index));
    }
    selected
}

fn is_pin_char(byte: u8) -> Choice {
    PIN_ALPHABET
        .iter()
        .fold(Choice::from(0), |found, candidate| {
            found | candidate.ct_eq(&byte)
        })
}

fn hmac_sha384(key: &[u8], parts: &[&[u8]]) -> [u8; CONFIRM_MAC_LEN] {
    const BLOCK_SIZE: usize = 128;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        key_block[..48].copy_from_slice(&Sha384::digest(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for ((inner, outer), key) in ipad.iter_mut().zip(&mut opad).zip(key_block) {
        *inner ^= key;
        *outer ^= key;
    }
    let mut inner = Sha384::new();
    inner.update(ipad);
    for part in parts {
        inner.update(part);
    }
    let mut outer = Sha384::new();
    outer.update(opad);
    outer.update(inner.finalize());
    let mac = outer.finalize().into();

    key_block.zeroize();
    ipad.zeroize();
    opad.zeroize();
    mac
}

pub fn compute_slot_id(pin: &PinCode) -> [u8; 8] {
    let mut hasher = Sha384::new();
    hasher.update(b"hush-slot-nameplate-p384");
    hasher.update(&pin.as_str().as_bytes()[..PIN_NAMEPLATE_LEN]);
    let digest = hasher.finalize();
    let mut slot = [0u8; 8];
    slot.copy_from_slice(&digest[..8]);
    slot
}

pub fn derive_organizer_rejoin(
    device_key: &[u8; 32],
    initial_pin: &PinCode,
) -> ([u8; 8], [u8; ORG_REJOIN_SECRET_LEN]) {
    let slot_mac = hmac_sha384(
        device_key,
        &[
            b"hush-org-rejoin-slot-p384",
            initial_pin.as_str().as_bytes(),
        ],
    );
    let mut slot = [0u8; 8];
    slot.copy_from_slice(&slot_mac[..8]);

    let secret = hmac_sha384(
        device_key,
        &[
            b"hush-org-rejoin-secret-p384",
            initial_pin.as_str().as_bytes(),
        ],
    );
    (slot, secret)
}

pub fn derive_room_peer_tag(device_key: &[u8; 32], room_id: u32) -> [u8; 8] {
    let mac = hmac_sha384(
        device_key,
        &[b"hush-room-peer-tag-p384", &room_id.to_be_bytes()],
    );
    let mut tag = [0u8; 8];
    tag.copy_from_slice(&mac[..8]);
    tag
}

pub(crate) fn format_security_code(bytes: &[u8; 32]) -> (String, String) {
    let group = |chunks: &[[u8; 4]]| {
        let num = |i: usize| u32::from_be_bytes(chunks[i]) % 100_000;
        format!("{:05}  {:05}  {:05}  {:05}", num(0), num(1), num(2), num(3))
    };
    let chunks = bytes.as_chunks::<4>().0;
    (group(&chunks[..4]), group(&chunks[4..]))
}

pub fn derive_security_code_from_material(
    salt: &[u8],
    info: &[u8],
    material: &[u8],
) -> (String, String) {
    let hk = Hkdf::<Sha384>::new(Some(salt), material);
    let mut okm = Zeroizing::new([0u8; 32]);
    let _ = hk.expand(info, &mut okm[..]);
    format_security_code(&okm)
}

pub fn derive_security_code(live_key: &SessionKey) -> (String, String) {
    derive_security_code_from_material(
        b"hush-security-code-p384-salt",
        b"e2ee-p384-verification-fingerprint",
        live_key.as_bytes(),
    )
}

pub const MEDIA_V3_HEADER_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MediaV3Header {
    pub room_id: u32,
    pub epoch: u32,
    pub sender_id: u16,
    pub stream_tier: u8,
    pub media_kind: u8,
    pub seq_num: u32,
}

impl MediaV3Header {
    pub fn to_bytes(self) -> [u8; MEDIA_V3_HEADER_LEN] {
        let mut out = [0u8; MEDIA_V3_HEADER_LEN];
        out[0..4].copy_from_slice(&self.room_id.to_be_bytes());
        out[4..6].copy_from_slice(&self.sender_id.to_be_bytes());
        out[6] = self.stream_tier;
        out[7] = self.media_kind;
        out[8..12].copy_from_slice(&self.seq_num.to_be_bytes());
        out[12..16].copy_from_slice(&self.epoch.to_be_bytes());
        out
    }

    pub fn from_bytes(buf: &[u8]) -> Result<Self, CryptoError> {
        if buf.len() < MEDIA_V3_HEADER_LEN {
            return Err(CryptoError::InvalidHeader);
        }
        Ok(Self {
            room_id: u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]),
            sender_id: u16::from_be_bytes([buf[4], buf[5]]),
            stream_tier: buf[6],
            media_kind: buf[7],
            seq_num: u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]),
            epoch: u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]),
        })
    }

    fn nonce(self) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[0..4].copy_from_slice(&self.epoch.to_be_bytes());
        n[4..6].copy_from_slice(&self.sender_id.to_be_bytes());
        n[6] = self.media_kind;
        n[8..12].copy_from_slice(&self.seq_num.to_be_bytes());
        n
    }
}

pub struct EpochMediaCipher {
    local_leaf: u16,
    current_epoch: u32,
    current: HashMap<u16, SessionKey>,
    prev_epoch: Option<u32>,
    prev: HashMap<u16, SessionKey>,
}

impl EpochMediaCipher {
    pub fn new(
        local_leaf: u16,
        epoch: u64,
        keys: impl IntoIterator<Item = (u16, SessionKey)>,
    ) -> Self {
        Self {
            local_leaf,
            current_epoch: epoch as u32,
            current: keys.into_iter().collect(),
            prev_epoch: None,
            prev: HashMap::new(),
        }
    }

    pub fn local_sender_id(&self) -> u16 {
        self.local_leaf
    }

    pub fn advance_epoch(&mut self, epoch: u64, keys: impl IntoIterator<Item = (u16, SessionKey)>) {
        self.prev_epoch = Some(self.current_epoch);
        self.prev = core::mem::replace(&mut self.current, keys.into_iter().collect());
        self.prev.retain(|leaf, _| self.current.contains_key(leaf));
        self.current_epoch = epoch as u32;
    }

    pub fn clear(&mut self) {
        self.current.clear();
        self.prev.clear();
        self.prev_epoch = None;
    }

    pub fn seal(
        &self,
        room_id: u32,
        stream_tier: u8,
        media_kind: u8,
        seq_num: u32,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let key = self
            .current
            .get(&self.local_leaf)
            .ok_or(CryptoError::AeadFailure)?;
        let header = MediaV3Header {
            room_id,
            epoch: self.current_epoch,
            sender_id: self.local_leaf,
            stream_tier,
            media_kind,
            seq_num,
        };
        let hdr = header.to_bytes();
        let nonce = header.nonce();
        let mut pkt = Vec::with_capacity(MEDIA_V3_HEADER_LEN + plaintext.len() + 16);
        pkt.extend_from_slice(&hdr);
        pkt.extend_from_slice(plaintext);
        let tag = ChaCha20Poly1305::new(Key::from_slice(key.as_bytes()))
            .encrypt_in_place_detached(
                Nonce::from_slice(&nonce),
                &hdr,
                &mut pkt[MEDIA_V3_HEADER_LEN..],
            )
            .map_err(|_| CryptoError::AeadFailure)?;
        pkt.extend_from_slice(tag.as_slice());
        Ok(pkt)
    }

    pub fn open(&self, packet: &[u8]) -> Result<(MediaV3Header, Vec<u8>), CryptoError> {
        let header = MediaV3Header::from_bytes(packet)?;
        let key = if header.epoch == self.current_epoch {
            self.current.get(&header.sender_id)
        } else if self.prev_epoch == Some(header.epoch) {
            self.prev.get(&header.sender_id)
        } else {
            None
        }
        .ok_or(CryptoError::AeadFailure)?;
        let nonce = header.nonce();
        let pt = ChaCha20Poly1305::new(Key::from_slice(key.as_bytes()))
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &packet[MEDIA_V3_HEADER_LEN..],
                    aad: &packet[..MEDIA_V3_HEADER_LEN],
                },
            )
            .map_err(|_| CryptoError::AeadFailure)?;
        Ok((header, pt))
    }
}

fn pake_nonce_aad(slot_id: &[u8; 8], sender_id: u16, dir: u8) -> ([u8; 12], [u8; 23]) {
    let mut nonce = [0u8; 12];
    nonce[0..8].copy_from_slice(slot_id);
    nonce[8..10].copy_from_slice(&sender_id.to_be_bytes());
    nonce[10] = dir;
    let mut aad = [0u8; 23];
    aad[0..12].copy_from_slice(b"hush-pake-v3");
    aad[12..20].copy_from_slice(slot_id);
    aad[20..22].copy_from_slice(&sender_id.to_be_bytes());
    aad[22] = dir;
    (nonce, aad)
}

pub fn seal_pake_payload(
    pake_key: &SessionKey,
    slot_id: &[u8; 8],
    sender_id: u16,
    dir: u8,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let (nonce, aad) = pake_nonce_aad(slot_id, sender_id, dir);
    ChaCha20Poly1305::new(Key::from_slice(pake_key.as_bytes()))
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::AeadFailure)
}

pub fn open_pake_payload(
    pake_key: &SessionKey,
    slot_id: &[u8; 8],
    sender_id: u16,
    dir: u8,
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let (nonce, aad) = pake_nonce_aad(slot_id, sender_id, dir);
    ChaCha20Poly1305::new(Key::from_slice(pake_key.as_bytes()))
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::AeadFailure)
}

pub fn derive_second_pin(live_key: &SessionKey, epoch: u64) -> Result<PinCode, CryptoError> {
    let hk = Hkdf::<Sha384>::new(Some(b"hush-mutual-pin-p384-salt"), live_key.as_bytes());
    let mut info = [0u8; 23];
    info[..15].copy_from_slice(b"mutual-pin-p384");
    info[15..].copy_from_slice(&epoch.to_be_bytes());
    let mut okm = Zeroizing::new([0u8; 12]);
    hk.expand(&info, &mut okm[..])
        .map_err(|_| CryptoError::KdfFailure)?;

    let mut out = String::with_capacity(PIN_LEN);
    for pair in okm.as_chunks::<2>().0 {
        out.push(pin_char((u16::from_be_bytes(*pair) % 78) as u8) as char);
    }
    Ok(PinCode(out))
}

#[derive(Default)]
pub struct AttemptGuard {
    failures: u8,
}

impl AttemptGuard {
    pub fn new() -> Self {
        Self { failures: 0 }
    }

    pub fn check(&self) -> Result<(), CryptoError> {
        if self.failures >= MAX_AUTH_ATTEMPTS {
            Err(CryptoError::SlotLocked)
        } else {
            Ok(())
        }
    }

    pub fn record_failure(&mut self) -> Result<(), CryptoError> {
        self.failures = self.failures.saturating_add(1);
        self.check()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MicroSfuHeader {
    pub room_id: u32,
    pub sender_id: u16,
    pub stream_tier: u8,
    pub media_kind: u8,
    pub seq_num: u32,
}

impl MicroSfuHeader {
    pub fn to_bytes(self) -> [u8; MICRO_SFU_HEADER_LEN] {
        let mut out = [0u8; MICRO_SFU_HEADER_LEN];
        out[0..4].copy_from_slice(&self.room_id.to_be_bytes());
        out[4..6].copy_from_slice(&self.sender_id.to_be_bytes());
        out[6] = self.stream_tier;
        out[7] = self.media_kind;
        out[8..12].copy_from_slice(&self.seq_num.to_be_bytes());
        out
    }

    pub fn from_bytes(buf: &[u8]) -> Result<Self, CryptoError> {
        if buf.len() < MICRO_SFU_HEADER_LEN {
            return Err(CryptoError::InvalidHeader);
        }
        Ok(Self {
            room_id: u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]),
            sender_id: u16::from_be_bytes([buf[4], buf[5]]),
            stream_tier: buf[6],
            media_kind: buf[7],
            seq_num: u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_guard_locks_after_three_failures() {
        let mut guard = AttemptGuard::new();
        guard.check().unwrap();
        guard.record_failure().unwrap();
        guard.record_failure().unwrap();
        assert!(matches!(
            guard.record_failure(),
            Err(CryptoError::SlotLocked)
        ));
        assert!(matches!(guard.check(), Err(CryptoError::SlotLocked)));
    }

    #[test]
    fn the_relay_prefix_round_trips_and_rejects_short_frames() {
        let header = MicroSfuHeader {
            room_id: 42,
            sender_id: 7,
            stream_tier: 2,
            media_kind: 1,
            seq_num: 99,
        };
        let encoded = header.to_bytes();
        assert_eq!(MicroSfuHeader::from_bytes(&encoded).unwrap(), header);
        assert!(MicroSfuHeader::from_bytes(&encoded[..MICRO_SFU_HEADER_LEN - 1]).is_err());
    }

    #[test]
    fn media_seal_matches_the_standard_aead_layout() {
        let key = [9u8; 32];
        let cipher = EpochMediaCipher::new(7, 3, [(7, SessionKey::from_bytes(key))]);
        let header = MediaV3Header {
            room_id: 42,
            epoch: 3,
            sender_id: 7,
            stream_tier: 2,
            media_kind: 1,
            seq_num: 5,
        };
        let plaintext = b"media payload";
        let expected = ChaCha20Poly1305::new(Key::from_slice(&key))
            .encrypt(
                Nonce::from_slice(&header.nonce()),
                Payload {
                    msg: plaintext,
                    aad: &header.to_bytes(),
                },
            )
            .unwrap();
        let packet = cipher.seal(42, 2, 1, 5, plaintext).unwrap();
        let mut expected_packet = header.to_bytes().to_vec();
        expected_packet.extend_from_slice(&expected);
        assert_eq!(packet, expected_packet);
        assert_eq!(cipher.open(&packet).unwrap(), (header, plaintext.to_vec()));
    }

    #[test]
    fn organizer_secrets_are_device_bound() {
        let pin = PinCode::parse("Ab3!kZ").unwrap();
        let first = derive_organizer_rejoin(&[7u8; 32], &pin);
        let second = derive_organizer_rejoin(&[9u8; 32], &pin);
        assert_ne!(first.0, second.0);
        assert_ne!(first.1, second.1);
    }

    #[test]
    fn hmac_sha384_matches_rfc4231() {
        let hex =
            |bytes: &[u8]| -> String { bytes.iter().map(|byte| format!("{byte:02x}")).collect() };
        assert_eq!(
            hex(&hmac_sha384(b"Jefe", &[b"what do ya want for nothing?"])),
            "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649"
        );
        let long_key = [0xaau8; 131];
        assert_eq!(
            hex(&hmac_sha384(
                &long_key,
                &[b"Test Using Larger Than Block-Size Key - Hash Key First"]
            )),
            "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c60c2ef6ab4030fe8296248df163f44952"
        );
    }
}
