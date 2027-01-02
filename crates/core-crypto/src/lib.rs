use std::collections::HashMap;
use std::sync::Mutex;
pub mod cpace_oquake;
pub mod cpace_p384;
pub mod memlock;
pub mod mlkem1024_p384;
pub mod oquake;
pub mod pq_mlkem1024;
use chacha20poly1305::aead::{Aead, AeadInPlace, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use p384::elliptic_curve::{
    ff::PrimeField, group::Group, point::AffineCoordinates, sec1::ToSec1Point,
};
use p384::{ProjectivePoint, PublicKey, Scalar};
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

pub fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub const RELAY_ECDH_PK_LEN: usize = 49;

pub struct RelayEphemeralKeypair {
    secret: Zeroizing<Scalar>,
    public: [u8; RELAY_ECDH_PK_LEN],
}

impl RelayEphemeralKeypair {
    pub fn generate() -> Result<Self, CryptoError> {
        let mut raw = Zeroizing::new([0u8; 48]);
        loop {
            getrandom::fill(&mut raw[..]).map_err(|_| CryptoError::RngFailure)?;
            let ct = Scalar::from_repr((*raw).into());
            if bool::from(ct.is_some()) {
                let scalar = ct.unwrap();
                if bool::from(scalar.is_zero()) {
                    continue;
                }
                let point = (ProjectivePoint::GENERATOR * scalar).to_affine();
                let encoded = point.to_sec1_point(true);
                let public: [u8; RELAY_ECDH_PK_LEN] = encoded
                    .as_bytes()
                    .try_into()
                    .map_err(|_| CryptoError::InvalidCurvePoint)?;
                return Ok(Self {
                    secret: Zeroizing::new(scalar),
                    public,
                });
            }
        }
    }

    pub fn public_bytes(&self) -> [u8; RELAY_ECDH_PK_LEN] {
        self.public
    }

    pub fn derive_session_key(
        &self,
        peer_public: &[u8; RELAY_ECDH_PK_LEN],
        relay_psk: Option<&[u8; 32]>,
        transcript_tag: &[u8],
    ) -> Result<[u8; 32], CryptoError> {
        let peer_pk =
            PublicKey::from_sec1_bytes(peer_public).map_err(|_| CryptoError::InvalidCurvePoint)?;
        let shared_proj = ProjectivePoint::from(peer_pk.as_affine()) * *self.secret;
        if bool::from(shared_proj.is_identity()) {
            return Err(CryptoError::InvalidCurvePoint);
        }
        let shared = shared_proj.to_affine();
        let x = shared.x();
        let mut ikm = Zeroizing::new(Vec::with_capacity(x.len() + 32));
        ikm.extend_from_slice(&x);
        if let Some(psk) = relay_psk {
            ikm.extend_from_slice(psk);
        }
        let hk = Hkdf::<Sha384>::new(Some(b"hush-relay-session-v4"), &ikm);
        let mut key = [0u8; 32];
        hk.expand(transcript_tag, &mut key)
            .map_err(|_| CryptoError::KdfFailure)?;
        Ok(key)
    }
}

pub fn sign_relay_handshake(
    psk: &[u8; 32],
    slot_id: &[u8; 8],
    sender_id: u16,
    client_pk: &[u8; RELAY_ECDH_PK_LEN],
    relay_pk: &[u8; RELAY_ECDH_PK_LEN],
    version: u8,
) -> [u8; CONFIRM_MAC_LEN] {
    let sender = sender_id.to_be_bytes();
    let ver = [version];
    hmac_sha384(
        psk,
        &[
            b"hush-relay-ack-v4",
            slot_id,
            &sender,
            client_pk,
            relay_pk,
            &ver,
        ],
    )
}

pub fn verify_relay_handshake(
    psk: &[u8; 32],
    slot_id: &[u8; 8],
    sender_id: u16,
    client_pk: &[u8; RELAY_ECDH_PK_LEN],
    relay_pk: &[u8; RELAY_ECDH_PK_LEN],
    version: u8,
    tag: &[u8; CONFIRM_MAC_LEN],
) -> bool {
    let expected = sign_relay_handshake(psk, slot_id, sender_id, client_pk, relay_pk, version);
    bool::from(expected.ct_eq(tag))
}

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
    #[error("duplicate or out-of-window media replay detected")]
    ReplayDetected,
    #[error("media packet room identifier mismatch")]
    InvalidRoom,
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
    digest[..8].try_into().unwrap()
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
    let slot = slot_mac[..8].try_into().unwrap();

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
    mac[..8].try_into().unwrap()
}

pub(crate) fn format_security_code_stream(bytes: &[u8]) -> (String, String) {
    const LIMIT: u32 = (u32::MAX / 100_000) * 100_000;
    let mut digits = [0u32; 8];
    let mut found = 0usize;
    for &chunk in bytes.as_chunks::<4>().0 {
        let val = u32::from_be_bytes(chunk);
        if val < LIMIT {
            digits[found] = val % 100_000;
            found += 1;
            if found == 8 {
                break;
            }
        }
    }
    if found < 8 {
        for (slot, &chunk) in digits[found..].iter_mut().zip(bytes.as_chunks::<4>().0) {
            *slot = u32::from_be_bytes(chunk) % 100_000;
        }
    }
    (
        format!(
            "{:05}  {:05}  {:05}  {:05}",
            digits[0], digits[1], digits[2], digits[3]
        ),
        format!(
            "{:05}  {:05}  {:05}  {:05}",
            digits[4], digits[5], digits[6], digits[7]
        ),
    )
}

pub(crate) fn format_security_code(bytes: &[u8; 32]) -> (String, String) {
    format_security_code_stream(bytes)
}

pub fn derive_security_code_from_material(
    salt: &[u8],
    info: &[u8],
    material: &[u8],
) -> (String, String) {
    let hk = Hkdf::<Sha384>::new(Some(salt), material);
    let mut okm = Zeroizing::new([0u8; 64]);
    let _ = hk.expand(info, &mut okm[..]);
    format_security_code_stream(&okm[..])
}

pub fn derive_room_sas_binding(
    epoch_authenticator: &[u8],
    room_id: u32,
    slot_id: &[u8; 8],
    protocol_version: u8,
    member_ids: &[u16],
) -> (String, String) {
    let mut sorted = member_ids.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut info = Vec::with_capacity(16 + sorted.len() * 2);
    info.extend_from_slice(&room_id.to_be_bytes());
    info.extend_from_slice(slot_id);
    info.push(protocol_version);
    info.extend_from_slice(&(sorted.len() as u16).to_be_bytes());
    for id in sorted {
        info.extend_from_slice(&id.to_be_bytes());
    }
    derive_security_code_from_material(b"hush-room-sas-v4-salt", &info, epoch_authenticator)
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

type ReplayWindowMap = Mutex<HashMap<(u32, u16, u8), (u32, u64)>>;

pub struct EpochMediaCipher {
    local_leaf: u16,
    current_epoch: u32,
    current: HashMap<u16, SessionKey>,
    prev_epoch: Option<u32>,
    prev: HashMap<u16, SessionKey>,
    tx_high: Mutex<HashMap<(u32, u8), u32>>,
    rx_replay: ReplayWindowMap,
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
            tx_high: Mutex::new(HashMap::new()),
            rx_replay: Mutex::new(HashMap::new()),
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
        if let Ok(mut tx) = self.tx_high.lock() {
            tx.retain(|&(e, _), _| e == self.current_epoch);
        }
        if let Ok(mut rx) = self.rx_replay.lock() {
            rx.retain(|&(e, _, _), _| e == self.current_epoch || self.prev_epoch == Some(e));
        }
    }

    pub fn clear(&mut self) {
        self.current.clear();
        self.prev.clear();
        self.prev_epoch = None;
        if let Ok(mut tx) = self.tx_high.lock() {
            tx.clear();
        }
        if let Ok(mut rx) = self.rx_replay.lock() {
            rx.clear();
        }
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

    /// Seals media while enforcing strictly increasing `seq_num` per `(epoch, media_kind)` to prevent nonce reuse.
    pub fn seal_monotonic(
        &self,
        room_id: u32,
        stream_tier: u8,
        media_kind: u8,
        seq_num: u32,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        {
            let mut tx = self.tx_high.lock().map_err(|_| CryptoError::AeadFailure)?;
            let key = (self.current_epoch, media_kind);
            if let Some(&prev) = tx.get(&key)
                && seq_num <= prev
            {
                return Err(CryptoError::ReplayDetected);
            }
            tx.insert(key, seq_num);
        }
        self.seal(room_id, stream_tier, media_kind, seq_num, plaintext)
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

    /// Decrypts a media frame while enforcing `expected_room_id` and a 64-packet sliding anti-replay window.
    pub fn open_for_room(
        &self,
        expected_room_id: u32,
        packet: &[u8],
    ) -> Result<(MediaV3Header, Vec<u8>), CryptoError> {
        let (header, pt) = self.open(packet)?;
        if header.room_id != expected_room_id {
            return Err(CryptoError::InvalidRoom);
        }
        let mut rx = self
            .rx_replay
            .lock()
            .map_err(|_| CryptoError::ReplayDetected)?;
        let key = (header.epoch, header.sender_id, header.media_kind);
        match rx.get_mut(&key) {
            None => {
                rx.insert(key, (header.seq_num, 1));
            }
            Some((high, window)) => {
                if header.seq_num > *high {
                    let shift = header.seq_num - *high;
                    *window = if shift >= 64 {
                        1
                    } else {
                        (*window << shift) | 1
                    };
                    *high = header.seq_num;
                } else {
                    let age = *high - header.seq_num;
                    if age >= 64 || ((*window >> age) & 1) != 0 {
                        return Err(CryptoError::ReplayDetected);
                    }
                    *window |= 1u64 << age;
                }
            }
        }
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
        Self::default()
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

    #[test]
    fn replay_and_cross_room_packets_are_rejected_and_seq_is_monotonic() {
        let cipher = EpochMediaCipher::new(7, 3, [(7, SessionKey::from_bytes([9u8; 32]))]);
        let p1 = cipher.seal_monotonic(42, 2, 1, 10, b"first").unwrap();
        assert!(matches!(
            cipher.seal_monotonic(42, 2, 1, 10, b"reuse"),
            Err(CryptoError::ReplayDetected)
        ));
        assert!(matches!(
            cipher.open_for_room(99, &p1),
            Err(CryptoError::InvalidRoom)
        ));
        assert_eq!(cipher.open_for_room(42, &p1).unwrap().1, b"first");
        assert!(matches!(
            cipher.open_for_room(42, &p1),
            Err(CryptoError::ReplayDetected)
        ));
    }

    #[test]
    fn room_sas_binding_commits_room_slot_version_and_members() {
        let auth = [0xab; 32];
        let a = derive_room_sas_binding(&auth, 7, &[1; 8], 4, &[10, 20, 30]);
        let b = derive_room_sas_binding(&auth, 7, &[1; 8], 4, &[30, 10, 20]);
        assert_eq!(a, b);
        assert_ne!(
            a,
            derive_room_sas_binding(&auth, 8, &[1; 8], 4, &[10, 20, 30])
        );
        assert_ne!(
            a,
            derive_room_sas_binding(&auth, 7, &[2; 8], 4, &[10, 20, 30])
        );
        assert_ne!(
            a,
            derive_room_sas_binding(&auth, 7, &[1; 8], 3, &[10, 20, 30])
        );
        assert_ne!(
            a,
            derive_room_sas_binding(&auth, 7, &[1; 8], 4, &[10, 20, 31])
        );
    }
}
