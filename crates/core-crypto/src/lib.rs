use std::collections::HashMap;
pub mod cpace_oquake;
pub mod cpace_p384;
pub mod mlkem1024_p384;
pub mod oquake;
pub mod pq_mlkem1024;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use p384::elliptic_curve::Group;
use p384::elliptic_curve::ff::PrimeField;
use p384::elliptic_curve::sec1::ToSec1Point;
use p384::{AffinePoint, FieldBytes, ProjectivePoint, PublicKey, Scalar};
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

const RFC9382_P384_M: [u8; SPAKE2_SHARE_LEN] = [
    0x03, 0x0f, 0xf0, 0x89, 0x5a, 0xe5, 0xeb, 0xf6, 0x18, 0x70, 0x80, 0xa8, 0x2d, 0x82, 0xb4, 0x2e,
    0x27, 0x65, 0xe3, 0xb2, 0xf8, 0x74, 0x9c, 0x7e, 0x05, 0xeb, 0xa3, 0x66, 0x43, 0x4b, 0x36, 0x3d,
    0x3d, 0xc3, 0x6f, 0x15, 0x31, 0x47, 0x39, 0x07, 0x4d, 0x2e, 0xb8, 0x61, 0x3f, 0xce, 0xec, 0x28,
    0x53,
];

const RFC9382_P384_N: [u8; SPAKE2_SHARE_LEN] = [
    0x02, 0xc7, 0x2c, 0xf2, 0xe3, 0x90, 0x85, 0x3a, 0x1c, 0x1c, 0x4a, 0xd8, 0x16, 0xa6, 0x2f, 0xd1,
    0x58, 0x24, 0xf5, 0x60, 0x78, 0x91, 0x8f, 0x43, 0xf9, 0x22, 0xca, 0x21, 0x51, 0x8f, 0x9c, 0x54,
    0x3b, 0xb2, 0x52, 0xc5, 0x49, 0x02, 0x14, 0xcf, 0x9a, 0xa3, 0xf0, 0xba, 0xab, 0x4b, 0x66, 0x5c,
    0x10,
];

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
        let digest = Sha384::digest(key);
        key_block[..48].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha384::new();
    inner.update(ipad);
    for p in parts {
        inner.update(p);
    }
    let inner_hash = inner.finalize();

    let mut outer = Sha384::new();
    outer.update(opad);
    outer.update(inner_hash);
    let mac: [u8; CONFIRM_MAC_LEN] = outer.finalize().into();

    key_block.zeroize();
    ipad.zeroize();
    opad.zeroize();
    mac
}

pub fn compute_slot_id(pin: &PinCode) -> [u8; 8] {
    let mut hasher = Sha384::new();
    hasher.update(b"p2pcall-slot-nameplate-p384");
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
            b"p2pcall-org-rejoin-slot-p384",
            initial_pin.as_str().as_bytes(),
        ],
    );
    let mut slot = [0u8; 8];
    slot.copy_from_slice(&slot_mac[..8]);

    let secret = hmac_sha384(
        device_key,
        &[
            b"p2pcall-org-rejoin-secret-p384",
            initial_pin.as_str().as_bytes(),
        ],
    );
    (slot, secret)
}

pub fn derive_room_peer_tag(device_key: &[u8; 32], room_id: u32) -> [u8; 8] {
    let mac = hmac_sha384(
        device_key,
        &[b"p2pcall-room-peer-tag-p384", &room_id.to_be_bytes()],
    );
    let mut tag = [0u8; 8];
    tag.copy_from_slice(&mac[..8]);
    tag
}

pub fn derive_security_code_from_material(
    salt: &[u8],
    info: &[u8],
    material: &[u8],
) -> (String, String) {
    let hk = Hkdf::<Sha384>::new(Some(salt), material);
    let mut okm = Zeroizing::new([0u8; 32]);
    let _ = hk.expand(info, &mut okm[..]);
    let groups: Vec<String> = okm
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| format!("{:05}", u32::from_be_bytes(*c) % 100_000))
        .collect();
    (groups[0..4].join("  "), groups[4..8].join("  "))
}

pub fn derive_security_code(session_key: &SessionKey) -> (String, String) {
    derive_security_code_from_material(
        b"p2pcall-security-code-p384-salt",
        b"e2ee-p384-verification-fingerprint",
        session_key.as_bytes(),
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
        let ct = ChaCha20Poly1305::new(Key::from_slice(key.as_bytes()))
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &hdr,
                },
            )
            .map_err(|_| CryptoError::AeadFailure)?;
        let mut pkt = Vec::with_capacity(MEDIA_V3_HEADER_LEN + ct.len());
        pkt.extend_from_slice(&hdr);
        pkt.extend_from_slice(&ct);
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

pub fn derive_mutual_pin(session_key: &SessionKey, epoch: u64) -> Result<PinCode, CryptoError> {
    let hk = Hkdf::<Sha384>::new(
        Some(b"p2pcall-mutual-pin-p384-salt"),
        session_key.as_bytes(),
    );
    let mut info = Vec::with_capacity(23);
    info.extend_from_slice(b"mutual-pin-p384");
    info.extend_from_slice(&epoch.to_be_bytes());
    let mut okm = Zeroizing::new([0u8; 12]);
    hk.expand(&info, &mut okm[..])
        .map_err(|_| CryptoError::KdfFailure)?;

    let mut out = String::with_capacity(PIN_LEN);
    for i in 0..PIN_LEN {
        let word = u16::from_be_bytes([okm[i * 2], okm[i * 2 + 1]]);
        out.push(pin_char((word % 78) as u8) as char);
    }
    Ok(PinCode(out))
}

pub fn wrap_room_key(
    wrapping_key: &SessionKey,
    room_key: &SessionKey,
    room_id: u32,
    epoch: u64,
) -> Result<[u8; WRAPPED_KEY_LEN], CryptoError> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(wrapping_key.as_bytes()));
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes[0..4].copy_from_slice(&room_id.to_be_bytes());
    nonce_bytes[4..12].copy_from_slice(&epoch.to_be_bytes());
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: room_key.as_bytes(),
                aad: b"p2pcall-p384-room-key-wrap",
            },
        )
        .map_err(|_| CryptoError::AeadFailure)?;
    ct.try_into().map_err(|_| CryptoError::AeadFailure)
}

pub fn unwrap_room_key(
    wrapping_key: &SessionKey,
    wrapped: &[u8; WRAPPED_KEY_LEN],
    room_id: u32,
    epoch: u64,
) -> Result<SessionKey, CryptoError> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(wrapping_key.as_bytes()));
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes[0..4].copy_from_slice(&room_id.to_be_bytes());
    nonce_bytes[4..12].copy_from_slice(&epoch.to_be_bytes());
    let mut plain = cipher
        .decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: wrapped,
                aad: b"p2pcall-p384-room-key-wrap",
            },
        )
        .map_err(|_| CryptoError::AeadFailure)?;
    let arr: [u8; 32] = plain
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::AeadFailure)?;
    plain.zeroize();
    Ok(SessionKey::from_bytes(arr))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Spake2Role {
    Host,
    Joiner,
}

fn point_from_compressed(bytes: &[u8; SPAKE2_SHARE_LEN]) -> Result<ProjectivePoint, CryptoError> {
    let pk = PublicKey::from_sec1_bytes(bytes).map_err(|_| CryptoError::InvalidCurvePoint)?;
    Ok(pk.to_projective())
}

fn point_to_compressed(point: ProjectivePoint) -> Result<[u8; SPAKE2_SHARE_LEN], CryptoError> {
    let pk = PublicKey::from_affine(AffinePoint::from(point))
        .map_err(|_| CryptoError::InvalidCurvePoint)?;
    let compressed = pk.as_affine().to_compressed_point();
    let mut out = [0u8; SPAKE2_SHARE_LEN];
    out.copy_from_slice(compressed.as_slice());
    Ok(out)
}

fn generator_m() -> Result<ProjectivePoint, CryptoError> {
    point_from_compressed(&RFC9382_P384_M)
}

fn generator_n() -> Result<ProjectivePoint, CryptoError> {
    point_from_compressed(&RFC9382_P384_N)
}

fn random_nonzero_scalar() -> Result<Scalar, CryptoError> {
    let mut buf = [0u8; 48];
    for _ in 0..64 {
        getrandom::fill(&mut buf).map_err(|_| CryptoError::RngFailure)?;
        let maybe = Option::<Scalar>::from(Scalar::from_repr(FieldBytes::from(buf)));
        buf.zeroize();
        if let Some(s) = maybe
            && !bool::from(s.is_zero())
        {
            return Ok(s);
        }
    }
    Err(CryptoError::RngFailure)
}

fn derive_secret_scalar(secret: &[u8]) -> Result<Scalar, CryptoError> {
    let hk = Hkdf::<Sha384>::new(Some(b"p2pcall-spake2-p384-pw-salt"), secret);
    let mut buf = [0u8; 48];
    for ctr in 0u32..64 {
        let mut info = [0u8; 22];
        info[..18].copy_from_slice(b"spake2-p384-scalar");
        info[18..22].copy_from_slice(&ctr.to_be_bytes());
        hk.expand(&info, &mut buf)
            .map_err(|_| CryptoError::KdfFailure)?;
        let maybe = Option::<Scalar>::from(Scalar::from_repr(FieldBytes::from(buf)));
        buf.zeroize();
        if let Some(s) = maybe
            && !bool::from(s.is_zero())
        {
            return Ok(s);
        }
    }
    Err(CryptoError::KdfFailure)
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Spake2Handshake {
    #[zeroize(skip)]
    role: Spake2Role,
    ephemeral: Scalar,
    pw_scalar: Scalar,
    outbound_bytes: [u8; SPAKE2_SHARE_LEN],
    expected_peer_mac: [u8; CONFIRM_MAC_LEN],
    local_mac: [u8; CONFIRM_MAC_LEN],
    derived_key: Option<SessionKey>,
}

impl Spake2Handshake {
    pub fn start(
        role: Spake2Role,
        pin: &PinCode,
    ) -> Result<(Self, [u8; SPAKE2_SHARE_LEN]), CryptoError> {
        Self::start_with_secret(role, pin.as_str().as_bytes())
    }

    pub fn start_with_secret(
        role: Spake2Role,
        secret: &[u8],
    ) -> Result<(Self, [u8; SPAKE2_SHARE_LEN]), CryptoError> {
        let ephemeral = random_nonzero_scalar()?;
        let pw_scalar = derive_secret_scalar(secret)?;
        let blind = match role {
            Spake2Role::Host => pw_scalar * generator_m()?,
            Spake2Role::Joiner => pw_scalar * generator_n()?,
        };
        let outbound_point = ephemeral * ProjectivePoint::generator() + blind;
        let outbound_bytes = point_to_compressed(outbound_point)?;

        Ok((
            Self {
                role,
                ephemeral,
                pw_scalar,
                outbound_bytes,
                expected_peer_mac: [0u8; CONFIRM_MAC_LEN],
                local_mac: [0u8; CONFIRM_MAC_LEN],
                derived_key: None,
            },
            outbound_bytes,
        ))
    }

    pub fn process_peer_share(
        &mut self,
        peer_share: &[u8; SPAKE2_SHARE_LEN],
    ) -> Result<[u8; CONFIRM_MAC_LEN], CryptoError> {
        let peer_point = point_from_compressed(peer_share)?;
        let unblinded = match self.role {
            Spake2Role::Host => peer_point - self.pw_scalar * generator_n()?,
            Spake2Role::Joiner => peer_point - self.pw_scalar * generator_m()?,
        };

        let shared_point = self.ephemeral * unblinded;
        let shared_bytes = point_to_compressed(shared_point)?;

        let (pa, pb) = match self.role {
            Spake2Role::Host => (&self.outbound_bytes, peer_share),
            Spake2Role::Joiner => (peer_share, &self.outbound_bytes),
        };

        let mut pw_bytes = self.pw_scalar.to_repr();
        let mut tt = Sha384::new();
        tt.update(b"SPAKE2-P384-SHA384-P2PCALL-V3");
        tt.update((pa.len() as u64).to_le_bytes());
        tt.update(pa);
        tt.update((pb.len() as u64).to_le_bytes());
        tt.update(pb);
        tt.update((shared_bytes.len() as u64).to_le_bytes());
        tt.update(shared_bytes);
        tt.update((pw_bytes.len() as u64).to_le_bytes());
        tt.update(pw_bytes.as_slice());
        let transcript: [u8; 48] = tt.finalize().into();
        pw_bytes.as_mut_slice().zeroize();

        let hk = Hkdf::<Sha384>::new(Some(b"p2pcall-spake2-p384-session-salt"), &transcript);
        let mut okm = [0u8; 128];
        hk.expand(b"spake2-p384-keys", &mut okm)
            .map_err(|_| CryptoError::KdfFailure)?;

        let mut session_bytes = [0u8; 32];
        let mut ka_host = [0u8; 48];
        let mut ka_joiner = [0u8; 48];
        session_bytes.copy_from_slice(&okm[0..32]);
        ka_host.copy_from_slice(&okm[32..80]);
        ka_joiner.copy_from_slice(&okm[80..128]);
        okm.zeroize();

        let mac_host = hmac_sha384(&ka_host, &[&transcript]);
        let mac_joiner = hmac_sha384(&ka_joiner, &[&transcript]);
        ka_host.zeroize();
        ka_joiner.zeroize();

        match self.role {
            Spake2Role::Host => {
                self.local_mac = mac_host;
                self.expected_peer_mac = mac_joiner;
            }
            Spake2Role::Joiner => {
                self.local_mac = mac_joiner;
                self.expected_peer_mac = mac_host;
            }
        }

        self.derived_key = Some(SessionKey::from_bytes(session_bytes));
        session_bytes.zeroize();
        Ok(self.local_mac)
    }

    pub fn verify_peer_confirmation(
        &mut self,
        peer_mac: &[u8; CONFIRM_MAC_LEN],
    ) -> Result<SessionKey, CryptoError> {
        if !bool::from(self.expected_peer_mac.ct_eq(peer_mac)) {
            self.derived_key = None;
            return Err(CryptoError::KeyConfirmationFailed);
        }
        self.derived_key
            .take()
            .ok_or(CryptoError::KeyConfirmationFailed)
    }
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

pub struct MediaCipher {
    cipher: ChaCha20Poly1305,
}

impl MediaCipher {
    pub fn new(session_key: &SessionKey) -> Self {
        let key = Key::from_slice(session_key.as_bytes());
        Self {
            cipher: ChaCha20Poly1305::new(key),
        }
    }

    pub fn seal_packet(
        &self,
        header: MicroSfuHeader,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let hdr_bytes = header.to_bytes();
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[0..2].copy_from_slice(&header.sender_id.to_be_bytes());
        nonce_bytes[2] = header.media_kind;
        nonce_bytes[8..12].copy_from_slice(&header.seq_num.to_be_bytes());
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = self
            .cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad: &hdr_bytes,
                },
            )
            .map_err(|_| CryptoError::AeadFailure)?;

        let mut packet = Vec::with_capacity(MICRO_SFU_HEADER_LEN + ciphertext.len());
        packet.extend_from_slice(&hdr_bytes);
        packet.extend_from_slice(&ciphertext);
        Ok(packet)
    }

    pub fn open_packet(&self, packet: &[u8]) -> Result<(MicroSfuHeader, Vec<u8>), CryptoError> {
        let header = MicroSfuHeader::from_bytes(packet)?;
        let hdr_bytes = &packet[..MICRO_SFU_HEADER_LEN];
        let ciphertext = &packet[MICRO_SFU_HEADER_LEN..];

        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[0..2].copy_from_slice(&header.sender_id.to_be_bytes());
        nonce_bytes[2] = header.media_kind;
        nonce_bytes[8..12].copy_from_slice(&header.seq_num.to_be_bytes());
        let nonce = Nonce::from_slice(&nonce_bytes);

        let plaintext = self
            .cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad: hdr_bytes,
                },
            )
            .map_err(|_| CryptoError::AeadFailure)?;

        Ok((header, plaintext))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spake2_p384_roundtrip_key_wrap_and_mutual_pin_rotation() {
        assert!(generator_m().is_ok());
        assert!(generator_n().is_ok());

        let pin = PinCode::generate().unwrap();
        let (mut host, host_share) = Spake2Handshake::start(Spake2Role::Host, &pin).unwrap();
        let (mut joiner, joiner_share) = Spake2Handshake::start(Spake2Role::Joiner, &pin).unwrap();
        assert_eq!(host_share.len(), SPAKE2_SHARE_LEN);

        let host_mac = host.process_peer_share(&joiner_share).unwrap();
        let joiner_mac = joiner.process_peer_share(&host_share).unwrap();
        assert_eq!(host_mac.len(), CONFIRM_MAC_LEN);

        let host_key = host.verify_peer_confirmation(&joiner_mac).unwrap();
        let joiner_key = joiner.verify_peer_confirmation(&host_mac).unwrap();
        assert!(host_key.constant_time_eq(&joiner_key));

        let wrapped = wrap_room_key(&host_key, &host_key, 42, 0).unwrap();
        let unwrapped = unwrap_room_key(&joiner_key, &wrapped, 42, 0).unwrap();
        assert!(unwrapped.constant_time_eq(&host_key));
        assert_eq!(
            derive_security_code(&host_key),
            derive_security_code(&unwrapped)
        );

        let m0_a = derive_mutual_pin(&host_key, 0).unwrap();
        let m0_b = derive_mutual_pin(&unwrapped, 0).unwrap();
        let m1_a = derive_mutual_pin(&host_key, 1).unwrap();
        assert_eq!(m0_a.as_str(), m0_b.as_str());
        assert_ne!(m0_a.as_str(), m1_a.as_str());

        let cipher = MediaCipher::new(&host_key);
        let hdr = MicroSfuHeader {
            room_id: 42,
            sender_id: 1,
            stream_tier: 3,
            media_kind: 1,
            seq_num: 99,
        };
        let sealed = cipher.seal_packet(hdr, b"opus-frame").unwrap();
        let (decoded_hdr, plain) = cipher.open_packet(&sealed).unwrap();
        assert_eq!(decoded_hdr, hdr);
        assert_eq!(plain, b"opus-frame");
    }

    #[test]
    fn organizer_rejoin_p384_derivation_is_device_bound() {
        let pin = PinCode::parse("Ab3!kZ").unwrap();
        let org_key = [7u8; 32];
        let other_key = [9u8; 32];

        let (org_slot, org_secret) = derive_organizer_rejoin(&org_key, &pin);
        let (other_slot, other_secret) = derive_organizer_rejoin(&other_key, &pin);
        assert_ne!(org_slot, other_slot);
        assert_ne!(org_secret, other_secret);

        let (mut broker, broker_share) =
            Spake2Handshake::start_with_secret(Spake2Role::Host, &org_secret).unwrap();
        let (mut rejoiner, rejoin_share) =
            Spake2Handshake::start_with_secret(Spake2Role::Joiner, &org_secret).unwrap();
        let broker_mac = broker.process_peer_share(&rejoin_share).unwrap();
        let rejoin_mac = rejoiner.process_peer_share(&broker_share).unwrap();
        let k1 = broker.verify_peer_confirmation(&rejoin_mac).unwrap();
        let k2 = rejoiner.verify_peer_confirmation(&broker_mac).unwrap();
        assert!(k1.constant_time_eq(&k2));
    }

    #[test]
    fn wrong_pin_p384_fails_and_locks_after_three_attempts() {
        let host_pin = PinCode::parse("Ab3!kZ").unwrap();
        let wrong_pin = PinCode::parse("Ab3!kY").unwrap();
        let mut guard = AttemptGuard::new();

        for attempt in 0..3 {
            guard.check().unwrap();
            let (mut host, host_share) =
                Spake2Handshake::start(Spake2Role::Host, &host_pin).unwrap();
            let (mut joiner, joiner_share) =
                Spake2Handshake::start(Spake2Role::Joiner, &wrong_pin).unwrap();
            let _ = host.process_peer_share(&joiner_share).unwrap();
            let joiner_mac = joiner.process_peer_share(&host_share).unwrap();
            assert!(host.verify_peer_confirmation(&joiner_mac).is_err());
            let res = guard.record_failure();
            if attempt < 2 {
                assert!(res.is_ok());
            } else {
                assert!(matches!(res, Err(CryptoError::SlotLocked)));
            }
        }
        assert!(matches!(guard.check(), Err(CryptoError::SlotLocked)));
    }
}
