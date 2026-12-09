#![forbid(unsafe_code)]

use crate::chunk::{COOKIE_LEN, Chunk};
use crate::{CONTROL_MAGIC, NetError};
use core_crypto::CryptoError;
use hkdf::Hkdf;
use sha2::Sha384;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const COOKIE_REQUEST_TYPE: u8 = 13;
pub const COOKIE_CHALLENGE_TYPE: u8 = 14;
pub const COOKIE_FRAME_LEN: usize = 15 + COOKIE_LEN;
pub const COOKIE_WINDOW: Duration = Duration::from_secs(60);

const COOKIE_LABEL: &[u8] = b"hush-relay-cookie-v1";
const SECRET_LEN: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CookieFrame {
    Request {
        slot_id: [u8; 8],
        sender_id: u16,
    },
    Challenge {
        slot_id: [u8; 8],
        sender_id: u16,
        cookie: [u8; COOKIE_LEN],
    },
}

impl CookieFrame {
    pub fn encode(&self) -> Vec<u8> {
        let (frame_type, slot_id, sender_id, tail) = match self {
            Self::Request { slot_id, sender_id } => {
                (COOKIE_REQUEST_TYPE, slot_id, sender_id, [0u8; COOKIE_LEN])
            }
            Self::Challenge {
                slot_id,
                sender_id,
                cookie,
            } => (COOKIE_CHALLENGE_TYPE, slot_id, sender_id, *cookie),
        };
        let mut out = Vec::with_capacity(COOKIE_FRAME_LEN);
        out.extend_from_slice(&CONTROL_MAGIC);
        out.push(frame_type);
        out.extend_from_slice(slot_id);
        out.extend_from_slice(&sender_id.to_be_bytes());
        out.extend_from_slice(&tail);
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, NetError> {
        if buf.len() != COOKIE_FRAME_LEN || buf[0..4] != CONTROL_MAGIC {
            return Err(NetError::InvalidControlFrame);
        }
        let mut slot_id = [0u8; 8];
        slot_id.copy_from_slice(&buf[5..13]);
        let sender_id = u16::from_be_bytes([buf[13], buf[14]]);
        let mut tail = [0u8; COOKIE_LEN];
        tail.copy_from_slice(&buf[15..]);
        match buf[4] {
            COOKIE_REQUEST_TYPE if tail == [0u8; COOKIE_LEN] => {
                Ok(Self::Request { slot_id, sender_id })
            }
            COOKIE_CHALLENGE_TYPE => Ok(Self::Challenge {
                slot_id,
                sender_id,
                cookie: tail,
            }),
            _ => Err(NetError::InvalidControlFrame),
        }
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CookieJar {
    secret: [u8; SECRET_LEN],
    #[zeroize(skip)]
    origin: Instant,
}

impl CookieJar {
    pub fn new(now: Instant) -> Result<Self, NetError> {
        let mut jar = Self {
            secret: [0u8; SECRET_LEN],
            origin: now,
        };
        getrandom::fill(&mut jar.secret).map_err(|_| NetError::Crypto(CryptoError::RngFailure))?;
        Ok(jar)
    }

    pub fn from_secret(secret: &[u8; SECRET_LEN], now: Instant) -> Self {
        Self {
            secret: *secret,
            origin: now,
        }
    }

    pub fn issue(&self, source: SocketAddr, slot_id: &[u8; 8], now: Instant) -> [u8; COOKIE_LEN] {
        self.mac(self.window(now), source, slot_id)
    }

    pub fn verify(
        &self,
        cookie: &[u8; COOKIE_LEN],
        source: SocketAddr,
        slot_id: &[u8; 8],
        now: Instant,
    ) -> bool {
        let window = self.window(now);
        let current = self
            .mac(window, source, slot_id)
            .as_slice()
            .ct_eq(cookie.as_slice());
        let previous = match window.checked_sub(1) {
            Some(earlier) => self
                .mac(earlier, source, slot_id)
                .as_slice()
                .ct_eq(cookie.as_slice()),
            None => Choice::from(0),
        };
        bool::from(current | previous)
    }

    fn window(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.origin).as_secs() / COOKIE_WINDOW.as_secs()
    }

    fn mac(&self, window: u64, source: SocketAddr, slot_id: &[u8; 8]) -> [u8; COOKIE_LEN] {
        let address = match source.ip() {
            IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
            IpAddr::V6(v6) => v6.octets(),
        };
        let mut input = Vec::with_capacity(COOKIE_LABEL.len() + 34);
        input.extend_from_slice(COOKIE_LABEL);
        input.extend_from_slice(&window.to_be_bytes());
        input.extend_from_slice(&address);
        input.extend_from_slice(&source.port().to_be_bytes());
        input.extend_from_slice(slot_id);
        let (tag, _) = Hkdf::<Sha384>::extract(Some(&self.secret), &input);
        let mut cookie = [0u8; COOKIE_LEN];
        cookie.copy_from_slice(&tag[..COOKIE_LEN]);
        cookie
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateDecision {
    Forward,
    Reply(Vec<u8>),
    Drop,
}

pub struct AddressGate {
    jar: CookieJar,
}

impl AddressGate {
    pub fn new(jar: CookieJar) -> Self {
        Self { jar }
    }

    pub fn on_cookie_request(
        &self,
        source: SocketAddr,
        datagram: &[u8],
        now: Instant,
    ) -> GateDecision {
        match CookieFrame::decode(datagram) {
            Ok(CookieFrame::Request { slot_id, sender_id }) => {
                self.challenge(source, slot_id, sender_id, now)
            }
            _ => GateDecision::Drop,
        }
    }

    pub fn on_chunk(
        &self,
        source: SocketAddr,
        chunk: &Chunk,
        datagram_len: usize,
        now: Instant,
    ) -> GateDecision {
        let slot_id = chunk.route.slot_id;
        let sender_id = chunk.route.sender_id;
        match &chunk.cookie {
            Some(cookie) if self.jar.verify(cookie, source, &slot_id, now) => GateDecision::Forward,
            _ if datagram_len >= COOKIE_FRAME_LEN => {
                self.challenge(source, slot_id, sender_id, now)
            }
            _ => GateDecision::Drop,
        }
    }

    fn challenge(
        &self,
        source: SocketAddr,
        slot_id: [u8; 8],
        sender_id: u16,
        now: Instant,
    ) -> GateDecision {
        let cookie = self.jar.issue(source, &slot_id, now);
        GateDecision::Reply(
            CookieFrame::Challenge {
                slot_id,
                sender_id,
                cookie,
            }
            .encode(),
        )
    }
}
