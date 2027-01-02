#![forbid(unsafe_code)]

use crate::chunk::{COOKIE_LEN, Route, split_message};
use crate::cookie::CookieFrame;
use crate::{
    ControlSignal, NetError, PROTOCOL_VERSION, TrafficShapingConfig, pad_to_bucket,
    unpad_from_bucket,
};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use core_crypto::{RELAY_ECDH_PK_LEN, RelayEphemeralKeypair, verify_relay_handshake};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use zeroize::Zeroize;

pub const RELAY_RESEND_WINDOW: Duration = Duration::from_secs(10);
pub const RELAY_RECENT_MESSAGES: usize = 16;
pub const RELAY_COOKIE_SCOPE: [u8; 8] = [0u8; 8];

pub const RELAY_NONCE_LEN: usize = 12;

struct Sent {
    route: Route,
    message: Vec<u8>,
    cookie: Option<[u8; COOKIE_LEN]>,
    sent_at: Instant,
}

impl Drop for Sent {
    fn drop(&mut self) {
        self.route.slot_id.zeroize();
        self.message.zeroize();
        self.cookie.zeroize();
    }
}

pub struct RelayLink {
    relay: SocketAddr,
    sender_id: u16,
    key: Option<[u8; 32]>,
    session_key: Option<[u8; 32]>,
    pending_ecdh: Option<(RelayEphemeralKeypair, [u8; 8])>,
    hop2: Option<(SocketAddr, Option<[u8; 32]>)>,
    shaping: TrafficShapingConfig,
    cookie: Option<[u8; COOKIE_LEN]>,
    next_message_id: u32,
    recent: VecDeque<Sent>,
}

impl Drop for RelayLink {
    fn drop(&mut self) {
        self.cookie.zeroize();
        if let Some(key) = &mut self.key {
            key.zeroize();
        }
        if let Some(key) = &mut self.session_key {
            key.zeroize();
        }
        if let Some((_, ref mut key)) = self.hop2
            && let Some(k) = key
        {
            k.zeroize();
        }
    }
}

pub fn route_slot(signal: &ControlSignal) -> [u8; 8] {
    match signal {
        ControlSignal::RegisterSlot { slot_id, .. }
        | ControlSignal::JoinSlot { slot_id, .. }
        | ControlSignal::Spake2Reply { slot_id, .. }
        | ControlSignal::KeyConfirm { slot_id, .. }
        | ControlSignal::BurnSlot { slot_id }
        | ControlSignal::SlotLocked { slot_id }
        | ControlSignal::HostConfirm { slot_id, .. }
        | ControlSignal::SlotExpired { slot_id }
        | ControlSignal::AuthFailed { slot_id, .. }
        | ControlSignal::SlotTaken { slot_id }
        | ControlSignal::UpdateNeeded { slot_id, .. }
        | ControlSignal::PakeInit { slot_id, .. }
        | ControlSignal::PakeResp { slot_id, .. }
        | ControlSignal::PakeFin { slot_id, .. }
        | ControlSignal::KeyPackage { slot_id, .. }
        | ControlSignal::Welcome { slot_id, .. }
        | ControlSignal::Commit { slot_id, .. }
        | ControlSignal::RelaySessionInit { slot_id, .. }
        | ControlSignal::RelaySessionAck { slot_id, .. } => *slot_id,
        ControlSignal::PunchProbe { room_id, .. }
        | ControlSignal::PunchAck { room_id, .. }
        | ControlSignal::SfuSubscribe { room_id, .. } => {
            let mut slot_id = [0u8; 8];
            slot_id[..4].copy_from_slice(&room_id.to_be_bytes());
            slot_id
        }
        ControlSignal::HopForward { .. } => [0u8; 8],
    }
}

impl RelayLink {
    pub fn new(relay: SocketAddr, sender_id: u16) -> Self {
        Self {
            relay,
            sender_id,
            key: None,
            session_key: None,
            pending_ecdh: None,
            hop2: None,
            shaping: TrafficShapingConfig::default(),
            cookie: None,
            next_message_id: 0,
            recent: VecDeque::new(),
        }
    }

    pub fn new_with_key(relay: SocketAddr, sender_id: u16, key: [u8; 32]) -> Self {
        let mut link = Self::new(relay, sender_id);
        link.key = Some(key);
        link
    }

    pub fn set_shaping(&mut self, shaping: TrafficShapingConfig) {
        self.shaping = shaping;
    }

    pub fn set_hop2(&mut self, hop2: SocketAddr, key: Option<[u8; 32]>) {
        self.hop2 = Some((hop2, key));
    }

    pub fn shaping(&self) -> TrafficShapingConfig {
        self.shaping
    }

    pub fn session_key(&self) -> Option<[u8; 32]> {
        self.session_key
    }

    pub fn active_seal_key(&self) -> Option<[u8; 32]> {
        self.session_key.or(self.key)
    }

    pub fn initiate_session(&mut self, slot_id: [u8; 8]) -> Result<Vec<u8>, NetError> {
        let kp = RelayEphemeralKeypair::generate()?;
        let pkt = ControlSignal::RelaySessionInit {
            slot_id,
            sender_id: self.sender_id,
            client_pk: kp.public_bytes(),
            version: PROTOCOL_VERSION,
        }
        .encode();
        self.pending_ecdh = Some((kp, slot_id));
        Ok(match self.key {
            Some(k) => seal_envelope(&k, &pkt),
            None => pkt,
        })
    }

    pub fn on_session_ack(&mut self, source: SocketAddr, envelope: &[u8]) -> bool {
        if source != self.relay {
            return false;
        }
        let plain = match self.key {
            Some(k) => match relay_open(&k, envelope) {
                Some(p) => p,
                None => return false,
            },
            None => envelope.to_vec(),
        };
        let Ok(ControlSignal::RelaySessionAck {
            slot_id,
            sender_id,
            relay_pk,
            tag,
            version,
        }) = ControlSignal::decode(&plain)
        else {
            return false;
        };
        if version != PROTOCOL_VERSION || sender_id != self.sender_id {
            return false;
        }
        let Some((kp, expected_slot)) = self.pending_ecdh.take() else {
            return false;
        };
        if slot_id != expected_slot {
            return false;
        }
        let client_pk: [u8; RELAY_ECDH_PK_LEN] = kp.public_bytes();
        if let Some(psk) = &self.key
            && !verify_relay_handshake(
                psk, &slot_id, sender_id, &client_pk, &relay_pk, version, &tag,
            )
        {
            return false;
        }
        let Ok(derived) = kp.derive_session_key(&relay_pk, self.key.as_ref(), &slot_id) else {
            return false;
        };
        self.session_key = Some(derived);
        true
    }

    pub fn relay(&self) -> SocketAddr {
        self.relay
    }
    pub fn sender_id(&self) -> u16 {
        self.sender_id
    }
    pub fn cookie(&self) -> Option<[u8; COOKIE_LEN]> {
        self.cookie
    }
    pub fn key(&self) -> Option<[u8; 32]> {
        self.key
    }

    pub fn cookie_request(&self) -> Vec<u8> {
        CookieFrame::Request {
            slot_id: RELAY_COOKIE_SCOPE,
            sender_id: self.sender_id,
        }
        .encode()
    }

    pub fn sealed_cookie_request(&self) -> Vec<u8> {
        self.seal_datagram(self.cookie_request())
    }

    pub fn wrap_outbound(&self, datagram: &[u8]) -> Vec<u8> {
        self.seal_datagram(datagram.to_vec())
    }

    fn seal_datagram(&self, datagram: Vec<u8>) -> Vec<u8> {
        let shaped = if self.shaping.pad_to_buckets {
            pad_to_bucket(&datagram)
        } else {
            datagram
        };
        if let Some((hop2_addr, hop2_key)) = self.hop2 {
            let inner = match hop2_key {
                Some(k) => seal_envelope(&k, &shaped),
                None => shaped,
            };
            let fwd = ControlSignal::HopForward {
                next_hop: hop2_addr,
                inner,
            }
            .encode();
            return match self.active_seal_key() {
                Some(k) => seal_envelope(&k, &fwd),
                None => fwd,
            };
        }
        match self.active_seal_key() {
            Some(key) => seal_envelope(&key, &shaped),
            None => shaped,
        }
    }

    pub fn open_inbound(&self, envelope: &[u8]) -> Option<Vec<u8>> {
        let opened = match self.session_key {
            Some(sk) => relay_open(&sk, envelope)
                .or_else(|| self.key.and_then(|k| relay_open(&k, envelope)))?,
            None => match self.key {
                Some(k) => relay_open(&k, envelope)?,
                None => envelope.to_vec(),
            },
        };
        let unwrapped =
            if let Ok(ControlSignal::HopForward { inner, .. }) = ControlSignal::decode(&opened) {
                if let Some((_, Some(k2))) = self.hop2 {
                    relay_open(&k2, &inner)?
                } else {
                    inner
                }
            } else if let Some((_, Some(k2))) = self.hop2 {
                relay_open(&k2, &opened)?
            } else {
                opened
            };
        if let Some(unpadded) = unpad_from_bucket(&unwrapped) {
            Some(unpadded.to_vec())
        } else {
            Some(unwrapped)
        }
    }

    pub fn datagrams(
        &mut self,
        signal: &ControlSignal,
        now: Instant,
    ) -> Result<Vec<Vec<u8>>, NetError> {
        let message = signal.encode();
        let route = Route {
            slot_id: route_slot(signal),
            sender_id: self.sender_id,
            kind: message[4],
        };
        let datagrams = self.split(route, &message)?;
        self.prune(now);
        self.recent.push_back(Sent {
            route,
            message,
            cookie: self.cookie,
            sent_at: now,
        });
        while self.recent.len() > RELAY_RECENT_MESSAGES {
            self.recent.pop_front();
        }
        Ok(datagrams
            .into_iter()
            .map(|d| self.seal_datagram(d))
            .collect())
    }

    pub fn on_challenge(&mut self, source: SocketAddr, frame: &[u8], now: Instant) -> Vec<Vec<u8>> {
        if source != self.relay {
            return Vec::new();
        }
        let Ok(CookieFrame::Challenge {
            slot_id,
            sender_id,
            cookie,
        }) = CookieFrame::decode(frame)
        else {
            return Vec::new();
        };
        if sender_id != self.sender_id {
            return Vec::new();
        }
        self.cookie = Some(cookie);
        self.prune(now);
        let mut recent = std::mem::take(&mut self.recent);
        let mut kinds_done = [false; 256];
        let mut resend = Vec::new();
        for (index, sent) in recent.iter_mut().enumerate().rev() {
            if sent.route.slot_id != slot_id || sent.cookie == Some(cookie) {
                continue;
            }
            let kind = usize::from(sent.route.kind);
            if !kinds_done[kind] {
                kinds_done[kind] = true;
                resend.push(index);
            }
            sent.cookie = Some(cookie);
            sent.sent_at = now;
        }
        let mut datagrams = Vec::new();
        for index in resend.into_iter().rev() {
            let sent = &recent[index];
            if let Ok(parts) = self.split(sent.route, &sent.message) {
                datagrams.extend(parts);
            }
        }
        self.recent = recent;
        datagrams
            .into_iter()
            .map(|d| self.seal_datagram(d))
            .collect()
    }

    fn split(&mut self, route: Route, message: &[u8]) -> Result<Vec<Vec<u8>>, NetError> {
        let message_id = self.next_message_id;
        let datagrams = split_message(route, message_id, self.cookie, message)?;
        self.next_message_id = message_id.wrapping_add(1);
        Ok(datagrams)
    }

    fn prune(&mut self, now: Instant) {
        self.recent
            .retain(|sent| now.saturating_duration_since(sent.sent_at) <= RELAY_RESEND_WINDOW);
    }
}

pub fn relay_seal(key: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    seal_envelope(key, plaintext)
}

pub fn relay_open(key: &[u8; 32], envelope: &[u8]) -> Option<Vec<u8>> {
    let mut plaintext = envelope.to_vec();
    let len = relay_open_in_place(key, &mut plaintext)?;
    plaintext.truncate(len);
    Some(plaintext)
}

fn seal_envelope(key: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; RELAY_NONCE_LEN];
    getrandom::fill(&mut nonce).expect("relay envelope nonce");
    let mut out = Vec::with_capacity(RELAY_NONCE_LEN + plaintext.len() + 16);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(plaintext);
    let tag = ChaCha20Poly1305::new(Key::from_slice(key))
        .encrypt_in_place_detached(Nonce::from_slice(&nonce), &[], &mut out[RELAY_NONCE_LEN..])
        .expect("chacha20poly1305 seal");
    out.extend_from_slice(&tag);
    out
}

pub fn relay_open_in_place(key: &[u8; 32], envelope: &mut [u8]) -> Option<usize> {
    if envelope.len() < RELAY_NONCE_LEN + 16 {
        return None;
    }
    let (nonce, ciphertext) = envelope.split_at_mut(RELAY_NONCE_LEN);
    let nonce: [u8; RELAY_NONCE_LEN] = nonce.try_into().ok()?;
    let len = ciphertext.len().checked_sub(16)?;
    let (plaintext, tag) = ciphertext.split_at_mut(len);
    ChaCha20Poly1305::new(Key::from_slice(key))
        .decrypt_in_place_detached(
            Nonce::from_slice(&nonce),
            &[],
            plaintext,
            chacha20poly1305::Tag::from_slice(tag),
        )
        .ok()?;
    envelope.copy_within(RELAY_NONCE_LEN..RELAY_NONCE_LEN + len, 0);
    Some(len)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key() -> [u8; 32] {
        [0x42u8; 32]
    }

    fn wrong_key() -> [u8; 32] {
        [0x7fu8; 32]
    }

    #[test]
    fn seal_and_open_round_trip_with_same_key() {
        let key = test_key();
        let plaintext = b"authenticated relay control frame";
        let sealed = relay_seal(&key, plaintext);
        assert!(
            sealed.len() > plaintext.len(),
            "sealed envelope includes nonce"
        );
        let opened = relay_open(&key, &sealed).expect("sealed envelope opens with same key");
        assert_eq!(&opened, plaintext);
        let mut in_place = sealed.clone();
        let len = relay_open_in_place(&key, &mut in_place).expect("in-place envelope opens");
        assert_eq!(&in_place[..len], plaintext);
    }

    #[test]
    fn wrong_key_cannot_open_sealed_envelope() {
        let key = test_key();
        let bad = wrong_key();
        let plaintext = b"secret control data";
        let sealed = relay_seal(&key, plaintext);
        assert!(
            relay_open(&bad, &sealed).is_none(),
            "wrong key must not open"
        );
        assert!(relay_open_in_place(&bad, &mut sealed.clone()).is_none());
    }

    #[test]
    fn truncated_envelope_is_rejected() {
        let key = test_key();
        let sealed = relay_seal(&key, b"data");
        let truncated = &sealed[..sealed.len() - 1];
        assert!(
            relay_open(&key, truncated).is_none(),
            "truncated envelope is rejected"
        );
    }

    #[test]
    fn empty_payload_seals_and_opens() {
        let key = test_key();
        let sealed = relay_seal(&key, &[]);
        let opened = relay_open(&key, &sealed).expect("empty payload opens");
        assert_eq!(&opened, &[]);
    }

    #[test]
    fn legacy_link_passes_data_through_unsealed() {
        let link = RelayLink::new("127.0.0.1:3478".parse().unwrap(), 1);
        assert_eq!(link.key(), None);
        let data = b"plaintext control frame";
        assert_eq!(link.open_inbound(data).as_deref(), Some(&data[..]));
    }

    #[test]
    fn authenticated_link_seals_outbound_datagrams() {
        let key = test_key();
        let mut link = RelayLink::new_with_key("127.0.0.1:3478".parse().unwrap(), 1, key);
        assert_eq!(link.key(), Some(key));
        let signal = ControlSignal::BurnSlot { slot_id: [0x11; 8] };
        let datagrams = link
            .datagrams(&signal, Instant::now())
            .expect("datagrams produced");
        assert!(!datagrams.is_empty());
        for dg in &datagrams {
            let opened = link
                .open_inbound(dg)
                .expect("outbound datagram opens with link key");
            assert!(!opened.is_empty(), "opened datagram non-empty");
        }
    }

    #[test]
    fn legacy_datagrams_pass_through_unchanged() {
        let mut link = RelayLink::new("127.0.0.1:3478".parse().unwrap(), 1);
        assert_eq!(link.key(), None);
        let signal = ControlSignal::BurnSlot { slot_id: [0x22; 8] };
        let datagrams = link
            .datagrams(&signal, Instant::now())
            .expect("datagrams produced");
        assert_eq!(datagrams.len(), 1);
        assert_eq!(&datagrams[0][..4], &crate::CONTROL_MAGIC);
        let chunk = crate::chunk::Chunk::decode(&datagrams[0]).expect("chunk decodes");
        let decoded = crate::ControlSignal::decode(&chunk.payload).expect("signal decodes");
        assert_eq!(decoded, signal);
    }
}
