#![forbid(unsafe_code)]

use crate::chunk::{COOKIE_LEN, Route, split_message};
use crate::cookie::CookieFrame;
use crate::{ControlSignal, NetError};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use zeroize::Zeroize;

pub const RELAY_RESEND_WINDOW: Duration = Duration::from_secs(10);
pub const RELAY_RECENT_MESSAGES: usize = 16;
pub const RELAY_COOKIE_SCOPE: [u8; 8] = [0u8; 8];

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
    cookie: Option<[u8; COOKIE_LEN]>,
    next_message_id: u32,
    recent: VecDeque<Sent>,
}

impl Drop for RelayLink {
    fn drop(&mut self) {
        self.cookie.zeroize();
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
        | ControlSignal::Commit { slot_id, .. } => *slot_id,
        ControlSignal::PunchProbe { room_id, .. } | ControlSignal::PunchAck { room_id, .. } => {
            let mut slot_id = [0u8; 8];
            slot_id[..4].copy_from_slice(&room_id.to_be_bytes());
            slot_id
        }
    }
}

impl RelayLink {
    pub fn new(relay: SocketAddr, sender_id: u16) -> Self {
        Self {
            relay,
            sender_id,
            cookie: None,
            next_message_id: 0,
            recent: VecDeque::new(),
        }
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

    pub fn cookie_request(&self) -> Vec<u8> {
        CookieFrame::Request {
            slot_id: RELAY_COOKIE_SCOPE,
            sender_id: self.sender_id,
        }
        .encode()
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
        Ok(datagrams)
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
        let mut kinds_done = Vec::new();
        let mut resend = Vec::new();
        for sent in self.recent.iter_mut().rev() {
            if sent.route.slot_id != slot_id || sent.cookie == Some(cookie) {
                continue;
            }
            if !kinds_done.contains(&sent.route.kind) {
                kinds_done.push(sent.route.kind);
                resend.push((sent.route, sent.message.clone()));
            }
            sent.cookie = Some(cookie);
            sent.sent_at = now;
        }
        let mut datagrams = Vec::new();
        for (route, mut message) in resend.into_iter().rev() {
            if let Ok(parts) = self.split(route, &message) {
                datagrams.extend(parts);
            }
            message.zeroize();
        }
        datagrams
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
