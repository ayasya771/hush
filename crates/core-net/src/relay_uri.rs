#![forbid(unsafe_code)]

use crate::PROTOCOL_VERSION;
use core_crypto::hex_nibble;
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PrivacyMode {
    #[default]
    Standard,
    ZeroTraceRelay,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RelayUriError {
    #[error("relay link must start with hush://relay")]
    InvalidScheme,
    #[error("relay link is missing a valid relay IP:port")]
    InvalidAddress,
    #[error("relay link key must be 64 hex characters")]
    InvalidKey,
    #[error("relay link second hop address or key is invalid")]
    InvalidSecondHop,
    #[error("relay link checksum does not match")]
    InvalidChecksum,
    #[error("relay link requires a newer protocol version")]
    UnsupportedVersion,
    #[error("relay link contains malformed parameters")]
    Malformed,
}

#[derive(Clone)]
pub struct RelayProfileConfig {
    pub addr: SocketAddr,
    pub key: Option<[u8; 32]>,
    pub hop2: Option<SocketAddr>,
    pub hop2_key: Option<[u8; 32]>,
    pub privacy: PrivacyMode,
    pub cbr_shaping: bool,
    pub version: u8,
}

impl Drop for RelayProfileConfig {
    fn drop(&mut self) {
        if let Some(ref mut k) = self.key {
            k.zeroize();
        }
        if let Some(ref mut k) = self.hop2_key {
            k.zeroize();
        }
    }
}

impl RelayProfileConfig {
    pub fn new(addr: SocketAddr, key: Option<[u8; 32]>) -> Self {
        Self {
            addr,
            key,
            hop2: None,
            hop2_key: None,
            privacy: PrivacyMode::Standard,
            cbr_shaping: false,
            version: PROTOCOL_VERSION,
        }
    }

    fn canonical_body(&self) -> String {
        let mut parts = vec![
            format!("addr={}", percent_encode_addr(self.addr)),
            format!("cbr={}", if self.cbr_shaping { "1" } else { "0" }),
        ];
        if let Some(hop2) = self.hop2 {
            parts.push(format!("hop2={}", percent_encode_addr(hop2)));
        }
        if let Some(hkey) = &self.hop2_key {
            parts.push(format!("hop2_key={}", hex_encode(hkey)));
        }
        if let Some(key) = &self.key {
            parts.push(format!("key={}", hex_encode(key)));
        }
        parts.push(format!(
            "mode={}",
            match self.privacy {
                PrivacyMode::Standard => "standard",
                PrivacyMode::ZeroTraceRelay => "zero-trace",
            }
        ));
        parts.push(format!("v={}", self.version));
        parts.join("&")
    }

    pub fn to_uri(&self) -> String {
        let body = self.canonical_body();
        let cs = checksum_8hex(&body);
        format!("hush://relay?{body}&cs={cs}")
    }
}

pub fn parse_relay_uri(raw: &str) -> Result<RelayProfileConfig, RelayUriError> {
    let rest = raw
        .trim()
        .strip_prefix("hush://relay?")
        .ok_or(RelayUriError::InvalidScheme)?;
    let mut addr: Option<SocketAddr> = None;
    let mut key: Option<[u8; 32]> = None;
    let mut hop2: Option<SocketAddr> = None;
    let mut hop2_key: Option<[u8; 32]> = None;
    let mut privacy = PrivacyMode::Standard;
    let mut cbr_shaping = false;
    let mut version = PROTOCOL_VERSION;
    let mut cs: Option<[u8; 4]> = None;

    for pair in rest.split('&') {
        let (k, v) = pair.split_once('=').ok_or(RelayUriError::Malformed)?;
        let decoded = percent_decode(v).ok_or(RelayUriError::Malformed)?;
        match k {
            "addr" => {
                addr = Some(
                    decoded
                        .parse::<SocketAddr>()
                        .map_err(|_| RelayUriError::InvalidAddress)?,
                );
            }
            "key" if !decoded.is_empty() => {
                key = Some(parse_hex_32(&decoded).ok_or(RelayUriError::InvalidKey)?);
            }
            "hop2" if !decoded.is_empty() => {
                hop2 = Some(
                    decoded
                        .parse::<SocketAddr>()
                        .map_err(|_| RelayUriError::InvalidSecondHop)?,
                );
            }
            "hop2_key" if !decoded.is_empty() => {
                hop2_key = Some(parse_hex_32(&decoded).ok_or(RelayUriError::InvalidSecondHop)?);
            }
            "mode" => {
                privacy = match decoded.as_str() {
                    "standard" => PrivacyMode::Standard,
                    "zero-trace" => PrivacyMode::ZeroTraceRelay,
                    _ => return Err(RelayUriError::Malformed),
                };
            }
            "cbr" => {
                cbr_shaping = match decoded.as_str() {
                    "1" | "true" => true,
                    "0" | "false" => false,
                    _ => return Err(RelayUriError::Malformed),
                };
            }
            "v" => {
                version = decoded
                    .parse::<u8>()
                    .map_err(|_| RelayUriError::Malformed)?;
                if version < PROTOCOL_VERSION {
                    return Err(RelayUriError::UnsupportedVersion);
                }
            }
            "cs" => {
                let bytes = parse_hex_4(&decoded).ok_or(RelayUriError::InvalidChecksum)?;
                cs = Some(bytes);
            }
            _ => return Err(RelayUriError::Malformed),
        }
    }

    let addr = addr.ok_or(RelayUriError::InvalidAddress)?;
    if hop2_key.is_some() && hop2.is_none() {
        return Err(RelayUriError::InvalidSecondHop);
    }
    let cfg = RelayProfileConfig {
        addr,
        key,
        hop2,
        hop2_key,
        privacy,
        cbr_shaping,
        version,
    };
    let expected = checksum_bytes(&cfg.canonical_body());
    let provided = cs.ok_or(RelayUriError::InvalidChecksum)?;
    if !bool::from(expected.ct_eq(&provided)) {
        return Err(RelayUriError::InvalidChecksum);
    }
    Ok(cfg)
}

fn checksum_bytes(canonical_body: &str) -> [u8; 4] {
    let mut hasher = Sha256::new();
    hasher.update(b"hush-relay-uri-v4\x00");
    hasher.update(canonical_body.as_bytes());
    let digest = hasher.finalize();
    [digest[0], digest[1], digest[2], digest[3]]
}

fn checksum_8hex(canonical_body: &str) -> String {
    let b = checksum_bytes(canonical_body);
    format!("{:02x}{:02x}{:02x}{:02x}", b[0], b[1], b[2], b[3])
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub fn parse_hex_32(s: &str) -> Option<[u8; 32]> {
    let b = s.trim().as_bytes();
    if b.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (dst, pair) in out.iter_mut().zip(b.as_chunks::<2>().0) {
        *dst = (hex_nibble(pair[0])? << 4) | hex_nibble(pair[1])?;
    }
    Some(out)
}

fn parse_hex_4(s: &str) -> Option<[u8; 4]> {
    let b = s.trim().as_bytes();
    if b.len() != 8 {
        return None;
    }
    let mut out = [0u8; 4];
    for (dst, pair) in out.iter_mut().zip(b.as_chunks::<2>().0) {
        *dst = (hex_nibble(pair[0])? << 4) | hex_nibble(pair[1])?;
    }
    Some(out)
}

fn percent_encode_addr(addr: SocketAddr) -> String {
    let s = addr.to_string();
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.bytes() {
        if ch.is_ascii_alphanumeric() || matches!(ch, b'.' | b':') {
            out.push(ch as char);
        } else {
            out.push_str(&format!("%{ch:02X}"));
        }
    }
    out
}

fn percent_decode(input: &str) -> Option<String> {
    let b = input.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            if i + 2 >= b.len() {
                return None;
            }
            let val = (hex_nibble(b[i + 1])? << 4) | hex_nibble(b[i + 2])?;
            out.push(val);
            i += 3;
        } else if b[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_uri_round_trips_v4_and_ipv6_and_rejects_typos() {
        let mut cfg =
            RelayProfileConfig::new("[2001:db8::1]:3478".parse().unwrap(), Some([0x3c; 32]));
        cfg.hop2 = Some("203.0.113.20:3479".parse().unwrap());
        cfg.hop2_key = Some([0x7a; 32]);
        cfg.privacy = PrivacyMode::ZeroTraceRelay;
        cfg.cbr_shaping = true;
        let uri = cfg.to_uri();
        assert!(uri.starts_with("hush://relay?"));
        let parsed = parse_relay_uri(&uri).expect("valid relay uri");
        assert_eq!(parsed.addr, cfg.addr);
        assert_eq!(parsed.key, cfg.key);
        assert_eq!(parsed.hop2, cfg.hop2);
        assert_eq!(parsed.hop2_key, cfg.hop2_key);
        assert_eq!(parsed.privacy, PrivacyMode::ZeroTraceRelay);
        assert!(parsed.cbr_shaping);

        let mut tampered = uri.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == '0' { '1' } else { '0' });
        assert_eq!(
            parse_relay_uri(&tampered).err(),
            Some(RelayUriError::InvalidChecksum)
        );
    }
}
