#![forbid(unsafe_code)]

use core::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{
    cpace_p384::{
        CPACE_P384_POINT_BYTES, CpaceP384Error, CpaceP384Exchange, cpace_p384_seal, cpace_p384_offer,
        cpace_p384_answer,
    },
    oquake::{
        OQUAKE_KEY_LEN, OQUAKE_TH_LEN, OquakeError, OquakeKey, OquakeState,
        combine_cpace_oquake_key, oquake_finish, oquake_init, oquake_respond, transcript_hash,
    },
    pq_mlkem1024::EntropySource,
};

pub const CPACEOQUAKE_P384_MSG1_LEN: usize = 2 + CPACE_P384_POINT_BYTES;
pub const CPACEOQUAKE_P384_MSG2_PREFIX: usize = 2 + CPACE_P384_POINT_BYTES;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpaceOquakeError {
    Cpace(CpaceP384Error),
    Oquake(OquakeError),
    MalformedMessage,
}

impl fmt::Display for CpaceOquakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cpace(e) => write!(f, "CPace stage failure: {e}"),
            Self::Oquake(e) => write!(f, "OQUAKE stage failure: {e}"),
            Self::MalformedMessage => write!(f, "malformed CPaceOQUAKE message"),
        }
    }
}

impl std::error::Error for CpaceOquakeError {}

impl From<CpaceP384Error> for CpaceOquakeError {
    fn from(e: CpaceP384Error) -> Self {
        Self::Cpace(e)
    }
}

impl From<OquakeError> for CpaceOquakeError {
    fn from(e: OquakeError) -> Self {
        Self::Oquake(e)
    }
}

fn framed(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 2);
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

fn unframe(data: &[u8]) -> Option<&[u8]> {
    if data.len() < 2 {
        return None;
    }
    let len = usize::from(u16::from_be_bytes([data[0], data[1]]));
    if data.len() != len + 2 {
        return None;
    }
    Some(&data[2..])
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CpaceOquakeOffer {
    cpace: CpaceP384Exchange,
}

impl CpaceOquakeOffer {
    pub fn scalar_bytes(&self) -> [u8; 48] {
        self.cpace.scalar_bytes()
    }

    pub fn public_share(&self) -> &[u8; 97] {
        self.cpace.public_share()
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CpaceOquakeAnswer {
    oquake: OquakeState,
    cpace_key: [u8; 48],
    cpace: CpaceP384Exchange,
}

impl CpaceOquakeAnswer {
    pub fn scalar_bytes(&self) -> [u8; 48] {
        self.cpace.scalar_bytes()
    }

    pub fn public_share(&self) -> &[u8; 97] {
        self.cpace.public_share()
    }
}

pub fn cpace_oquake_offer<R: EntropySource>(
    prs: &[u8],
    public_context: &[u8],
    secret_context: &[u8],
    rng: &mut R,
) -> Result<(CpaceOquakeOffer, Vec<u8>), CpaceOquakeError> {
    let (cpace, ya) = cpace_p384_offer(prs, secret_context, public_context, &[], rng)?;
    let msg1 = framed(&ya);
    Ok((CpaceOquakeOffer { cpace }, msg1))
}

pub fn cpace_oquake_answer<R: EntropySource>(
    dst: &[u8; 32],
    prs: &[u8],
    public_context: &[u8],
    secret_context: &[u8],
    msg1: &[u8],
    rng: &mut R,
) -> Result<(CpaceOquakeAnswer, Vec<u8>), CpaceOquakeError> {
    let ya = unframe(msg1).ok_or(CpaceOquakeError::MalformedMessage)?;
    if ya.len() != CPACE_P384_POINT_BYTES {
        return Err(CpaceOquakeError::MalformedMessage);
    }

    let (cpace, yb, cpace_isk) =
        cpace_p384_answer(prs, secret_context, public_context, &[], ya, &[], rng)?;
    let cpace_key = *cpace_isk.as_bytes();

    let cpace_th: [u8; OQUAKE_TH_LEN] = transcript_hash(dst, b"CPace", &[public_context, ya, &yb])?;

    let (oquake, oquake_init_msg) = oquake_init(dst, prs, &cpace_th, &cpace_key, rng)?;

    let mut msg2 = framed(&yb);
    msg2.extend_from_slice(&oquake_init_msg);

    Ok((CpaceOquakeAnswer {
        oquake,
        cpace_key,
        cpace,
    }, msg2))
}

pub fn cpace_oquake_seal<R: EntropySource>(
    dst: &[u8; 32],
    prs: &[u8],
    public_context: &[u8],
    state: &CpaceOquakeOffer,
    msg2: &[u8],
    rng: &mut R,
) -> Result<(OquakeKey, Vec<u8>, [u8; OQUAKE_TH_LEN]), CpaceOquakeError> {
    if msg2.len() < CPACEOQUAKE_P384_MSG2_PREFIX {
        return Err(CpaceOquakeError::MalformedMessage);
    }
    let yb =
        unframe(&msg2[..CPACEOQUAKE_P384_MSG2_PREFIX]).ok_or(CpaceOquakeError::MalformedMessage)?;
    if yb.len() != CPACE_P384_POINT_BYTES {
        return Err(CpaceOquakeError::MalformedMessage);
    }
    let oquake_init_msg = &msg2[CPACEOQUAKE_P384_MSG2_PREFIX..];

    let cpace_isk = cpace_p384_seal(&state.cpace, yb, &[])?;
    let cpace_key = *cpace_isk.as_bytes();
    let cpace_th: [u8; OQUAKE_TH_LEN] = transcript_hash(
        dst,
        b"CPace",
        &[public_context, state.cpace.public_share(), yb],
    )?;

    let (msg3, oquake_key, oquake_th) =
        oquake_respond(dst, prs, &cpace_th, &cpace_key, oquake_init_msg, rng)?;

    let session = combine_cpace_oquake_key(dst, &cpace_key, &oquake_key, &oquake_th)?;

    Ok((session, msg3.to_vec(), oquake_th))
}

pub fn cpace_oquake_confirm<R: EntropySource>(
    dst: &[u8; 32],
    state: &CpaceOquakeAnswer,
    msg3: &[u8],
    rng: &mut R,
) -> Result<(OquakeKey, [u8; OQUAKE_TH_LEN]), CpaceOquakeError> {
    let (oquake_key, oquake_th) = oquake_finish(&state.oquake, msg3, rng)?;
    let session = combine_cpace_oquake_key(dst, &state.cpace_key, &oquake_key, &oquake_th)?;
    Ok((session, oquake_th))
}

pub fn cpace_oquake_session_len() -> usize {
    OQUAKE_KEY_LEN
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oquake::DST_CPACEOQUAKE_P384_1024;
    use crate::pq_mlkem1024::OsEntropy;

    fn contexts() -> (Vec<u8>, Vec<u8>) {
        let mut public_context = Vec::new();
        for field in [&b"sid"[..], &b"client"[..], &b"server"[..]] {
            public_context.extend_from_slice(&(field.len() as u32).to_be_bytes());
            public_context.extend_from_slice(field);
        }
        (public_context, b"shared-secret".to_vec())
    }

    #[test]
    fn three_message_handshake_yields_one_session_key() {
        let mut rng = OsEntropy;
        let (public_context, secret_context) = contexts();
        let prs = b"a low entropy password";

        let (initiator, msg1) =
            cpace_oquake_offer(prs, &public_context, &secret_context, &mut rng).unwrap();
        assert_eq!(msg1.len(), CPACEOQUAKE_P384_MSG1_LEN);

        let (responder, msg2) = cpace_oquake_answer(
            &DST_CPACEOQUAKE_P384_1024,
            prs,
            &public_context,
            &secret_context,
            &msg1,
            &mut rng,
        )
        .unwrap();

        let (client_key, msg3, client_th) = cpace_oquake_seal(
            &DST_CPACEOQUAKE_P384_1024,
            prs,
            &public_context,
            &initiator,
            &msg2,
            &mut rng,
        )
        .unwrap();

        let (server_key, server_th) =
            cpace_oquake_confirm(&DST_CPACEOQUAKE_P384_1024, &responder, &msg3, &mut rng)
                .unwrap();

        assert!(client_key.constant_time_eq(&server_key));
        assert_eq!(client_th, server_th);
        assert_eq!(client_key.as_bytes().len(), cpace_oquake_session_len());
    }

    #[test]
    fn wrong_password_yields_unrelated_session_keys() {
        let mut rng = OsEntropy;
        let (public_context, secret_context) = contexts();

        let (initiator, msg1) = cpace_oquake_offer(
            b"right password",
            &public_context,
            &secret_context,
            &mut rng,
        )
        .unwrap();
        let (responder, msg2) = cpace_oquake_answer(
            &DST_CPACEOQUAKE_P384_1024,
            b"wrong password",
            &public_context,
            &secret_context,
            &msg1,
            &mut rng,
        )
        .unwrap();
        let (client_key, msg3, _) = cpace_oquake_seal(
            &DST_CPACEOQUAKE_P384_1024,
            b"right password",
            &public_context,
            &initiator,
            &msg2,
            &mut rng,
        )
        .unwrap();
        let (server_key, _) =
            cpace_oquake_confirm(&DST_CPACEOQUAKE_P384_1024, &responder, &msg3, &mut rng)
                .unwrap();
        assert!(!client_key.constant_time_eq(&server_key));
    }

    #[test]
    fn mismatched_public_context_breaks_agreement() {
        let mut rng = OsEntropy;
        let (public_context, secret_context) = contexts();
        let mut other_context = public_context.clone();
        other_context[0] ^= 1;

        let (initiator, msg1) =
            cpace_oquake_offer(b"password", &public_context, &secret_context, &mut rng).unwrap();
        let (responder, msg2) = cpace_oquake_answer(
            &DST_CPACEOQUAKE_P384_1024,
            b"password",
            &other_context,
            &secret_context,
            &msg1,
            &mut rng,
        )
        .unwrap();
        let (client_key, msg3, _) = cpace_oquake_seal(
            &DST_CPACEOQUAKE_P384_1024,
            b"password",
            &public_context,
            &initiator,
            &msg2,
            &mut rng,
        )
        .unwrap();
        let (server_key, _) =
            cpace_oquake_confirm(&DST_CPACEOQUAKE_P384_1024, &responder, &msg3, &mut rng)
                .unwrap();
        assert!(!client_key.constant_time_eq(&server_key));
    }

    #[test]
    fn malformed_first_message_is_refused() {
        let mut rng = OsEntropy;
        let (public_context, secret_context) = contexts();
        assert!(
            cpace_oquake_answer(
                &DST_CPACEOQUAKE_P384_1024,
                b"password",
                &public_context,
                &secret_context,
                &[0, 1, 2],
                &mut rng,
            )
            .is_err()
        );
    }

    #[test]
    fn malformed_second_message_is_refused() {
        let mut rng = OsEntropy;
        let (public_context, secret_context) = contexts();
        let (initiator, _msg1) =
            cpace_oquake_offer(b"password", &public_context, &secret_context, &mut rng).unwrap();
        assert!(
            cpace_oquake_seal(
                &DST_CPACEOQUAKE_P384_1024,
                b"password",
                &public_context,
                &initiator,
                &[0u8; 4],
                &mut rng,
            )
            .is_err()
        );
    }
}
