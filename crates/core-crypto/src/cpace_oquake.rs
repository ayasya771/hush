#![forbid(unsafe_code)]

use core::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{
    cpace_p384::{
        CpaceP384Error, CpaceP384State, CPACE_P384_POINT_BYTES, cpace_p384_finish,
        cpace_p384_init, cpace_p384_respond,
    },
    oquake::{
        OQUAKE_INIT_LEN, OQUAKE_RESP_LEN, OquakeError, OquakeKey, OquakeState,
        combine_cpace_oquake_key, oquake_finish, oquake_init, oquake_respond,
    },
    pq_mlkem1024::EntropySource,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpaceOquakeError {
    Cpace(CpaceP384Error),
    Oquake(OquakeError),
}

impl fmt::Display for CpaceOquakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cpace(e) => write!(f, "CPace failure: {e}"),
            Self::Oquake(e) => write!(f, "OQUAKE failure: {e}"),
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

pub struct CpaceOquakeInit {
    pub cpace_share: [u8; CPACE_P384_POINT_BYTES],
    pub oquake_message: [u8; OQUAKE_INIT_LEN],
}

pub struct CpaceOquakeResponse {
    pub cpace_share: [u8; CPACE_P384_POINT_BYTES],
    pub oquake_message: [u8; OQUAKE_RESP_LEN],
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CpaceOquakeInitiatorState {
    cpace: CpaceP384State,
    oquake: OquakeState,
}

pub fn cpace_oquake_init<R: EntropySource>(
    oquake_dst: &[u8; 32],
    prs: &[u8],
    public_context: &[u8],
    secret_context: &[u8],
    ci: &[u8],
    sid: &[u8],
    ada: &[u8],
    rng: &mut R,
) -> Result<(CpaceOquakeInitiatorState, CpaceOquakeInit), CpaceOquakeError> {
    let (cpace, cpace_share) = cpace_p384_init(prs, ci, sid, ada, rng)?;
    let (oquake, oquake_message) = oquake_init(oquake_dst, prs, public_context, secret_context, rng)?;
    Ok((CpaceOquakeInitiatorState { cpace, oquake }, CpaceOquakeInit { cpace_share, oquake_message }))
}

pub fn cpace_oquake_respond<R: EntropySource>(
    oquake_dst: &[u8; 32],
    combiner_dst: &[u8; 32],
    prs: &[u8],
    public_context: &[u8],
    secret_context: &[u8],
    ci: &[u8],
    sid: &[u8],
    adb: &[u8],
    init: &CpaceOquakeInit,
    ada: &[u8],
    rng: &mut R,
) -> Result<(CpaceOquakeResponse, OquakeKey), CpaceOquakeError> {
    let (_, cpace_share, cpace_isk) = cpace_p384_respond(
        prs,
        ci,
        sid,
        adb,
        &init.cpace_share,
        ada,
        rng,
    )?;
    let (oquake_message, oquake_key, oquake_th) = oquake_respond(
        oquake_dst,
        prs,
        public_context,
        secret_context,
        &init.oquake_message,
        rng,
    )?;
    let session_key = combine_cpace_oquake_key(combiner_dst, cpace_isk.as_bytes(), &oquake_key, &oquake_th)?;
    Ok((CpaceOquakeResponse { cpace_share, oquake_message }, session_key))
}

pub fn cpace_oquake_finish<R: EntropySource>(
    state: &CpaceOquakeInitiatorState,
    combiner_dst: &[u8; 32],
    response: &CpaceOquakeResponse,
    adb: &[u8],
    rng: &mut R,
) -> Result<OquakeKey, CpaceOquakeError> {
    let cpace_isk = cpace_p384_finish(&state.cpace, &response.cpace_share, adb)?;
    let (oquake_key, oquake_th) = oquake_finish(&state.oquake, &response.oquake_message, rng)?;
    Ok(combine_cpace_oquake_key(combiner_dst, cpace_isk.as_bytes(), &oquake_key, &oquake_th)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        oquake::{DST_CPACEOQUAKE_P384_1024, DST_OQUAKE_1024},
        pq_mlkem1024::OsEntropy,
    };

    #[test]
    fn cpace_oquake_handshake_and_password_separation() {
        let mut rng = OsEntropy;
        let prs = b"correct horse battery staple";
        let ci = b"hush-p384-test";
        let sid = b"session-one";
        let public_context = b"public-context";
        let secret_context = b"secret-context";
        let (state, init) = cpace_oquake_init(
            &DST_OQUAKE_1024,
            prs,
            public_context,
            secret_context,
            ci,
            sid,
            b"ADa",
            &mut rng,
        )
        .unwrap();
        let (response, responder_key) = cpace_oquake_respond(
            &DST_OQUAKE_1024,
            &DST_CPACEOQUAKE_P384_1024,
            prs,
            public_context,
            secret_context,
            ci,
            sid,
            b"ADb",
            &init,
            b"ADa",
            &mut rng,
        )
        .unwrap();
        let initiator_key = cpace_oquake_finish(
            &state,
            &DST_CPACEOQUAKE_P384_1024,
            &response,
            b"ADb",
            &mut rng,
        )
        .unwrap();
        assert!(initiator_key.constant_time_eq(&responder_key));

        let (wrong_state, wrong_init) = cpace_oquake_init(
            &DST_OQUAKE_1024,
            prs,
            public_context,
            secret_context,
            ci,
            sid,
            b"ADa",
            &mut rng,
        )
        .unwrap();
        let (wrong_response, wrong_responder_key) = cpace_oquake_respond(
            &DST_OQUAKE_1024,
            &DST_CPACEOQUAKE_P384_1024,
            b"wrong password",
            public_context,
            secret_context,
            ci,
            sid,
            b"ADb",
            &wrong_init,
            b"ADa",
            &mut rng,
        )
        .unwrap();
        let wrong_initiator_key = cpace_oquake_finish(
            &wrong_state,
            &DST_CPACEOQUAKE_P384_1024,
            &wrong_response,
            b"ADb",
            &mut rng,
        )
        .unwrap();
        assert!(!wrong_initiator_key.constant_time_eq(&wrong_responder_key));
    }
}
