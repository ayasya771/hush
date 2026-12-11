#![forbid(unsafe_code)]

use core_crypto::cpace_oquake::{
    CpaceOquakeError, CpaceOquakeInitiator, CpaceOquakeResponder, cpace_oquake_finish,
    cpace_oquake_init, cpace_oquake_respond, cpace_oquake_responder_finish,
};
use core_crypto::oquake::{DST_CPACEOQUAKE_P384_1024, OquakeKey};
use core_crypto::pq_mlkem1024::EntropySource;
use core_crypto::{CryptoError, MediaV3Header, SessionKey, open_pake_payload, seal_pake_payload};
use thiserror::Error;
use zeroize::Zeroize;

use crate::{GroupCryptoError, MeetingGroup, MeetingPeer};

pub const V3_DIR_JOINER_TO_HOST: u8 = 1;
pub const V3_DIR_HOST_TO_JOINER: u8 = 2;

#[derive(Debug, Error)]
pub enum V3SessionError {
    #[error("the CPaceOQUAKE stage failed")]
    Pake(#[from] CpaceOquakeError),
    #[error("the group crypto operation failed")]
    Group(#[from] GroupCryptoError),
    #[error("the payload sealing operation failed")]
    Crypto(#[from] CryptoError),
    #[error("the frame length is invalid")]
    FrameLength,
    #[error("the peer identity does not match the expected sender")]
    IdentityMismatch,
}

pub struct V3Session {
    peer: MeetingPeer,
    group: Option<MeetingGroup>,
    pake_key: Option<SessionKey>,
}

impl Drop for V3Session {
    fn drop(&mut self) {
        if let Some(ref mut key) = self.pake_key {
            key.zeroize();
        }
    }
}

impl V3Session {
    pub fn new(sender_id: u16) -> Result<Self, V3SessionError> {
        Ok(Self {
            peer: MeetingPeer::new(sender_id)?,
            group: None,
            pake_key: None,
        })
    }

    pub fn create_group(&mut self) -> Result<(), V3SessionError> {
        self.group = Some(self.peer.create_meeting()?);
        Ok(())
    }

    pub fn join_group(&mut self, welcome: &[u8]) -> Result<(), V3SessionError> {
        self.group = Some(self.peer.join_meeting(welcome)?);
        Ok(())
    }

    pub fn key_package(&self) -> Result<Vec<u8>, V3SessionError> {
        Ok(self.peer.key_package_bytes()?)
    }

    pub fn has_group(&self) -> bool {
        self.group.is_some()
    }

    pub fn group(&self) -> Option<&MeetingGroup> {
        self.group.as_ref()
    }

    pub fn group_mut(&mut self) -> Option<&mut MeetingGroup> {
        self.group.as_mut()
    }

    pub fn pake_key(&self) -> Option<&SessionKey> {
        self.pake_key.as_ref()
    }

    pub fn set_pake_key(&mut self, key: SessionKey) {
        self.pake_key = Some(key);
    }

    pub fn clear_pake_key(&mut self) {
        self.pake_key.take();
    }

    pub fn seal_media(
        &self,
        room_id: u32,
        stream_tier: u8,
        media_kind: u8,
        seq_num: u32,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, V3SessionError> {
        let group = self.group.as_ref().ok_or(V3SessionError::FrameLength)?;
        Ok(group.seal_media(room_id, stream_tier, media_kind, seq_num, plaintext)?)
    }

    pub fn open_media(&self, packet: &[u8]) -> Result<(MediaV3Header, Vec<u8>), V3SessionError> {
        let group = self.group.as_ref().ok_or(V3SessionError::FrameLength)?;
        Ok(group.open_media(packet)?)
    }

    pub fn security_code(&self) -> Result<(String, String), V3SessionError> {
        let group = self.group.as_ref().ok_or(V3SessionError::FrameLength)?;
        Ok(group.security_code()?)
    }

    pub fn add_member(&mut self, key_package: &[u8]) -> Result<(Vec<u8>, Vec<u8>), V3SessionError> {
        let group = self.group.as_mut().ok_or(V3SessionError::FrameLength)?;
        Ok(group.add_member(key_package)?)
    }

    pub fn process_commit(&mut self, commit: &[u8]) -> Result<bool, V3SessionError> {
        let group = self.group.as_mut().ok_or(V3SessionError::FrameLength)?;
        Ok(group.process_commit(commit)?)
    }

    pub fn member_count(&self) -> usize {
        self.group.as_ref().map_or(0, |g| g.member_count())
    }

    pub fn member_sender_ids(&self) -> Result<Vec<u16>, V3SessionError> {
        let group = self.group.as_ref().ok_or(V3SessionError::FrameLength)?;
        Ok(group.member_sender_ids()?)
    }

    pub fn meeting_code_key(&self) -> Result<SessionKey, V3SessionError> {
        let group = self.group.as_ref().ok_or(V3SessionError::FrameLength)?;
        Ok(group.meeting_code_key())
    }

    pub fn epoch(&self) -> Option<u64> {
        self.group.as_ref().map(|g| g.epoch())
    }

    pub fn remove_sender(&mut self, sender_id: u16) -> Result<Vec<u8>, V3SessionError> {
        let group = self.group.as_mut().ok_or(V3SessionError::FrameLength)?;
        Ok(group.remove_sender(sender_id)?)
    }
}

pub fn encode_public_context(
    version: u8,
    slot_id: &[u8; 8],
    joiner_sender_id: u16,
    host_sender_id: u16,
) -> Vec<u8> {
    let joiner = joiner_sender_id.to_be_bytes();
    let host = host_sender_id.to_be_bytes();
    let mut out = Vec::with_capacity(4 + 8 + 4 + 2 + 4 + 2 + 1);
    for field in [slot_id.as_slice(), joiner.as_slice(), host.as_slice()] {
        out.extend_from_slice(&(field.len() as u32).to_be_bytes());
        out.extend_from_slice(field);
    }
    out.push(version);
    out
}

pub fn seal_key_package(
    pake_key: &SessionKey,
    slot_id: &[u8; 8],
    sender_id: u16,
    key_package: &[u8],
) -> Result<Vec<u8>, V3SessionError> {
    Ok(seal_pake_payload(
        pake_key,
        slot_id,
        sender_id,
        V3_DIR_JOINER_TO_HOST,
        key_package,
    )?)
}

pub fn open_key_package(
    pake_key: &SessionKey,
    slot_id: &[u8; 8],
    sender_id: u16,
    sealed: &[u8],
) -> Result<Vec<u8>, V3SessionError> {
    Ok(open_pake_payload(
        pake_key,
        slot_id,
        sender_id,
        V3_DIR_JOINER_TO_HOST,
        sealed,
    )?)
}

pub fn seal_welcome(
    pake_key: &SessionKey,
    slot_id: &[u8; 8],
    sender_id: u16,
    welcome: &[u8],
) -> Result<Vec<u8>, V3SessionError> {
    Ok(seal_pake_payload(
        pake_key,
        slot_id,
        sender_id,
        V3_DIR_HOST_TO_JOINER,
        welcome,
    )?)
}

pub fn open_welcome(
    pake_key: &SessionKey,
    slot_id: &[u8; 8],
    sender_id: u16,
    sealed: &[u8],
) -> Result<Vec<u8>, V3SessionError> {
    Ok(open_pake_payload(
        pake_key,
        slot_id,
        sender_id,
        V3_DIR_HOST_TO_JOINER,
        sealed,
    )?)
}

pub struct V3Host {
    session: V3Session,
    responder: Option<CpaceOquakeResponder>,
}

impl V3Host {
    pub fn new(sender_id: u16) -> Result<Self, V3SessionError> {
        let mut session = V3Session::new(sender_id)?;
        session.create_group()?;
        Ok(Self {
            session,
            responder: None,
        })
    }

    pub fn session(&self) -> &V3Session {
        &self.session
    }

    pub fn session_mut(&mut self) -> &mut V3Session {
        &mut self.session
    }

    pub fn respond(
        &mut self,
        prs: &[u8],
        public_context: &[u8],
        secret_context: &[u8],
        msg1: &[u8],
        rng: &mut impl EntropySource,
    ) -> Result<Vec<u8>, V3SessionError> {
        let (responder, msg2) = cpace_oquake_respond(
            &DST_CPACEOQUAKE_P384_1024,
            prs,
            public_context,
            secret_context,
            msg1,
            rng,
        )?;
        self.responder = Some(responder);
        Ok(msg2)
    }

    pub fn finish(
        &mut self,
        msg3: &[u8],
        rng: &mut impl EntropySource,
    ) -> Result<SessionKey, V3SessionError> {
        let responder = self.responder.take().ok_or(V3SessionError::FrameLength)?;
        let (key, _) = cpace_oquake_responder_finish(
            &DST_CPACEOQUAKE_P384_1024,
            &responder,
            msg3,
            rng,
        )?;
        let mut raw = [0u8; 32];
        raw.copy_from_slice(key.as_bytes());
        let session_key = SessionKey::from_bytes(raw);
        raw.zeroize();
        self.session.set_pake_key(session_key.clone());
        Ok(session_key)
    }
}

pub struct V3Joiner {
    session: V3Session,
    initiator: Option<CpaceOquakeInitiator>,
}

impl V3Joiner {
    pub fn new(sender_id: u16) -> Result<Self, V3SessionError> {
        Ok(Self {
            session: V3Session::new(sender_id)?,
            initiator: None,
        })
    }

    pub fn session(&self) -> &V3Session {
        &self.session
    }

    pub fn session_mut(&mut self) -> &mut V3Session {
        &mut self.session
    }

    pub fn initiate(
        &mut self,
        prs: &[u8],
        public_context: &[u8],
        secret_context: &[u8],
        rng: &mut impl EntropySource,
    ) -> Result<Vec<u8>, V3SessionError> {
        let (initiator, msg1) = cpace_oquake_init(prs, public_context, secret_context, rng)?;
        self.initiator = Some(initiator);
        Ok(msg1)
    }

    pub fn finish(
        &mut self,
        prs: &[u8],
        public_context: &[u8],
        msg2: &[u8],
        rng: &mut impl EntropySource,
    ) -> Result<(SessionKey, Vec<u8>), V3SessionError> {
        let initiator = self.initiator.take().ok_or(V3SessionError::FrameLength)?;
        let (key, msg3, _) = cpace_oquake_finish(
            &DST_CPACEOQUAKE_P384_1024,
            prs,
            public_context,
            &initiator,
            msg2,
            rng,
        )?;
        let mut raw = [0u8; 32];
        raw.copy_from_slice(key.as_bytes());
        let session_key = SessionKey::from_bytes(raw);
        raw.zeroize();
        self.session.set_pake_key(session_key.clone());
        Ok((session_key, msg3))
    }
}

pub fn oquake_key_to_session_key(key: &OquakeKey) -> SessionKey {
    let mut raw = [0u8; 32];
    raw.copy_from_slice(key.as_bytes());
    let out = SessionKey::from_bytes(raw);
    raw.zeroize();
    out
}
