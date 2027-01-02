#![forbid(unsafe_code)]

use core_crypto::cpace_oquake::{
    CpaceOquakeAnswer, CpaceOquakeError, CpaceOquakeOffer, cpace_oquake_answer,
    cpace_oquake_confirm, cpace_oquake_offer, cpace_oquake_seal,
};
use core_crypto::oquake::{DST_CPACEOQUAKE_P384_1024, OquakeKey};
use core_crypto::pq_mlkem1024::EntropySource;
use core_crypto::{CryptoError, MediaV3Header, SessionKey, open_pake_payload, seal_pake_payload};
use thiserror::Error;

use crate::{GroupCryptoError, MeetingGroup, MeetingPeer};

pub const HUSH_DIR_GUEST_TO_HOST: u8 = 1;
pub const HUSH_DIR_HOST_TO_GUEST: u8 = 2;

#[derive(Debug, Error)]
pub enum HushMeetingError {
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

pub struct HushMeeting {
    peer: MeetingPeer,
    group: Option<MeetingGroup>,
    pake_key: Option<SessionKey>,
}

impl HushMeeting {
    fn require_group(&self) -> Result<&MeetingGroup, HushMeetingError> {
        self.group.as_ref().ok_or(HushMeetingError::FrameLength)
    }

    fn require_group_mut(&mut self) -> Result<&mut MeetingGroup, HushMeetingError> {
        self.group.as_mut().ok_or(HushMeetingError::FrameLength)
    }

    pub fn new(sender_id: u16) -> Result<Self, HushMeetingError> {
        Ok(Self {
            peer: MeetingPeer::new(sender_id)?,
            group: None,
            pake_key: None,
        })
    }

    pub fn create_group(&mut self) -> Result<(), HushMeetingError> {
        self.group = Some(self.peer.create_meeting()?);
        Ok(())
    }

    pub fn join_group(&mut self, welcome: &[u8]) -> Result<(), HushMeetingError> {
        self.group = Some(self.peer.join_meeting(welcome)?);
        self.clear_pake_key();
        Ok(())
    }

    pub fn key_package(&self) -> Result<Vec<u8>, HushMeetingError> {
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
    ) -> Result<Vec<u8>, HushMeetingError> {
        let group = self.require_group()?;
        Ok(group.seal_media(room_id, stream_tier, media_kind, seq_num, plaintext)?)
    }

    pub fn seal_media_checked(
        &self,
        room_id: u32,
        stream_tier: u8,
        media_kind: u8,
        seq_num: u32,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, HushMeetingError> {
        let group = self.require_group()?;
        Ok(group.seal_media_checked(room_id, stream_tier, media_kind, seq_num, plaintext)?)
    }

    pub fn open_media(&self, packet: &[u8]) -> Result<(MediaV3Header, Vec<u8>), HushMeetingError> {
        Ok(self.require_group()?.open_media(packet)?)
    }

    pub fn open_media_for_room(
        &self,
        expected_room_id: u32,
        packet: &[u8],
    ) -> Result<(MediaV3Header, Vec<u8>), HushMeetingError> {
        Ok(self
            .require_group()?
            .open_media_for_room(expected_room_id, packet)?)
    }

    pub fn security_code(&self) -> Result<(String, String), HushMeetingError> {
        Ok(self.require_group()?.security_code()?)
    }

    pub fn bound_security_code(
        &self,
        room_id: u32,
        slot_id: &[u8; 8],
        protocol_version: u8,
    ) -> Result<(String, String), HushMeetingError> {
        Ok(self
            .require_group()?
            .bound_security_code(room_id, slot_id, protocol_version)?)
    }

    pub fn add_member(
        &mut self,
        key_package: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), HushMeetingError> {
        Ok(self.require_group_mut()?.add_member(key_package)?)
    }

    pub fn commit_epoch(commit: &[u8]) -> Option<u64> {
        MeetingGroup::commit_epoch(commit)
    }

    pub fn process_commit(&mut self, commit: &[u8]) -> Result<bool, HushMeetingError> {
        Ok(self.require_group_mut()?.process_commit(commit)?)
    }

    pub fn process_commit_from(
        &mut self,
        commit: &[u8],
        expected_committer: Option<u16>,
    ) -> Result<bool, HushMeetingError> {
        Ok(self
            .require_group_mut()?
            .process_commit_from(commit, expected_committer)?)
    }

    pub fn member_count(&self) -> usize {
        self.group.as_ref().map_or(0, MeetingGroup::member_count)
    }

    pub fn member_sender_ids(&self) -> Result<Vec<u16>, HushMeetingError> {
        Ok(self.require_group()?.member_sender_ids()?)
    }

    pub fn meeting_code_key(&self) -> Result<SessionKey, HushMeetingError> {
        Ok(self.require_group()?.meeting_code_key())
    }

    pub fn epoch(&self) -> Option<u64> {
        self.group.as_ref().map(MeetingGroup::epoch)
    }

    pub fn remove_sender(&mut self, sender_id: u16) -> Result<Vec<u8>, HushMeetingError> {
        Ok(self.require_group_mut()?.remove_sender(sender_id)?)
    }
}

pub fn bind_public_context(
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
) -> Result<Vec<u8>, HushMeetingError> {
    Ok(seal_pake_payload(
        pake_key,
        slot_id,
        sender_id,
        HUSH_DIR_GUEST_TO_HOST,
        key_package,
    )?)
}

pub fn open_key_package(
    pake_key: &SessionKey,
    slot_id: &[u8; 8],
    sender_id: u16,
    sealed: &[u8],
) -> Result<Vec<u8>, HushMeetingError> {
    Ok(open_pake_payload(
        pake_key,
        slot_id,
        sender_id,
        HUSH_DIR_GUEST_TO_HOST,
        sealed,
    )?)
}

pub fn seal_welcome(
    pake_key: &SessionKey,
    slot_id: &[u8; 8],
    sender_id: u16,
    welcome: &[u8],
) -> Result<Vec<u8>, HushMeetingError> {
    Ok(seal_pake_payload(
        pake_key,
        slot_id,
        sender_id,
        HUSH_DIR_HOST_TO_GUEST,
        welcome,
    )?)
}

pub fn open_welcome(
    pake_key: &SessionKey,
    slot_id: &[u8; 8],
    sender_id: u16,
    sealed: &[u8],
) -> Result<Vec<u8>, HushMeetingError> {
    Ok(open_pake_payload(
        pake_key,
        slot_id,
        sender_id,
        HUSH_DIR_HOST_TO_GUEST,
        sealed,
    )?)
}

pub struct HushHost {
    session: HushMeeting,
    responder: Option<CpaceOquakeAnswer>,
}

impl HushHost {
    pub fn new(sender_id: u16) -> Result<Self, HushMeetingError> {
        let mut session = HushMeeting::new(sender_id)?;
        session.create_group()?;
        Ok(Self {
            session,
            responder: None,
        })
    }

    pub fn session(&self) -> &HushMeeting {
        &self.session
    }

    pub fn session_mut(&mut self) -> &mut HushMeeting {
        &mut self.session
    }

    pub fn respond(
        &mut self,
        prs: &[u8],
        public_context: &[u8],
        secret_context: &[u8],
        msg1: &[u8],
        rng: &mut impl EntropySource,
    ) -> Result<Vec<u8>, HushMeetingError> {
        let (responder, msg2) = cpace_oquake_answer(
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
    ) -> Result<SessionKey, HushMeetingError> {
        let responder = self.responder.take().ok_or(HushMeetingError::FrameLength)?;
        let (key, _) = cpace_oquake_confirm(&DST_CPACEOQUAKE_P384_1024, &responder, msg3, rng)?;
        let live_key = oquake_key_to_session_key(&key);
        self.session.set_pake_key(live_key.clone());
        Ok(live_key)
    }
}

pub struct HushGuest {
    session: HushMeeting,
    initiator: Option<CpaceOquakeOffer>,
}

impl HushGuest {
    pub fn new(sender_id: u16) -> Result<Self, HushMeetingError> {
        Ok(Self {
            session: HushMeeting::new(sender_id)?,
            initiator: None,
        })
    }

    pub fn session(&self) -> &HushMeeting {
        &self.session
    }

    pub fn session_mut(&mut self) -> &mut HushMeeting {
        &mut self.session
    }

    pub fn initiate(
        &mut self,
        prs: &[u8],
        public_context: &[u8],
        secret_context: &[u8],
        rng: &mut impl EntropySource,
    ) -> Result<Vec<u8>, HushMeetingError> {
        let (initiator, msg1) = cpace_oquake_offer(prs, public_context, secret_context, rng)?;
        self.initiator = Some(initiator);
        Ok(msg1)
    }

    pub fn finish(
        &mut self,
        prs: &[u8],
        public_context: &[u8],
        msg2: &[u8],
        rng: &mut impl EntropySource,
    ) -> Result<(SessionKey, Vec<u8>), HushMeetingError> {
        let initiator = self.initiator.take().ok_or(HushMeetingError::FrameLength)?;
        let (key, msg3, _) = cpace_oquake_seal(
            &DST_CPACEOQUAKE_P384_1024,
            prs,
            public_context,
            &initiator,
            msg2,
            rng,
        )?;
        let live_key = oquake_key_to_session_key(&key);
        self.session.set_pake_key(live_key.clone());
        Ok((live_key, msg3))
    }
}

pub fn oquake_key_to_session_key(key: &OquakeKey) -> SessionKey {
    crate::session_key_from_array(*key.as_bytes())
}
