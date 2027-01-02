#![forbid(unsafe_code)]

pub mod v3;

use core_crypto::mlkem1024_p384::{
    MlKem1024P384Ciphertext, MlKem1024P384EncapsKey, SEED_BYTES, mlkem1024_p384_decaps,
    mlkem1024_p384_derive_key_pair, mlkem1024_p384_encaps,
};
use core_crypto::pq_mlkem1024::{EntropySource, OsEntropy, shake256_fill};
use core_crypto::{
    CryptoError, EpochMediaCipher, MediaV3Header, SessionKey, derive_room_sas_binding,
    derive_security_code_from_material,
};
use mls_rs::client_builder::{BaseConfig, WithCryptoProvider, WithIdentityProvider};
use mls_rs::error::MlsError;
use mls_rs::group::{CommitEffect, ReceivedMessage};
use mls_rs::identity::SigningIdentity;
use mls_rs::identity::basic::{BasicCredential, BasicIdentityProvider};
use mls_rs::{Client, Group, MlsMessage};
use mls_rs_core::crypto::{
    CipherSuite, CipherSuiteProvider, CryptoProvider, HpkeCiphertext, HpkePsk, HpkePublicKey,
    HpkeSecretKey, SignaturePublicKey, SignatureSecretKey,
};
use mls_rs_core::error::IntoAnyError;
use mls_rs_crypto_rustcrypto::aead::Aead;
use mls_rs_crypto_rustcrypto::kdf::Kdf;
use mls_rs_crypto_rustcrypto::{RustCryptoCipherSuite, RustCryptoError};
use mls_rs_crypto_traits::{KemResult, KemType};
use std::collections::HashSet;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

pub const SUITE_ID: u16 = 0x0014;
pub const KEM_ID: u16 = 0x0051;
pub const SUITE: CipherSuite = CipherSuite::new(SUITE_ID);
pub const PRIMITIVES: CipherSuite = CipherSuite::P384_AES256;
pub const SENDER_ID_CREDENTIAL_LEN: usize = 2;
pub const MAX_GROUP_MEMBERS: usize = 32;

const HPKE_VERSION: &[u8] = b"HPKE-v1";
const DERIVE_LABEL: &[u8] = b"DeriveKeyPair";

#[derive(Debug, Error)]
pub enum GroupCryptoError {
    #[error("hybrid KEM operation failed")]
    Kem,
    #[error("key material has the wrong length")]
    KeyLength,
    #[error("the secret key does not belong to the public key")]
    KeyMismatch,
    #[error("the member identity does not carry a valid sender id")]
    Identity,
    #[error("group is already at maximum capacity (32 members)")]
    GroupFull,
    #[error("expected an authenticated commit message from the host")]
    InvalidCommit,
    #[error(transparent)]
    Backend(#[from] RustCryptoError),
    #[error(transparent)]
    Mls(#[from] MlsError),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

impl IntoAnyError for GroupCryptoError {
    fn into_dyn_error(self) -> Result<Box<dyn std::error::Error + Send + Sync>, Self> {
        Ok(Box::new(self))
    }
}

pub fn kem_suite_id() -> [u8; 5] {
    let id = KEM_ID.to_be_bytes();
    [b'K', b'E', b'M', id[0], id[1]]
}

pub fn derive_key_pair_seed(ikm: &[u8]) -> Zeroizing<[u8; SEED_BYTES]> {
    let suite_id = kem_suite_id();
    let label_len = (DERIVE_LABEL.len() as u16).to_be_bytes();
    let out_len = (SEED_BYTES as u16).to_be_bytes();
    let mut seed = Zeroizing::new([0u8; SEED_BYTES]);
    shake256_fill(
        &[
            ikm,
            HPKE_VERSION,
            &suite_id,
            &label_len,
            DERIVE_LABEL,
            &out_len,
        ],
        seed.as_mut_slice(),
    );
    seed
}

fn key_pair_from_seed(
    seed: &[u8; SEED_BYTES],
) -> Result<(HpkeSecretKey, HpkePublicKey), GroupCryptoError> {
    let (ek, _) = mlkem1024_p384_derive_key_pair(seed).map_err(|_| GroupCryptoError::Kem)?;
    Ok((
        HpkeSecretKey::from(seed.to_vec()),
        HpkePublicKey::from(ek.as_bytes().to_vec()),
    ))
}

fn seed_of(secret_key: &[u8]) -> Result<&[u8; SEED_BYTES], GroupCryptoError> {
    secret_key
        .try_into()
        .map_err(|_| GroupCryptoError::KeyLength)
}

#[derive(Clone, Copy, Debug, Default)]
pub struct HybridKem;

impl KemType for HybridKem {
    type Error = GroupCryptoError;

    fn kem_id(&self) -> u16 {
        KEM_ID
    }

    fn generate_deterministic(
        &self,
        seed: &[u8],
    ) -> Result<(HpkeSecretKey, HpkePublicKey), Self::Error> {
        key_pair_from_seed(seed_of(seed)?)
    }

    fn generate(&self) -> Result<(HpkeSecretKey, HpkePublicKey), Self::Error> {
        let mut seed = Zeroizing::new([0u8; SEED_BYTES]);
        OsEntropy
            .fill_bytes(seed.as_mut_slice())
            .map_err(|_| GroupCryptoError::Kem)?;
        key_pair_from_seed(&seed)
    }

    fn public_key_validate(&self, key: &HpkePublicKey) -> Result<(), Self::Error> {
        MlKem1024P384EncapsKey::from_bytes(key)
            .map(drop)
            .map_err(|_| GroupCryptoError::Kem)
    }

    fn encap(&self, remote_key: &HpkePublicKey) -> Result<KemResult, Self::Error> {
        let ek =
            MlKem1024P384EncapsKey::from_bytes(remote_key).map_err(|_| GroupCryptoError::Kem)?;
        let (ct, ss) =
            mlkem1024_p384_encaps(&ek, &mut OsEntropy).map_err(|_| GroupCryptoError::Kem)?;
        Ok(KemResult::new(
            ss.as_bytes().to_vec(),
            ct.as_bytes().to_vec(),
        ))
    }

    fn decap(
        &self,
        enc: &[u8],
        secret_key: &HpkeSecretKey,
        local_public: &HpkePublicKey,
    ) -> Result<Vec<u8>, Self::Error> {
        let (ek, dk) = mlkem1024_p384_derive_key_pair(seed_of(secret_key)?)
            .map_err(|_| GroupCryptoError::Kem)?;
        if ek.as_bytes().as_slice() != local_public.as_ref() {
            return Err(GroupCryptoError::KeyMismatch);
        }
        let ct = MlKem1024P384Ciphertext::from_bytes(enc).map_err(|_| GroupCryptoError::Kem)?;
        let ss = mlkem1024_p384_decaps(&dk, &ct).map_err(|_| GroupCryptoError::Kem)?;
        Ok(ss.as_bytes().to_vec())
    }

    fn seed_length_for_derive(&self) -> usize {
        SEED_BYTES
    }
}

type Primitives = RustCryptoCipherSuite<HybridKem, Kdf, Aead>;

#[derive(Clone)]
pub struct HybridSuite {
    inner: Primitives,
}

impl HybridSuite {
    pub fn new() -> Option<Self> {
        let kdf = Kdf::new(PRIMITIVES)?;
        let aead = Aead::new(PRIMITIVES)?;
        Primitives::new(PRIMITIVES, HybridKem, kdf, aead).map(|inner| Self { inner })
    }
}

macro_rules! delegate_ok {
    ($name:ident($($arg:ident: $ty:ty),* $(,)?) -> $ret:ty) => {
        fn $name(&self, $($arg: $ty),*) -> Result<$ret, Self::Error> {
            Ok(self.inner.$name($($arg),*)?)
        }
    };
}

macro_rules! delegate {
    ($name:ident($($arg:ident: $ty:ty),* $(,)?) -> $ret:ty) => {
        fn $name(&self, $($arg: $ty),*) -> $ret {
            self.inner.$name($($arg),*)
        }
    };
}

impl CipherSuiteProvider for HybridSuite {
    type Error = GroupCryptoError;
    type HpkeContextS = <Primitives as CipherSuiteProvider>::HpkeContextS;
    type HpkeContextR = <Primitives as CipherSuiteProvider>::HpkeContextR;

    fn cipher_suite(&self) -> CipherSuite {
        SUITE
    }

    delegate_ok!(hash(data: &[u8]) -> Vec<u8>);
    delegate_ok!(mac(key: &[u8], data: &[u8]) -> Vec<u8>);
    delegate_ok!(aead_seal(key: &[u8], data: &[u8], aad: Option<&[u8]>, nonce: &[u8]) -> Vec<u8>);
    delegate_ok!(
        aead_open(
            key: &[u8],
            ciphertext: &[u8],
            aad: Option<&[u8]>,
            nonce: &[u8],
        ) -> Zeroizing<Vec<u8>>
    );
    delegate!(aead_key_size() -> usize);
    delegate!(aead_nonce_size() -> usize);
    delegate_ok!(kdf_extract(salt: &[u8], ikm: &[u8]) -> Zeroizing<Vec<u8>>);
    delegate_ok!(kdf_expand(prk: &[u8], info: &[u8], len: usize) -> Zeroizing<Vec<u8>>);
    delegate!(kdf_extract_size() -> usize);
    delegate_ok!(
        hpke_seal(
            remote_key: &HpkePublicKey,
            info: &[u8],
            aad: Option<&[u8]>,
            pt: &[u8],
        ) -> HpkeCiphertext
    );
    delegate_ok!(
        hpke_seal_psk(
            remote_key: &HpkePublicKey,
            info: &[u8],
            aad: Option<&[u8]>,
            pt: &[u8],
            psk: HpkePsk<'_>,
        ) -> HpkeCiphertext
    );
    delegate_ok!(
        hpke_open(
            ciphertext: &HpkeCiphertext,
            local_secret: &HpkeSecretKey,
            local_public: &HpkePublicKey,
            info: &[u8],
            aad: Option<&[u8]>,
        ) -> Zeroizing<Vec<u8>>
    );
    delegate_ok!(
        hpke_open_psk(
            ciphertext: &HpkeCiphertext,
            local_secret: &HpkeSecretKey,
            local_public: &HpkePublicKey,
            info: &[u8],
            aad: Option<&[u8]>,
            psk: HpkePsk<'_>,
        ) -> Zeroizing<Vec<u8>>
    );
    delegate_ok!(
        hpke_setup_s(remote_key: &HpkePublicKey, info: &[u8]) -> (Vec<u8>, Self::HpkeContextS)
    );
    delegate_ok!(
        hpke_setup_r(
            kem_output: &[u8],
            local_secret: &HpkeSecretKey,
            local_public: &HpkePublicKey,
            info: &[u8],
        ) -> Self::HpkeContextR
    );

    fn kem_derive(&self, ikm: &[u8]) -> Result<(HpkeSecretKey, HpkePublicKey), Self::Error> {
        key_pair_from_seed(&derive_key_pair_seed(ikm))
    }

    fn kem_generate(&self) -> Result<(HpkeSecretKey, HpkePublicKey), Self::Error> {
        HybridKem.generate()
    }

    fn kem_public_key_validate(&self, key: &HpkePublicKey) -> Result<(), Self::Error> {
        HybridKem.public_key_validate(key)
    }

    delegate_ok!(random_bytes(out: &mut [u8]) -> ());
    delegate_ok!(signature_key_generate() -> (SignatureSecretKey, SignaturePublicKey));
    delegate_ok!(
        signature_key_derive_public(secret_key: &SignatureSecretKey) -> SignaturePublicKey
    );
    delegate_ok!(sign(secret_key: &SignatureSecretKey, data: &[u8]) -> Vec<u8>);
    delegate_ok!(verify(public_key: &SignaturePublicKey, signature: &[u8], data: &[u8]) -> ());
}

#[derive(Clone, Copy, Debug, Default)]
pub struct HybridCrypto;

impl CryptoProvider for HybridCrypto {
    type CipherSuiteProvider = HybridSuite;

    fn supported_cipher_suites(&self) -> Vec<CipherSuite> {
        vec![SUITE]
    }

    fn cipher_suite_provider(&self, cipher_suite: CipherSuite) -> Option<HybridSuite> {
        if cipher_suite == SUITE {
            HybridSuite::new()
        } else {
            None
        }
    }
}

pub type HushMlsConfig =
    WithCryptoProvider<HybridCrypto, WithIdentityProvider<BasicIdentityProvider, BaseConfig>>;

pub struct MeetingPeer {
    client: Client<HushMlsConfig>,
    sender_id: u16,
}

impl MeetingPeer {
    pub fn new(sender_id: u16) -> Result<Self, GroupCryptoError> {
        if sender_id == 0 {
            return Err(GroupCryptoError::Identity);
        }
        let suite = HybridSuite::new().ok_or(GroupCryptoError::Kem)?;
        let (secret, public) = suite.signature_key_generate()?;
        let cred = BasicCredential::new(sender_id.to_be_bytes().to_vec()).into_credential();
        let client = Client::builder()
            .identity_provider(BasicIdentityProvider)
            .crypto_provider(HybridCrypto)
            .signing_identity(SigningIdentity::new(cred, public), secret, SUITE)
            .build();
        Ok(Self { client, sender_id })
    }

    pub fn sender_id(&self) -> u16 {
        self.sender_id
    }

    pub fn key_package_bytes(&self) -> Result<Vec<u8>, GroupCryptoError> {
        Ok(self
            .client
            .generate_key_package_message(Default::default(), Default::default(), None)?
            .to_bytes()?)
    }

    pub fn create_meeting(&self) -> Result<MeetingGroup, GroupCryptoError> {
        let group = self.client.group_builder()?.build()?;
        MeetingGroup::from_group(group)
    }

    pub fn join_meeting(&self, welcome_bytes: &[u8]) -> Result<MeetingGroup, GroupCryptoError> {
        let welcome = MlsMessage::from_bytes(welcome_bytes)?;
        let (group, _) = self.client.join_group(None, &welcome, None)?;
        MeetingGroup::from_group(group)
    }
}

pub struct MeetingGroup {
    group: Group<HushMlsConfig>,
    media: EpochMediaCipher,
    code_key: SessionKey,
}

fn sender_id_of(identity: &SigningIdentity) -> Result<u16, GroupCryptoError> {
    let identifier: [u8; SENDER_ID_CREDENTIAL_LEN] = identity
        .credential
        .as_basic()
        .ok_or(GroupCryptoError::Identity)?
        .identifier
        .as_slice()
        .try_into()
        .map_err(|_| GroupCryptoError::Identity)?;
    Ok(u16::from_be_bytes(identifier))
}

pub(crate) fn session_key_from_array(mut bytes: [u8; 32]) -> SessionKey {
    let key = SessionKey::from_bytes(bytes);
    bytes.zeroize();
    key
}

impl MeetingGroup {
    fn export_session_key(
        group: &Group<HushMlsConfig>,
        label: &[u8],
        ctx: &[u8],
    ) -> Result<SessionKey, GroupCryptoError> {
        let raw = group.export_secret(label, ctx, 32)?;
        let mut arr: [u8; 32] = raw
            .as_bytes()
            .try_into()
            .map_err(|_| GroupCryptoError::KeyLength)?;
        let key = session_key_from_array(arr);
        arr.zeroize();
        Ok(key)
    }

    fn export_epoch_keys(
        group: &mut Group<HushMlsConfig>,
    ) -> Result<(Vec<(u16, SessionKey)>, SessionKey), GroupCryptoError> {
        let mut ctx = [0u8; 12];
        ctx[..8].copy_from_slice(&group.current_epoch().to_be_bytes());
        let mut keys = Vec::with_capacity(group.roster().member_identities_iter().count());
        let mut seen_sender_ids = HashSet::new();
        for member in group.roster().members_iter() {
            let sender_id = sender_id_of(&member.signing_identity)?;
            if !seen_sender_ids.insert(sender_id) {
                return Err(GroupCryptoError::Identity);
            }
            ctx[8..12].copy_from_slice(&member.index.to_be_bytes());
            keys.push((
                sender_id,
                Self::export_session_key(group, b"hush-media-v3", &ctx)?,
            ));
        }
        let code_key = Self::export_session_key(group, b"hush-meeting-code-v3", &ctx[..8])?;
        group.delete_exporter();
        Ok((keys, code_key))
    }

    fn from_group(mut group: Group<HushMlsConfig>) -> Result<Self, GroupCryptoError> {
        let local_sender_id = sender_id_of(
            group
                .current_member_signing_identity()
                .map_err(|_| GroupCryptoError::Identity)?,
        )?;
        let (keys, code_key) = Self::export_epoch_keys(&mut group)?;
        let media = EpochMediaCipher::new(local_sender_id, group.current_epoch(), keys);
        Ok(Self {
            group,
            media,
            code_key,
        })
    }

    fn rotate_media(&mut self) -> Result<(), GroupCryptoError> {
        let (keys, code_key) = Self::export_epoch_keys(&mut self.group)?;
        self.code_key = code_key;
        self.media.advance_epoch(self.group.current_epoch(), keys);
        Ok(())
    }

    pub fn epoch(&self) -> u64 {
        self.group.current_epoch()
    }

    pub fn leaf_index(&self) -> u16 {
        self.group.current_member_index() as u16
    }

    pub fn sender_id(&self) -> u16 {
        self.media.local_sender_id()
    }

    pub fn member_count(&self) -> usize {
        self.group.roster().member_identities_iter().count()
    }

    pub fn member_sender_ids(&self) -> Result<Vec<u16>, GroupCryptoError> {
        let mut ids = Vec::with_capacity(self.member_count());
        for identity in self.group.roster().member_identities_iter() {
            ids.push(sender_id_of(identity)?);
        }
        Ok(ids)
    }

    pub fn meeting_code_key(&self) -> SessionKey {
        self.code_key.clone()
    }

    pub fn security_code(&self) -> Result<(String, String), GroupCryptoError> {
        Ok(derive_security_code_from_material(
            b"hush-mls-sas-v3-salt",
            b"hush-mls-epoch-authenticator",
            &self.group.epoch_authenticator()?,
        ))
    }

    pub fn bound_security_code(
        &self,
        room_id: u32,
        slot_id: &[u8; 8],
        protocol_version: u8,
    ) -> Result<(String, String), GroupCryptoError> {
        let members = self.member_sender_ids()?;
        Ok(derive_room_sas_binding(
            &self.group.epoch_authenticator()?,
            room_id,
            slot_id,
            protocol_version,
            &members,
        ))
    }

    pub fn add_member(
        &mut self,
        key_package_bytes: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), GroupCryptoError> {
        if self.member_count() >= MAX_GROUP_MEMBERS {
            return Err(GroupCryptoError::GroupFull);
        }
        let kp = MlsMessage::from_bytes(key_package_bytes)?;
        if let Some(key_package) = kp.as_key_package() {
            let sender_id = sender_id_of(key_package.signing_identity())?;
            if self
                .group
                .roster()
                .member_identities_iter()
                .any(|identity| sender_id_of(identity).ok() == Some(sender_id))
            {
                return Err(GroupCryptoError::Identity);
            }
        }
        let commit = self.group.commit_builder().add_member(kp)?.build()?;
        self.group.apply_pending_commit()?;
        self.rotate_media()?;
        let welcome = commit
            .welcome_messages
            .first()
            .ok_or(GroupCryptoError::Kem)?;
        Ok((commit.commit_message.to_bytes()?, welcome.to_bytes()?))
    }

    pub fn remove_member(&mut self, leaf: u16) -> Result<Vec<u8>, GroupCryptoError> {
        let commit = self
            .group
            .commit_builder()
            .remove_member(u32::from(leaf))?
            .build()?;
        self.group.apply_pending_commit()?;
        self.rotate_media()?;
        Ok(commit.commit_message.to_bytes()?)
    }

    pub fn remove_sender(&mut self, sender_id: u16) -> Result<Vec<u8>, GroupCryptoError> {
        let member = self
            .group
            .roster()
            .members_iter()
            .find(|member| sender_id_of(&member.signing_identity).ok() == Some(sender_id))
            .ok_or(GroupCryptoError::Identity)?;
        self.remove_member(member.index as u16)
    }

    pub fn commit_epoch(commit_bytes: &[u8]) -> Option<u64> {
        MlsMessage::from_bytes(commit_bytes).ok()?.epoch()
    }

    pub fn process_commit(&mut self, commit_bytes: &[u8]) -> Result<bool, GroupCryptoError> {
        self.process_commit_from(commit_bytes, None)
    }

    pub fn process_commit_from(
        &mut self,
        commit_bytes: &[u8],
        expected_committer: Option<u16>,
    ) -> Result<bool, GroupCryptoError> {
        let msg = MlsMessage::from_bytes(commit_bytes)?;
        let ReceivedMessage::Commit(desc) = self.group.process_incoming_message(msg)? else {
            return Err(GroupCryptoError::InvalidCommit);
        };
        if let Some(expected) = expected_committer
            && matches!(desc.effect, CommitEffect::NewEpoch(_))
        {
            let committer_id = self
                .group
                .roster()
                .member_with_index(desc.committer)
                .ok()
                .and_then(|m| sender_id_of(&m.signing_identity).ok());
            if committer_id != Some(expected) {
                return Err(GroupCryptoError::InvalidCommit);
            }
        }
        match desc.effect {
            CommitEffect::Removed { .. } => {
                self.media.clear();
                return Ok(false);
            }
            CommitEffect::NewEpoch(_) => {
                if self.member_count() > MAX_GROUP_MEMBERS {
                    return Err(GroupCryptoError::GroupFull);
                }
                self.rotate_media()?;
            }
            _ => return Err(GroupCryptoError::InvalidCommit),
        }
        Ok(true)
    }

    pub fn seal_media(
        &self,
        room_id: u32,
        stream_tier: u8,
        media_kind: u8,
        seq_num: u32,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, GroupCryptoError> {
        Ok(self
            .media
            .seal(room_id, stream_tier, media_kind, seq_num, plaintext)?)
    }

    pub fn seal_media_checked(
        &self,
        room_id: u32,
        stream_tier: u8,
        media_kind: u8,
        seq_num: u32,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, GroupCryptoError> {
        Ok(self
            .media
            .seal_monotonic(room_id, stream_tier, media_kind, seq_num, plaintext)?)
    }

    pub fn open_media(&self, packet: &[u8]) -> Result<(MediaV3Header, Vec<u8>), GroupCryptoError> {
        Ok(self.media.open(packet)?)
    }

    pub fn open_media_for_room(
        &self,
        expected_room_id: u32,
        packet: &[u8],
    ) -> Result<(MediaV3Header, Vec<u8>), GroupCryptoError> {
        Ok(self.media.open_for_room(expected_room_id, packet)?)
    }
}
