#![forbid(unsafe_code)]

pub mod v3;

use core_crypto::mlkem1024_p384::{
    MlKem1024P384Ciphertext, MlKem1024P384EncapsKey, SEED_BYTES, mlkem1024_p384_decaps,
    mlkem1024_p384_derive_key_pair, mlkem1024_p384_encaps,
};
use core_crypto::pq_mlkem1024::{EntropySource, OsEntropy, shake256_fill};
use core_crypto::{
    CryptoError, EpochMediaCipher, MediaV3Header, SessionKey, derive_security_code_from_material,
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
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

pub const SUITE_ID: u16 = 0x0014;
pub const KEM_ID: u16 = 0x0051;
pub const SUITE: CipherSuite = CipherSuite::new(SUITE_ID);
pub const PRIMITIVES: CipherSuite = CipherSuite::P384_AES256;
pub const SENDER_ID_CREDENTIAL_LEN: usize = 2;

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

impl CipherSuiteProvider for HybridSuite {
    type Error = GroupCryptoError;
    type HpkeContextS = <Primitives as CipherSuiteProvider>::HpkeContextS;
    type HpkeContextR = <Primitives as CipherSuiteProvider>::HpkeContextR;

    fn cipher_suite(&self) -> CipherSuite {
        SUITE
    }

    fn hash(&self, data: &[u8]) -> Result<Vec<u8>, Self::Error> {
        Ok(self.inner.hash(data)?)
    }

    fn mac(&self, key: &[u8], data: &[u8]) -> Result<Vec<u8>, Self::Error> {
        Ok(self.inner.mac(key, data)?)
    }

    fn aead_seal(
        &self,
        key: &[u8],
        data: &[u8],
        aad: Option<&[u8]>,
        nonce: &[u8],
    ) -> Result<Vec<u8>, Self::Error> {
        Ok(self.inner.aead_seal(key, data, aad, nonce)?)
    }

    fn aead_open(
        &self,
        key: &[u8],
        ciphertext: &[u8],
        aad: Option<&[u8]>,
        nonce: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Self::Error> {
        Ok(self.inner.aead_open(key, ciphertext, aad, nonce)?)
    }

    fn aead_key_size(&self) -> usize {
        self.inner.aead_key_size()
    }

    fn aead_nonce_size(&self) -> usize {
        self.inner.aead_nonce_size()
    }

    fn kdf_extract(&self, salt: &[u8], ikm: &[u8]) -> Result<Zeroizing<Vec<u8>>, Self::Error> {
        Ok(self.inner.kdf_extract(salt, ikm)?)
    }

    fn kdf_expand(
        &self,
        prk: &[u8],
        info: &[u8],
        len: usize,
    ) -> Result<Zeroizing<Vec<u8>>, Self::Error> {
        Ok(self.inner.kdf_expand(prk, info, len)?)
    }

    fn kdf_extract_size(&self) -> usize {
        self.inner.kdf_extract_size()
    }

    fn hpke_seal(
        &self,
        remote_key: &HpkePublicKey,
        info: &[u8],
        aad: Option<&[u8]>,
        pt: &[u8],
    ) -> Result<HpkeCiphertext, Self::Error> {
        Ok(self.inner.hpke_seal(remote_key, info, aad, pt)?)
    }

    fn hpke_seal_psk(
        &self,
        remote_key: &HpkePublicKey,
        info: &[u8],
        aad: Option<&[u8]>,
        pt: &[u8],
        psk: HpkePsk<'_>,
    ) -> Result<HpkeCiphertext, Self::Error> {
        Ok(self.inner.hpke_seal_psk(remote_key, info, aad, pt, psk)?)
    }

    fn hpke_open(
        &self,
        ciphertext: &HpkeCiphertext,
        local_secret: &HpkeSecretKey,
        local_public: &HpkePublicKey,
        info: &[u8],
        aad: Option<&[u8]>,
    ) -> Result<Zeroizing<Vec<u8>>, Self::Error> {
        Ok(self
            .inner
            .hpke_open(ciphertext, local_secret, local_public, info, aad)?)
    }

    fn hpke_open_psk(
        &self,
        ciphertext: &HpkeCiphertext,
        local_secret: &HpkeSecretKey,
        local_public: &HpkePublicKey,
        info: &[u8],
        aad: Option<&[u8]>,
        psk: HpkePsk<'_>,
    ) -> Result<Zeroizing<Vec<u8>>, Self::Error> {
        Ok(self
            .inner
            .hpke_open_psk(ciphertext, local_secret, local_public, info, aad, psk)?)
    }

    fn hpke_setup_s(
        &self,
        remote_key: &HpkePublicKey,
        info: &[u8],
    ) -> Result<(Vec<u8>, Self::HpkeContextS), Self::Error> {
        Ok(self.inner.hpke_setup_s(remote_key, info)?)
    }

    fn hpke_setup_r(
        &self,
        kem_output: &[u8],
        local_secret: &HpkeSecretKey,
        local_public: &HpkePublicKey,
        info: &[u8],
    ) -> Result<Self::HpkeContextR, Self::Error> {
        Ok(self
            .inner
            .hpke_setup_r(kem_output, local_secret, local_public, info)?)
    }

    fn kem_derive(&self, ikm: &[u8]) -> Result<(HpkeSecretKey, HpkePublicKey), Self::Error> {
        key_pair_from_seed(&derive_key_pair_seed(ikm))
    }

    fn kem_generate(&self) -> Result<(HpkeSecretKey, HpkePublicKey), Self::Error> {
        HybridKem.generate()
    }

    fn kem_public_key_validate(&self, key: &HpkePublicKey) -> Result<(), Self::Error> {
        HybridKem.public_key_validate(key)
    }

    fn random_bytes(&self, out: &mut [u8]) -> Result<(), Self::Error> {
        Ok(self.inner.random_bytes(out)?)
    }

    fn signature_key_generate(
        &self,
    ) -> Result<(SignatureSecretKey, SignaturePublicKey), Self::Error> {
        Ok(self.inner.signature_key_generate()?)
    }

    fn signature_key_derive_public(
        &self,
        secret_key: &SignatureSecretKey,
    ) -> Result<SignaturePublicKey, Self::Error> {
        Ok(self.inner.signature_key_derive_public(secret_key)?)
    }

    fn sign(&self, secret_key: &SignatureSecretKey, data: &[u8]) -> Result<Vec<u8>, Self::Error> {
        Ok(self.inner.sign(secret_key, data)?)
    }

    fn verify(
        &self,
        public_key: &SignaturePublicKey,
        signature: &[u8],
        data: &[u8],
    ) -> Result<(), Self::Error> {
        Ok(self.inner.verify(public_key, signature, data)?)
    }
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

fn sender_id_of(member: &mls_rs_core::group::Member) -> Result<u16, GroupCryptoError> {
    let cred = member
        .signing_identity
        .credential
        .as_basic()
        .ok_or(GroupCryptoError::Identity)?;
    if cred.identifier.len() != SENDER_ID_CREDENTIAL_LEN {
        return Err(GroupCryptoError::Identity);
    }
    Ok(u16::from_be_bytes([cred.identifier[0], cred.identifier[1]]))
}

impl MeetingGroup {
    fn export_session_key(
        group: &mut Group<HushMlsConfig>,
        label: &[u8],
        ctx: &[u8],
    ) -> Result<SessionKey, GroupCryptoError> {
        let raw = group.export_secret(label, ctx, 32)?;
        let mut arr: [u8; 32] = raw
            .as_bytes()
            .try_into()
            .map_err(|_| GroupCryptoError::KeyLength)?;
        let key = SessionKey::from_bytes(arr);
        arr.zeroize();
        Ok(key)
    }

    fn export_epoch_keys(
        group: &mut Group<HushMlsConfig>,
    ) -> Result<(Vec<(u16, SessionKey)>, SessionKey), GroupCryptoError> {
        let mut ctx = [0u8; 12];
        ctx[..8].copy_from_slice(&group.current_epoch().to_be_bytes());
        let mut keys = Vec::new();
        for member in group.roster().members() {
            let sender_id = sender_id_of(&member)?;
            ctx[8..12].copy_from_slice(&member.index.to_be_bytes());
            let key = Self::export_session_key(group, b"hush-media-v3", &ctx)?;
            keys.push((sender_id, key));
        }
        let code_key = Self::export_session_key(group, b"hush-meeting-code-v3", &ctx[..8])?;
        group.delete_exporter();
        Ok((keys, code_key))
    }

    fn from_group(mut group: Group<HushMlsConfig>) -> Result<Self, GroupCryptoError> {
        let local_index = group.current_member_index();
        let local_member = group
            .roster()
            .member_with_index(local_index)
            .map_err(|_| GroupCryptoError::Identity)?;
        let local_sender_id = sender_id_of(&local_member)?;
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
        self.group.roster().members().len()
    }

    pub fn member_sender_ids(&self) -> Result<Vec<u16>, GroupCryptoError> {
        self.group
            .roster()
            .members()
            .iter()
            .map(sender_id_of)
            .collect()
    }

    pub fn meeting_code_key(&self) -> SessionKey {
        self.code_key.clone()
    }

    pub fn security_code(&self) -> Result<(String, String), GroupCryptoError> {
        let auth = self.group.epoch_authenticator()?;
        Ok(derive_security_code_from_material(
            b"hush-mls-sas-v3-salt",
            b"hush-mls-epoch-authenticator",
            &auth,
        ))
    }

    pub fn add_member(
        &mut self,
        key_package_bytes: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), GroupCryptoError> {
        let kp = MlsMessage::from_bytes(key_package_bytes)?;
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
            .remove_member(leaf as u32)?
            .build()?;
        self.group.apply_pending_commit()?;
        self.rotate_media()?;
        Ok(commit.commit_message.to_bytes()?)
    }

    pub fn remove_sender(&mut self, sender_id: u16) -> Result<Vec<u8>, GroupCryptoError> {
        let member = self
            .group
            .roster()
            .members()
            .into_iter()
            .find(|member| sender_id_of(member).ok() == Some(sender_id))
            .ok_or(GroupCryptoError::Identity)?;
        self.remove_member(member.index as u16)
    }

    pub fn process_commit(&mut self, commit_bytes: &[u8]) -> Result<bool, GroupCryptoError> {
        let msg = MlsMessage::from_bytes(commit_bytes)?;
        match self.group.process_incoming_message(msg)? {
            ReceivedMessage::Commit(desc) => match desc.effect {
                CommitEffect::Removed { .. } => {
                    self.media.clear();
                    Ok(false)
                }
                CommitEffect::NewEpoch(_) => {
                    self.rotate_media()?;
                    Ok(true)
                }
                _ => Ok(true),
            },
            _ => Ok(true),
        }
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

    pub fn open_media(&self, packet: &[u8]) -> Result<(MediaV3Header, Vec<u8>), GroupCryptoError> {
        Ok(self.media.open(packet)?)
    }
}
