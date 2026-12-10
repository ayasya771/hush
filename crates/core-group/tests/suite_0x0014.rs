use core_crypto::mlkem1024_p384::{CT_BYTES, EK_BYTES, SEED_BYTES};
use core_group::{
    GroupCryptoError, HybridCrypto, HybridKem, HybridSuite, KEM_ID, SUITE, derive_key_pair_seed,
};
use mls_rs::client_builder::MlsConfig;
use mls_rs::group::ReceivedMessage;
use mls_rs::identity::SigningIdentity;
use mls_rs::identity::basic::{BasicCredential, BasicIdentityProvider};
use mls_rs::{CipherSuite, CipherSuiteProvider, Client, CryptoProvider, Group, MlsMessage};
use mls_rs_core::crypto::HpkePublicKey;
use mls_rs_crypto_traits::KemType;
use sha3::Shake256;
use sha3::digest::{ExtendableOutput, Update, XofReader};

fn suite() -> HybridSuite {
    HybridCrypto
        .cipher_suite_provider(SUITE)
        .expect("suite 0x0014")
}

fn member(name: &str) -> Client<impl MlsConfig> {
    let (secret, public) = suite().signature_key_generate().expect("signature key");
    let credential = BasicCredential::new(name.as_bytes().to_vec()).into_credential();
    Client::builder()
        .identity_provider(BasicIdentityProvider)
        .crypto_provider(HybridCrypto)
        .signing_identity(SigningIdentity::new(credential, public), secret, SUITE)
        .build()
}

fn key_package<C: MlsConfig>(client: &Client<C>) -> MlsMessage {
    client
        .generate_key_package_message(Default::default(), Default::default(), None)
        .expect("key package")
}

fn media_key<C: MlsConfig>(group: &Group<C>, leaf: u32) -> Vec<u8> {
    group
        .export_secret(b"hush media", &leaf.to_be_bytes(), 32)
        .expect("exporter")
        .to_vec()
}

fn media_keys<C: MlsConfig>(group: &Group<C>, leaves: &[u32]) -> Vec<Vec<u8>> {
    leaves.iter().map(|&leaf| media_key(group, leaf)).collect()
}

fn expected_seed(ikm: &[u8]) -> [u8; 32] {
    let mut shake = Shake256::default();
    shake.update(ikm);
    shake.update(b"HPKE-v1");
    shake.update(b"KEM\x00\x51");
    shake.update(&13u16.to_be_bytes());
    shake.update(b"DeriveKeyPair");
    shake.update(&32u16.to_be_bytes());
    let mut seed = [0u8; 32];
    shake.finalize_xof().read(&mut seed);
    seed
}

#[test]
fn the_provider_offers_suite_0x0014_and_nothing_else() {
    assert_eq!(HybridCrypto.supported_cipher_suites(), [SUITE]);
    assert_eq!(u16::from(SUITE), 0x0014);
    assert_eq!(suite().cipher_suite(), SUITE);
    assert_eq!(HybridKem.kem_id(), KEM_ID);
    assert_eq!(KEM_ID, 0x0051);
    for other in [
        CipherSuite::P384_AES256,
        CipherSuite::CURVE25519_AES128,
        CipherSuite::new(0x0051),
        CipherSuite::new(0x0042),
    ] {
        assert!(HybridCrypto.cipher_suite_provider(other).is_none());
    }
    assert_eq!(suite().kdf_extract_size(), 48);
    assert_eq!(suite().aead_key_size(), 32);
    assert_eq!(suite().aead_nonce_size(), 12);
    assert_eq!(suite().hash(b"").expect("hash").len(), 48);
}

#[test]
fn key_derivation_follows_the_pq_hpke_draft() {
    let inputs: [&[u8]; 4] = [b"", &[0u8; 32], &[0xa5; 64], b"hush meeting path secret"];
    let mut public_keys = Vec::new();
    for ikm in inputs {
        let seed = expected_seed(ikm);
        assert_eq!(*derive_key_pair_seed(ikm), seed);
        let (secret, public) = suite().kem_derive(ikm).expect("derive");
        assert_eq!(secret.as_ref(), seed);
        assert_eq!(public.len(), EK_BYTES);
        let (again_secret, again_public) = suite().kem_derive(ikm).expect("derive again");
        assert_eq!(secret, again_secret);
        assert_eq!(public, again_public);
        let (from_seed_secret, from_seed_public) =
            HybridKem.generate_deterministic(&seed).expect("from seed");
        assert_eq!(from_seed_secret, secret);
        assert_eq!(from_seed_public, public);
        public_keys.push(public);
    }
    for (i, a) in public_keys.iter().enumerate() {
        for b in &public_keys[i + 1..] {
            assert_ne!(a, b);
        }
    }
    assert!(matches!(
        HybridKem.generate_deterministic(&[7; SEED_BYTES + 1]),
        Err(GroupCryptoError::KeyLength)
    ));
}

#[test]
fn hpke_with_kem_0x0051_opens_only_with_the_right_key_and_context() {
    let s = suite();
    let (secret, public) = s.kem_generate().expect("generate");
    assert_eq!(secret.len(), SEED_BYTES);
    assert_eq!(public.len(), EK_BYTES);
    s.kem_public_key_validate(&public).expect("valid key");

    let sealed = s
        .hpke_seal(&public, b"info", Some(b"aad"), b"group secrets")
        .expect("seal");
    assert_eq!(sealed.kem_output.len(), CT_BYTES);
    let opened = s
        .hpke_open(&sealed, &secret, &public, b"info", Some(b"aad"))
        .expect("open");
    assert_eq!(opened.as_slice(), b"group secrets");

    let (other_secret, other_public) = s.kem_generate().expect("generate");
    assert!(
        s.hpke_open(&sealed, &other_secret, &other_public, b"info", Some(b"aad"))
            .is_err()
    );
    assert!(
        s.hpke_open(&sealed, &secret, &other_public, b"info", Some(b"aad"))
            .is_err()
    );
    assert!(
        s.hpke_open(&sealed, &secret, &public, b"other", Some(b"aad"))
            .is_err()
    );
    assert!(
        s.hpke_open(&sealed, &secret, &public, b"info", None)
            .is_err()
    );
    for index in [0, 1567, 1568, CT_BYTES - 1] {
        let mut damaged = sealed.clone();
        damaged.kem_output[index] ^= 0x01;
        assert!(
            s.hpke_open(&damaged, &secret, &public, b"info", Some(b"aad"))
                .is_err()
        );
    }
    let mut damaged = sealed.clone();
    damaged.ciphertext[0] ^= 0x80;
    assert!(
        s.hpke_open(&damaged, &secret, &public, b"info", Some(b"aad"))
            .is_err()
    );

    assert!(
        s.kem_public_key_validate(&HpkePublicKey::from(vec![0u8; EK_BYTES - 1]))
            .is_err()
    );
    let mut off_curve = public.to_vec();
    off_curve[EK_BYTES - 1] ^= 0x01;
    assert!(
        s.kem_public_key_validate(&HpkePublicKey::from(off_curve))
            .is_err()
    );
}

#[test]
fn a_meeting_group_agrees_on_a_different_media_key_for_each_member() {
    let alice = member("alice");
    let bob = member("bob");
    let carol = member("carol");

    let mut alice_group = alice
        .group_builder()
        .expect("builder")
        .build()
        .expect("group");
    assert_eq!(alice_group.cipher_suite(), SUITE);

    let add_bob = alice_group
        .commit_builder()
        .add_member(key_package(&bob))
        .expect("add bob")
        .build()
        .expect("commit");
    alice_group.apply_pending_commit().expect("apply");
    let (mut bob_group, _) = bob
        .join_group(None, &add_bob.welcome_messages[0], None)
        .expect("bob joins");

    let add_carol = alice_group
        .commit_builder()
        .add_member(key_package(&carol))
        .expect("add carol")
        .build()
        .expect("commit");
    alice_group.apply_pending_commit().expect("apply");
    bob_group
        .process_incoming_message(add_carol.commit_message.clone())
        .expect("bob follows");
    let (mut carol_group, _) = carol
        .join_group(None, &add_carol.welcome_messages[0], None)
        .expect("carol joins");

    assert_eq!(alice_group.current_epoch(), 2);
    assert_eq!(bob_group.current_epoch(), 2);
    assert_eq!(carol_group.current_epoch(), 2);
    let leaves = [
        alice_group.current_member_index(),
        bob_group.current_member_index(),
        carol_group.current_member_index(),
    ];
    assert_eq!(leaves, [0, 1, 2]);

    let keys = media_keys(&alice_group, &leaves);
    assert_eq!(media_keys(&bob_group, &leaves), keys);
    assert_eq!(media_keys(&carol_group, &leaves), keys);
    assert_ne!(keys[0], keys[1]);
    assert_ne!(keys[0], keys[2]);
    assert_ne!(keys[1], keys[2]);

    let hello = alice_group
        .encrypt_application_message(b"meeting starts", Default::default())
        .expect("encrypt");
    for group in [&mut bob_group, &mut carol_group] {
        match group
            .process_incoming_message(hello.clone())
            .expect("decrypt")
        {
            ReceivedMessage::ApplicationMessage(m) => assert_eq!(m.data(), b"meeting starts"),
            _ => panic!("expected an application message"),
        }
    }

    let remove_bob = carol_group
        .commit_builder()
        .remove_member(leaves[1])
        .expect("remove bob")
        .build()
        .expect("commit");
    carol_group.apply_pending_commit().expect("apply");
    alice_group
        .process_incoming_message(remove_bob.commit_message.clone())
        .expect("alice follows");
    bob_group
        .process_incoming_message(remove_bob.commit_message.clone())
        .expect("bob learns he was removed");

    assert_eq!(alice_group.current_epoch(), 3);
    assert_eq!(carol_group.current_epoch(), 3);
    assert_eq!(alice_group.roster().members().len(), 2);
    let after = media_keys(&alice_group, &[leaves[0], leaves[2]]);
    assert_eq!(media_keys(&carol_group, &[leaves[0], leaves[2]]), after);
    assert_ne!(after[0], keys[0]);
    assert_ne!(after[1], keys[2]);

    let later = alice_group
        .encrypt_application_message(b"after bob left", Default::default())
        .expect("encrypt");
    assert!(bob_group.process_incoming_message(later).is_err());
}
