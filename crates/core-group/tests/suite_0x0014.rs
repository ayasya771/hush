use core_crypto::mlkem1024_p384::{
    CT_BYTES, EK_BYTES, ENCAPS_RANDOMNESS_BYTES, MlKem1024P384EncapsKey, SEED_BYTES,
    mlkem1024_p384_encaps_derand,
};
use core_group::{
    GroupCryptoError, HybridCrypto, HybridKem, HybridSuite, KEM_ID, SUITE, derive_key_pair_seed,
};
use mls_rs::client_builder::MlsConfig;
use mls_rs::group::ReceivedMessage;
use mls_rs::identity::SigningIdentity;
use mls_rs::identity::basic::{BasicCredential, BasicIdentityProvider};
use mls_rs::{CipherSuite, CipherSuiteProvider, Client, CryptoProvider, Group, MlsMessage};
use mls_rs_core::crypto::{HpkeCiphertext, HpkeContextR, HpkePublicKey};
use mls_rs_crypto_traits::KemType;
use sha3::Shake256;
use sha3::digest::{ExtendableOutput, Update, XofReader};

const ALICE_ID: u16 = 11;
const BOB_ID: u16 = 22;
const CAROL_ID: u16 = 33;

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

fn hex_vals(s: &str, key: &str) -> Vec<Vec<u8>> {
    s.split(&format!("\"{key}\""))
        .skip(1)
        .filter_map(|t| {
            let h = t
                .trim_start()
                .strip_prefix(':')?
                .trim_start()
                .strip_prefix('"')?;
            let h = &h[..h.find('"')?];
            Some(
                (0..h.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
                    .collect(),
            )
        })
        .collect()
}

#[test]
fn official_hpke_pq_kem_0x0051_vector_matches_go_testdata() {
    let raw = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../core-crypto/tests/vectors/hpke-pq.json"),
    )
    .unwrap();
    let block = raw
        .split("\"kem_id\"")
        .skip(1)
        .find(|s| {
            let v = s.trim_start().strip_prefix(':').unwrap_or("").trim_start();
            v.starts_with("81") && !v.as_bytes().get(2).is_some_and(u8::is_ascii_digit)
        })
        .expect("KEM 0x0051 vector");

    let [info, ikm_e, ikm_r, sk_rm, pk_rm, enc, ss_exp] = [
        "info",
        "ikmE",
        "ikmR",
        "skRm",
        "pkRm",
        "enc",
        "shared_secret",
    ]
    .map(|k| hex_vals(block, k).remove(0));

    let s = suite();
    let (sk, pk) = s.kem_derive(&ikm_r).unwrap();
    assert_eq!(sk.as_ref(), sk_rm.as_slice());
    assert_eq!(pk.as_ref(), pk_rm.as_slice());

    let ek = MlKem1024P384EncapsKey::from_bytes(&pk_rm).unwrap();
    let ikm_e: [u8; ENCAPS_RANDOMNESS_BYTES] = ikm_e.try_into().unwrap();
    let (ct, ss) = mlkem1024_p384_encaps_derand(&ek, &ikm_e).unwrap();
    assert_eq!(ct.as_bytes().as_slice(), enc.as_slice());
    assert_eq!(ss.as_bytes().as_slice(), ss_exp.as_slice());
    assert_eq!(HybridKem.decap(&enc, &sk, &pk).unwrap(), ss_exp);

    let (aads, cts, pts) = (
        hex_vals(block, "aad"),
        hex_vals(block, "ct"),
        hex_vals(block, "pt"),
    );
    assert_eq!(aads.len(), 10);
    assert_eq!(
        s.hpke_open(
            &HpkeCiphertext {
                kem_output: enc.clone(),
                ciphertext: cts[0].clone()
            },
            &sk,
            &pk,
            &info,
            Some(&aads[0]),
        )
        .unwrap()
        .as_slice(),
        pts[0].as_slice()
    );
    let mut ctx = s.hpke_setup_r(&enc, &sk, &pk, &info).unwrap();
    for ((aad, ct), pt) in aads.iter().zip(&cts).zip(&pts) {
        assert_eq!(ctx.open(Some(aad), ct).unwrap().as_slice(), pt.as_slice());
    }

    let (ectx, evals) = (
        hex_vals(block, "exporter_context"),
        hex_vals(block, "exported_value"),
    );
    assert_eq!(ectx.len(), 5);
    for (c, exp) in ectx.iter().zip(&evals) {
        assert_eq!(ctx.export(c, exp.len()).unwrap().as_slice(), exp.as_slice());
    }
}

#[test]
fn meeting_group_pake_join_v3_media_and_sas_lifecycle() {
    use core_crypto::{SessionKey, open_pake_payload, seal_pake_payload};
    use core_group::MeetingPeer;

    let pake = SessionKey::from_bytes([0x42; 32]);
    let slot = [0x11; 8];

    let mut alice = MeetingPeer::new(ALICE_ID)
        .unwrap()
        .create_meeting()
        .unwrap();
    let bob_peer = MeetingPeer::new(BOB_ID).unwrap();
    let sealed_kp =
        seal_pake_payload(&pake, &slot, 2, 1, &bob_peer.key_package_bytes().unwrap()).unwrap();
    let (_, w_bob) = alice
        .add_member(&open_pake_payload(&pake, &slot, 2, 1, &sealed_kp).unwrap())
        .unwrap();
    let sealed_w = seal_pake_payload(&pake, &slot, 2, 2, &w_bob).unwrap();
    let mut bob = bob_peer
        .join_meeting(&open_pake_payload(&pake, &slot, 2, 2, &sealed_w).unwrap())
        .unwrap();

    assert_eq!(alice.security_code().unwrap(), bob.security_code().unwrap());
    let sas_e1 = alice.security_code().unwrap();
    let e1_pkt = alice.seal_media(7, 2, 0, 1, b"voice-e1").unwrap();
    assert_eq!(bob.open_media(&e1_pkt).unwrap().1, b"voice-e1");

    let carol_peer = MeetingPeer::new(CAROL_ID).unwrap();
    let (c_carol, w_carol) = alice
        .add_member(&carol_peer.key_package_bytes().unwrap())
        .unwrap();
    assert!(bob.process_commit(&c_carol).unwrap());
    let carol = carol_peer.join_meeting(&w_carol).unwrap();

    assert_eq!(
        alice.security_code().unwrap(),
        carol.security_code().unwrap()
    );
    assert_ne!(alice.security_code().unwrap(), sas_e1);
    assert_eq!(bob.open_media(&e1_pkt).unwrap().1, b"voice-e1");
    assert!(carol.open_media(&e1_pkt).is_err());

    let e2_bob = bob.seal_media(7, 2, 0, 2, b"voice-e2").unwrap();
    assert_eq!(carol.open_media(&e2_bob).unwrap().1, b"voice-e2");
    assert_eq!(bob.open_media(&e2_bob).unwrap().0.sender_id, BOB_ID);
    assert_eq!(alice.sender_id(), ALICE_ID);
    assert_eq!(bob.sender_id(), BOB_ID);
    let mut forged = e2_bob.clone();
    forged[4..6].copy_from_slice(&ALICE_ID.to_be_bytes());
    assert!(carol.open_media(&forged).is_err());

    let c_rm = alice.remove_member(bob.leaf_index()).unwrap();
    assert!(alice.open_media(&e2_bob).is_err());
    assert!(!bob.process_commit(&c_rm).unwrap());
    let e3_pkt = alice.seal_media(7, 2, 0, 3, b"after-bob").unwrap();
    assert!(bob.open_media(&e3_pkt).is_err());
}
