use core_crypto::mlkem1024_p384::{CT_BYTES, EK_BYTES, ENCAPS_RANDOMNESS_BYTES, MlKem1024P384EncapsKey, SEED_BYTES, mlkem1024_p384_encaps_derand};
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


fn decode_hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn json_objects(src: &str) -> Vec<&str> {
    let bytes = src.as_bytes();
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escape = false;
    let mut start = None;
    for (i, &b) in bytes.iter().enumerate() {
        if in_str {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' => {
                if depth == 0 {
                    start = Some(i);
                }
                depth += 1;
            }
            b'}' => {
                depth -= 1;
                if depth == 0
                    && let Some(s) = start.take()
                {
                    out.push(&src[s..=i]);
                }
            }
            _ => {}
        }
    }
    out
}

fn json_field_after<'a>(obj: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let mut rest = obj;
    while let Some(pos) = rest.find(&needle) {
        let after = rest[pos + needle.len()..].trim_start();
        if let Some(val) = after.strip_prefix(':') {
            return Some(val.trim_start());
        }
        rest = &rest[pos + needle.len()..];
    }
    None
}

fn json_str(obj: &str, key: &str) -> String {
    let after = json_field_after(obj, key).expect("missing str key");
    let body = after.strip_prefix('"').expect("expected quote");
    let end = body.find('"').expect("unterminated string");
    body[..end].to_string()
}

fn json_u64(obj: &str, key: &str) -> Option<u64> {
    let after = json_field_after(obj, key)?;
    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse().ok()
    }
}

fn json_array<'a>(obj: &'a str, key: &str) -> &'a str {
    let after = json_field_after(obj, key).expect("missing array key");
    let bytes = after.as_bytes();
    assert_eq!(bytes[0], b'[');
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escape = false;
    for (i, &b) in bytes.iter().enumerate() {
        if in_str {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    return &after[..=i];
                }
            }
            _ => {}
        }
    }
    panic!("unterminated array");
}

#[test]
fn official_hpke_pq_kem_0x0051_vector_matches_go_testdata() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../core-crypto/tests/vectors/hpke-pq.json");
    let raw = std::fs::read_to_string(&path).expect("hpke-pq.json");
    let vec_obj = json_objects(&raw)
        .into_iter()
        .find(|obj| {
            json_u64(obj, "kem_id") == Some(0x0051)
                && json_u64(obj, "kdf_id") == Some(2)
                && json_u64(obj, "aead_id") == Some(2)
                && json_u64(obj, "mode") == Some(0)
        })
        .expect("KEM 0x0051 vector");

    let info = decode_hex(&json_str(vec_obj, "info"));
    let ikm_e = decode_hex(&json_str(vec_obj, "ikmE"));
    let ikm_r = decode_hex(&json_str(vec_obj, "ikmR"));
    let sk_rm = decode_hex(&json_str(vec_obj, "skRm"));
    let pk_rm = decode_hex(&json_str(vec_obj, "pkRm"));
    let enc = decode_hex(&json_str(vec_obj, "enc"));
    let shared_secret = decode_hex(&json_str(vec_obj, "shared_secret"));

    let s = suite();
    let (sk, pk) = s.kem_derive(&ikm_r).expect("kem_derive");
    assert_eq!(sk.as_ref(), sk_rm.as_slice());
    assert_eq!(pk.as_ref(), pk_rm.as_slice());

    let ek = MlKem1024P384EncapsKey::from_bytes(&pk_rm).expect("ek");
    let rand_arr: [u8; ENCAPS_RANDOMNESS_BYTES] = ikm_e.try_into().expect("ikmE len");
    let (ct, ss) = mlkem1024_p384_encaps_derand(&ek, &rand_arr).expect("encaps");
    assert_eq!(ct.as_bytes().as_slice(), enc.as_slice());
    assert_eq!(ss.as_bytes().as_slice(), shared_secret.as_slice());

    let decapped = HybridKem.decap(&enc, &sk, &pk).expect("decap");
    assert_eq!(decapped, shared_secret);

    let encryptions = json_objects(json_array(vec_obj, "encryptions"));
    assert_eq!(encryptions.len(), 10);
    let first_aad = decode_hex(&json_str(encryptions[0], "aad"));
    let first_ct = decode_hex(&json_str(encryptions[0], "ct"));
    let first_pt = decode_hex(&json_str(encryptions[0], "pt"));
    let one_shot = s
        .hpke_open(
            &HpkeCiphertext {
                kem_output: enc.clone(),
                ciphertext: first_ct,
            },
            &sk,
            &pk,
            &info,
            Some(&first_aad),
        )
        .expect("hpke_open");
    assert_eq!(one_shot.as_slice(), first_pt.as_slice());

    let mut ctx = s.hpke_setup_r(&enc, &sk, &pk, &info).expect("hpke_setup_r");
    for (seq, item) in encryptions.iter().enumerate() {
        let aad = decode_hex(&json_str(item, "aad"));
        let ct_bytes = decode_hex(&json_str(item, "ct"));
        let pt_bytes = decode_hex(&json_str(item, "pt"));
        let opened = ctx.open(Some(&aad), &ct_bytes).expect("ctx.open");
        assert_eq!(opened.as_slice(), pt_bytes.as_slice(), "encryption {seq}");
    }

    let exports = json_objects(json_array(vec_obj, "exports"));
    assert_eq!(exports.len(), 5);
    for (idx, item) in exports.iter().enumerate() {
        let ctx_bytes = decode_hex(&json_str(item, "exporter_context"));
        let len = json_u64(item, "L").expect("L") as usize;
        let expected = decode_hex(&json_str(item, "exported_value"));
        let exported = ctx.export(&ctx_bytes, len).expect("ctx.export");
        assert_eq!(exported.as_slice(), expected.as_slice(), "export {idx}");
    }
}