use core_crypto::oquake::{
    DST_CPACEOQUAKE_X25519_1024, DST_OQUAKE_1024, KEMELEON_Q, MLBUA_CT_LEN, MLBUA_PK_LEN,
    OQUAKE_INIT_LEN, OQUAKE_NR, OQUAKE_RESP_LEN, combine_cpace_oquake_key, encode_public_context,
    kemeleon_decode_ek, kemeleon_encode_ek_with_m, ml_bua_skem_decaps, ml_bua_skem_encaps_derand,
    ml_bua_skem_keygen, ml_bua_skem_keygen_derand, oquake_finish, oquake_init, oquake_init_derand,
    oquake_respond, oquake_respond_derand,
};
use core_crypto::pq_mlkem1024::OsEntropy;

fn draft_text() -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/ietf-drafts/draft-vos-cfrg-pqpake-04.txt"),
    )
    .unwrap()
}

fn section<'a>(doc: &'a str, start: &str, end: &str) -> &'a str {
    doc.rsplit_once(start).unwrap().1.split_once(end).unwrap().0
}

fn field_lines<'a>(sec: &'a str, label: &str) -> Vec<&'a str> {
    let needle = format!("{label}:");
    let mut collecting = false;
    let mut out = Vec::new();
    for line in sec.lines() {
        let t = line.trim();
        if !collecting {
            if let Some(rest) = t.strip_prefix(&needle) {
                collecting = true;
                let r = rest.trim();
                if !r.is_empty() {
                    out.push(r);
                }
            }
            continue;
        }
        if t.is_empty()
            || t.starts_with('\x0c')
            || t.starts_with("Vos,")
            || t.starts_with("Internet-Draft")
            || t.contains("[Page ")
        {
            continue;
        }
        if t.starts_with('#') || t.contains(':') {
            break;
        }
        out.push(t);
    }
    out
}

fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex_field(sec: &str, label: &str) -> Vec<u8> {
    let joined: String = field_lines(sec, label).into_iter().collect();
    unhex(&joined)
}

fn parse_dec_u192(s: &str) -> [u64; 3] {
    let mut limbs = [0u64; 3];
    for b in s.bytes() {
        let mut carry = u128::from(b - b'0');
        for limb in &mut limbs {
            let v = u128::from(*limb) * 10 + carry;
            *limb = v as u64;
            carry = v >> 64;
        }
        assert_eq!(carry, 0);
    }
    limbs
}

fn m_field(sec: &str) -> [[u64; 3]; 4] {
    let lines = field_lines(sec, "kemeleon_m");
    assert_eq!(lines.len(), 4);
    [
        parse_dec_u192(lines[0]),
        parse_dec_u192(lines[1]),
        parse_dec_u192(lines[2]),
        parse_dec_u192(lines[3]),
    ]
}

#[test]
fn kemeleon_q_and_binary_kem_invariants_hold() {
    let mut lo = [0u64; 49];
    lo[0..3].copy_from_slice(&KEMELEON_Q);
    let mut hi = [0u64; 49];
    let (h0, c0) = KEMELEON_Q[0].overflowing_add(1);
    let (h1, c1) = KEMELEON_Q[1].overflowing_add(u64::from(c0));
    let (h2, _) = KEMELEON_Q[2].overflowing_add(u64::from(c1));
    hi[0] = h0;
    hi[1] = h1;
    hi[2] = h2;
    for limbs in [&mut lo, &mut hi] {
        for _ in 0..256 {
            let mut carry = 0u128;
            for limb in limbs.iter_mut() {
                let v = u128::from(*limb) * 3329 + carry;
                *limb = v as u64;
                carry = v >> 64;
            }
        }
    }
    assert!(lo[48] < (1u64 << 56));
    assert!(hi[48] >= (1u64 << 56));

    let mut rng = OsEntropy;
    let (dk, upk) = ml_bua_skem_keygen(&mut rng).unwrap();
    let (k1, ct) = ml_bua_skem_encaps_derand(&upk, &[0x77; 32]);
    let k2 = ml_bua_skem_decaps(&ct, &dk);
    assert!(k1.constant_time_eq(&k2));

    let raw_ek = kemeleon_decode_ek(&upk);
    let re = kemeleon_encode_ek_with_m(&raw_ek, &[[0; 3]; 4]);
    assert_eq!(kemeleon_decode_ek(&re), raw_ek);

    let all_ff = [0xffu8; MLBUA_PK_LEN];
    let (_, ct_ff) = ml_bua_skem_encaps_derand(&all_ff, &[0x11; 32]);
    assert_eq!(ct_ff.len(), MLBUA_CT_LEN);
}

#[test]
fn official_appendix_e1_2_ml_bua_skem_1024_vector() {
    let doc = draft_text();
    let sec = section(&doc, "E.1.2.  ML-BUA-sKEM-1024", "E.2.  OQUAKE");
    let seed: [u8; 64] = hex_field(sec, "keygen_seed").try_into().unwrap();
    let m_vals = m_field(sec);
    let encaps_m: [u8; 32] = hex_field(sec, "encaps_m").try_into().unwrap();

    let (dk, upk) = ml_bua_skem_keygen_derand(
        seed[..32].try_into().unwrap(),
        seed[32..].try_into().unwrap(),
        &m_vals,
    );
    assert_eq!(upk.as_slice(), hex_field(sec, "upk").as_slice());

    let (k, ct) = ml_bua_skem_encaps_derand(&upk, &encaps_m);
    assert_eq!(ct.as_slice(), hex_field(sec, "ct").as_slice());
    assert_eq!(k.as_bytes().as_slice(), hex_field(sec, "k").as_slice());
    assert!(ml_bua_skem_decaps(&ct, &dk).constant_time_eq(&k));
}

#[test]
fn official_appendix_e2_oquake_1024_vector() {
    let doc = draft_text();
    let sec = section(&doc, "E.2.  OQUAKE", "E.3.  OQUAKE+");

    let prs = hex_field(sec, "PRS");
    let sid = hex_field(sec, "sid");
    let u = hex_field(sec, "U");
    let s_id = hex_field(sec, "S");
    let pub_ctx = encode_public_context(&sid, &u, &s_id);
    assert_eq!(pub_ctx, hex_field(sec, "public_context"));
    let sec_ctx = hex_field(sec, "secret_context");

    let seed: [u8; 64] = hex_field(sec, "keygen_seed").try_into().unwrap();
    let m_vals = m_field(sec);
    let r: [u8; OQUAKE_NR] = hex_field(sec, "oquake_r").try_into().unwrap();
    let encaps_m: [u8; 32] = hex_field(sec, "encaps_m").try_into().unwrap();

    let (state, init_msg) = oquake_init_derand(
        &DST_OQUAKE_1024,
        &prs,
        &pub_ctx,
        &sec_ctx,
        &seed,
        &m_vals,
        &r,
    )
    .unwrap();
    assert_eq!(init_msg.len(), OQUAKE_INIT_LEN);
    assert_eq!(init_msg.as_slice(), hex_field(sec, "init_msg").as_slice());

    let (resp_msg, resp_key, resp_th) = oquake_respond_derand(
        &DST_OQUAKE_1024,
        &prs,
        &pub_ctx,
        &sec_ctx,
        &init_msg,
        &encaps_m,
    )
    .unwrap();
    assert_eq!(resp_msg.len(), OQUAKE_RESP_LEN);
    assert_eq!(resp_msg.as_slice(), hex_field(sec, "resp_msg").as_slice());
    assert_eq!(
        resp_key.as_bytes().as_slice(),
        hex_field(sec, "key").as_slice()
    );
    assert_eq!(resp_th.as_slice(), hex_field(sec, "th").as_slice());

    let mut rng = OsEntropy;
    let (init_key, init_th) = oquake_finish(&state, &resp_msg, &mut rng).unwrap();
    assert!(init_key.constant_time_eq(&resp_key));
    assert_eq!(init_th, resp_th);

    let mut bad_resp = resp_msg;
    bad_resp[OQUAKE_RESP_LEN - 1] ^= 0x01;
    let (bad_key, _) = oquake_finish(&state, &bad_resp, &mut rng).unwrap();
    assert!(!bad_key.constant_time_eq(&resp_key));

    let (live_state, live_init) =
        oquake_init(&DST_OQUAKE_1024, b"Ab3!kZ", b"ctx", b"", &mut rng).unwrap();
    let (live_resp, k_r, th_r) = oquake_respond(
        &DST_OQUAKE_1024,
        b"Ab3!kZ",
        b"ctx",
        b"",
        &live_init,
        &mut rng,
    )
    .unwrap();
    let (k_i, th_i) = oquake_finish(&live_state, &live_resp, &mut rng).unwrap();
    assert!(k_i.constant_time_eq(&k_r));
    assert_eq!(th_i, th_r);

    let (wrong_resp, k_w, _) = oquake_respond(
        &DST_OQUAKE_1024,
        b"Ab3!kY",
        b"ctx",
        b"",
        &live_init,
        &mut rng,
    )
    .unwrap();
    let (k_i_w, _) = oquake_finish(&live_state, &wrong_resp, &mut rng).unwrap();
    assert!(!k_i_w.constant_time_eq(&k_w));
}

#[test]
fn official_appendix_e4_cpaceoquake_stage2_and_combiner_vector() {
    let doc = draft_text();
    let sec = section(&doc, "E.4.  CPaceOQUAKE", "E.5.  CPaceOQUAKE+");

    let prs = hex_field(sec, "PRS");
    let cpace_isk = hex_field(sec, "cpace_ISK");
    let cpace_th = hex_field(sec, "cpace_th");
    let seed: [u8; 64] = hex_field(sec, "keygen_seed").try_into().unwrap();
    let m_vals = m_field(sec);
    let r: [u8; OQUAKE_NR] = hex_field(sec, "oquake_r").try_into().unwrap();
    let encaps_m: [u8; 32] = hex_field(sec, "encaps_m").try_into().unwrap();

    let (state, oq_init) = oquake_init_derand(
        &DST_CPACEOQUAKE_X25519_1024,
        &prs,
        &cpace_th,
        &cpace_isk,
        &seed,
        &m_vals,
        &r,
    )
    .unwrap();
    let msg2 = hex_field(sec, "msg2");
    assert_eq!(oq_init.as_slice(), &msg2[34..]);

    let (msg3, oq_key, oq_th) = oquake_respond_derand(
        &DST_CPACEOQUAKE_X25519_1024,
        &prs,
        &cpace_th,
        &cpace_isk,
        &oq_init,
        &encaps_m,
    )
    .unwrap();
    assert_eq!(msg3.as_slice(), hex_field(sec, "msg3").as_slice());
    assert_eq!(
        oq_key.as_bytes().as_slice(),
        hex_field(sec, "oquake_key").as_slice()
    );
    assert_eq!(oq_th.as_slice(), hex_field(sec, "th").as_slice());

    let mut rng = OsEntropy;
    let (srv_oq_key, srv_th) = oquake_finish(&state, &msg3, &mut rng).unwrap();
    assert!(srv_oq_key.constant_time_eq(&oq_key));
    assert_eq!(srv_th, oq_th);

    let client_key =
        combine_cpace_oquake_key(&DST_CPACEOQUAKE_X25519_1024, &cpace_isk, &oq_key, &oq_th)
            .unwrap();
    let server_key = combine_cpace_oquake_key(
        &DST_CPACEOQUAKE_X25519_1024,
        &cpace_isk,
        &srv_oq_key,
        &srv_th,
    )
    .unwrap();
    assert!(client_key.constant_time_eq(&server_key));
    assert_eq!(
        client_key.as_bytes().as_slice(),
        hex_field(sec, "key").as_slice()
    );
}
