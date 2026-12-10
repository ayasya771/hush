use core_crypto::pq_mlkem1024::{
    MlKem1024Ciphertext, MlKem1024DecapsKey, MlKem1024EncapsKey, OsEntropy, mlkem1024_decaps,
    mlkem1024_encaps, mlkem1024_encaps_internal, mlkem1024_keygen, mlkem1024_keygen_internal,
};
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

#[derive(Debug, Clone)]
enum Json {
    Null,
    Bool(bool),
    Num(#[allow(dead_code)] i64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(b) => Some(*b),
            _ => None,
        }
    }

    fn as_arr(&self) -> Option<&[Json]> {
        match self {
            Json::Arr(a) => Some(a.as_slice()),
            _ => None,
        }
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn parse_val(&mut self) -> Json {
        match self.peek().expect("unexpected EOF in JSON") {
            b'{' => self.parse_obj(),
            b'[' => self.parse_arr(),
            b'"' => Json::Str(self.parse_str()),
            b't' => {
                assert_eq!(&self.bytes[self.pos..self.pos + 4], b"true");
                self.pos += 4;
                Json::Bool(true)
            }
            b'f' => {
                assert_eq!(&self.bytes[self.pos..self.pos + 5], b"false");
                self.pos += 5;
                Json::Bool(false)
            }
            b'n' => {
                assert_eq!(&self.bytes[self.pos..self.pos + 4], b"null");
                self.pos += 4;
                Json::Null
            }
            b'-' | b'0'..=b'9' => self.parse_num(),
            other => panic!("unexpected JSON byte {} at {}", other as char, self.pos),
        }
    }

    fn parse_str(&mut self) -> String {
        self.skip_ws();
        assert_eq!(self.bytes[self.pos], b'"');
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return out;
            }
            if b == b'\\' {
                let esc = self.bytes[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    _ => out.push(esc as char),
                }
            } else {
                out.push(b as char);
            }
        }
        panic!("unterminated JSON string");
    }

    fn parse_num(&mut self) -> Json {
        self.skip_ws();
        let start = self.pos;
        if self.bytes[self.pos] == b'-' {
            self.pos += 1;
        }
        while self.pos < self.bytes.len()
            && (self.bytes[self.pos].is_ascii_digit()
                || matches!(self.bytes[self.pos], b'.' | b'e' | b'E' | b'+' | b'-'))
        {
            self.pos += 1;
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).unwrap();
        Json::Num(s.parse::<i64>().unwrap_or(0))
    }

    fn parse_arr(&mut self) -> Json {
        self.skip_ws();
        assert_eq!(self.bytes[self.pos], b'[');
        self.pos += 1;
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Json::Arr(items);
        }
        loop {
            items.push(self.parse_val());
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Json::Arr(items);
                }
                other => panic!("expected ',' or ']' in array, got {other:?}"),
            }
        }
    }

    fn parse_obj(&mut self) -> Json {
        self.skip_ws();
        assert_eq!(self.bytes[self.pos], b'{');
        self.pos += 1;
        let mut fields = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Json::Obj(fields);
        }
        loop {
            let key = self.parse_str();
            assert_eq!(self.peek(), Some(b':'));
            self.pos += 1;
            let val = self.parse_val();
            fields.push((key, val));
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Json::Obj(fields);
                }
                other => panic!("expected ',' or '}}' in object, got {other:?}"),
            }
        }
    }
}

fn decode_hex(s: &str) -> Vec<u8> {
    let bytes = s.trim().as_bytes();
    assert_eq!(bytes.len() % 2, 0, "odd hex length");
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = (pair[0] as char).to_digit(16).expect("hex") as u8;
        let lo = (pair[1] as char).to_digit(16).expect("hex") as u8;
        out.push((hi << 4) | lo);
    }
    out
}

fn decode_hex_32(s: &str) -> [u8; 32] {
    decode_hex(s).try_into().expect("expected 32-byte hex")
}

fn vector_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("vectors")
        .join(name)
}

#[test]
fn nist_acvp_fips203_mlkem1024_keygen() {
    let path = vector_path("ML-KEM-keyGen-FIPS203.json");
    let raw = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("missing NIST ACVP vector file {}: {e}", path.display()));
    let root = Parser::new(&raw).parse_val();

    let mut passed = 0usize;
    for group in root.get("testGroups").unwrap().as_arr().unwrap() {
        if group.get("parameterSet").and_then(|v| v.as_str()) != Some("ML-KEM-1024") {
            continue;
        }
        for tc in group.get("tests").unwrap().as_arr().unwrap() {
            let d = decode_hex_32(tc.get("d").unwrap().as_str().unwrap());
            let z = decode_hex_32(tc.get("z").unwrap().as_str().unwrap());
            let expected_ek = decode_hex(tc.get("ek").unwrap().as_str().unwrap());
            let expected_dk = decode_hex(tc.get("dk").unwrap().as_str().unwrap());

            let (ek, dk) = mlkem1024_keygen_internal(&d, &z);
            assert_eq!(
                ek.as_bytes().as_slice(),
                expected_ek.as_slice(),
                "ek mismatch"
            );
            assert_eq!(
                dk.as_bytes().as_slice(),
                expected_dk.as_slice(),
                "dk mismatch"
            );
            passed += 1;
        }
    }

    assert!(passed > 0, "no ML-KEM-1024 KeyGen vectors executed");
    println!("[ACVP PASS] NIST FIPS 203 ML-KEM-1024 KeyGen: {passed}/{passed} exact byte matches");
}

#[test]
fn nist_acvp_fips203_mlkem1024_encap_decap_and_key_checks() {
    let path = vector_path("ML-KEM-encapDecap-FIPS203.json");
    let raw = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("missing NIST ACVP vector file {}: {e}", path.display()));
    let root = Parser::new(&raw).parse_val();

    let mut encaps_count = 0usize;
    let mut decaps_count = 0usize;
    let mut ek_check_count = 0usize;
    let mut dk_check_count = 0usize;

    for group in root.get("testGroups").unwrap().as_arr().unwrap() {
        if group.get("parameterSet").and_then(|v| v.as_str()) != Some("ML-KEM-1024") {
            continue;
        }
        let func = group.get("function").and_then(|v| v.as_str()).unwrap_or("");
        let group_dk = group.get("dk").and_then(|v| v.as_str());

        for tc in group.get("tests").unwrap().as_arr().unwrap() {
            match func {
                "encapsulation" => {
                    let ek_bytes = decode_hex(tc.get("ek").unwrap().as_str().unwrap());
                    let m = decode_hex_32(tc.get("m").unwrap().as_str().unwrap());
                    let expected_c = decode_hex(tc.get("c").unwrap().as_str().unwrap());
                    let expected_k = decode_hex(tc.get("k").unwrap().as_str().unwrap());

                    let ek = MlKem1024EncapsKey::from_bytes(&ek_bytes).expect("valid ACVP ek");
                    let (ct, ss) = mlkem1024_encaps_internal(&ek, &m);
                    assert_eq!(
                        ct.as_bytes().as_slice(),
                        expected_c.as_slice(),
                        "ct mismatch"
                    );
                    assert_eq!(
                        ss.as_bytes().as_slice(),
                        expected_k.as_slice(),
                        "k mismatch"
                    );
                    encaps_count += 1;
                }
                "decapsulation" => {
                    let dk =
                        if let Some(dk_hex) = tc.get("dk").and_then(|v| v.as_str()).or(group_dk) {
                            let dk_bytes = decode_hex(dk_hex);
                            MlKem1024DecapsKey::from_bytes(&dk_bytes).expect("valid ACVP dk")
                        } else {
                            let d = decode_hex_32(tc.get("d").unwrap().as_str().unwrap());
                            let z = decode_hex_32(tc.get("z").unwrap().as_str().unwrap());
                            mlkem1024_keygen_internal(&d, &z).1
                        };
                    let c_bytes = decode_hex(tc.get("c").unwrap().as_str().unwrap());
                    let expected_k = decode_hex(tc.get("k").unwrap().as_str().unwrap());

                    let ct = MlKem1024Ciphertext::from_bytes(&c_bytes).expect("valid ct len");
                    let ss = mlkem1024_decaps(&dk, &ct);
                    assert_eq!(
                        ss.as_bytes().as_slice(),
                        expected_k.as_slice(),
                        "decaps/implicit-reject k mismatch"
                    );
                    decaps_count += 1;
                }
                "encapsulationKeyCheck" => {
                    let ek_bytes = decode_hex(tc.get("ek").unwrap().as_str().unwrap());
                    let expected_ok = tc.get("testPassed").unwrap().as_bool().unwrap();
                    let actual_ok = MlKem1024EncapsKey::from_bytes(&ek_bytes).is_ok();
                    assert_eq!(
                        actual_ok, expected_ok,
                        "encapsulationKeyCheck verdict mismatch"
                    );
                    ek_check_count += 1;
                }
                "decapsulationKeyCheck" => {
                    let dk_bytes = decode_hex(tc.get("dk").unwrap().as_str().unwrap());
                    let expected_ok = tc.get("testPassed").unwrap().as_bool().unwrap();
                    let actual_ok = MlKem1024DecapsKey::from_bytes(&dk_bytes).is_ok();
                    assert_eq!(
                        actual_ok, expected_ok,
                        "decapsulationKeyCheck verdict mismatch"
                    );
                    dk_check_count += 1;
                }
                _ => {}
            }
        }
    }

    assert!(encaps_count > 0 && decaps_count > 0);
    println!(
        "[ACVP PASS] NIST FIPS 203 ML-KEM-1024: encaps={encaps_count}, decaps={decaps_count}, ekCheck={ek_check_count}, dkCheck={dk_check_count}"
    );
}

#[test]
fn phase1_latency_benchmark_gate() {
    let mut rng = OsEntropy;
    let iters = 300usize;

    let t0 = Instant::now();
    let mut last_pair = mlkem1024_keygen(&mut rng).unwrap();
    for _ in 1..iters {
        last_pair = mlkem1024_keygen(&mut rng).unwrap();
    }
    let keygen_us = t0.elapsed().as_secs_f64() * 1e6 / (iters as f64);

    let (ek, dk) = last_pair;
    let t1 = Instant::now();
    let mut last_enc = mlkem1024_encaps(&ek, &mut rng).unwrap();
    for _ in 1..iters {
        last_enc = mlkem1024_encaps(&ek, &mut rng).unwrap();
    }
    let encaps_us = t1.elapsed().as_secs_f64() * 1e6 / (iters as f64);

    let (ct, ss_ref) = last_enc;
    let t2 = Instant::now();
    let mut last_ss = mlkem1024_decaps(&dk, &ct);
    for _ in 1..iters {
        last_ss = mlkem1024_decaps(&dk, &ct);
    }
    let decaps_us = t2.elapsed().as_secs_f64() * 1e6 / (iters as f64);

    assert!(ss_ref.constant_time_eq(&last_ss));
    println!(
        "[PHASE 1 BENCH] ML-KEM-1024 mean over {iters} runs: KeyGen={keygen_us:.1} us | Encaps={encaps_us:.1} us | Decaps={decaps_us:.1} us"
    );

    if !cfg!(debug_assertions) {
        assert!(
            keygen_us < 1000.0,
            "KeyGen exceeded 1ms gate: {keygen_us:.1} us"
        );
        assert!(
            encaps_us < 1000.0,
            "Encaps exceeded 1ms gate: {encaps_us:.1} us"
        );
        assert!(
            decaps_us < 1000.0,
            "Decaps exceeded 1ms gate: {decaps_us:.1} us"
        );
    }
}
