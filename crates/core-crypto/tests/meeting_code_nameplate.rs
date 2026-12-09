use core_crypto::{
    PIN_ALPHABET, PIN_LEN, PIN_NAMEPLATE_LEN, PinCode, SessionKey, compute_slot_id,
    derive_mutual_pin,
};
use sha2::{Digest, Sha384};
use std::collections::HashSet;

fn code(bytes: &[u8]) -> PinCode {
    PinCode::parse(std::str::from_utf8(bytes).expect("ascii")).expect("a valid code")
}

fn code_bytes(pin: &PinCode) -> [u8; PIN_LEN] {
    pin.as_str().as_bytes().try_into().expect("six characters")
}

fn old_slot_id(code: &[u8]) -> [u8; 8] {
    let digest = Sha384::new()
        .chain_update(b"p2pcall-slot-routing-p384")
        .chain_update(code)
        .finalize();
    let mut slot = [0u8; 8];
    slot.copy_from_slice(&digest[..8]);
    slot
}

#[test]
fn the_slot_id_depends_only_on_the_first_two_characters() {
    for _ in 0..50 {
        let pin = PinCode::generate().expect("rng");
        let real = code_bytes(&pin);
        let slot = compute_slot_id(&pin);
        for position in 0..PIN_LEN {
            for &symbol in PIN_ALPHABET.iter().filter(|&&s| s != real[position]) {
                let mut changed = real;
                changed[position] = symbol;
                let moved = compute_slot_id(&code(&changed)) != slot;
                assert_eq!(
                    moved,
                    position < PIN_NAMEPLATE_LEN,
                    "position {position} of {}",
                    pin.as_str()
                );
            }
        }
    }
}

#[test]
fn every_nameplate_has_its_own_slot() {
    let mut seen = HashSet::new();
    for &first in PIN_ALPHABET.iter() {
        for &second in PIN_ALPHABET.iter() {
            let slot = compute_slot_id(&code(&[first, second, b'A', b'A', b'A', b'A']));
            assert!(seen.insert(slot), "{}{}", first as char, second as char);
        }
    }
    assert_eq!(seen.len(), PIN_ALPHABET.len() * PIN_ALPHABET.len());
}

#[test]
fn a_slot_id_no_longer_gives_the_code_away() {
    let pin = PinCode::generate().expect("rng");
    let real = code_bytes(&pin);
    let old_on_the_wire = old_slot_id(&real);
    let new_on_the_wire = compute_slot_id(&pin);
    let mut old_matches = Vec::new();
    let mut new_matches = 0usize;
    for &third_last in PIN_ALPHABET.iter() {
        for &last in PIN_ALPHABET.iter() {
            let mut guess = real;
            guess[PIN_LEN - 2] = third_last;
            guess[PIN_LEN - 1] = last;
            if old_slot_id(&guess) == old_on_the_wire {
                old_matches.push(guess);
            }
            if compute_slot_id(&code(&guess)) == new_on_the_wire {
                new_matches += 1;
            }
        }
    }
    assert_eq!(old_matches, vec![real]);
    assert_eq!(new_matches, PIN_ALPHABET.len() * PIN_ALPHABET.len());
}

#[test]
fn mutual_codes_route_by_their_first_two_characters() {
    let key = SessionKey::from_bytes([0x42; 32]);
    let mut nameplates = HashSet::new();
    for epoch in 0..200u64 {
        let mutual = derive_mutual_pin(&key, epoch).expect("derive");
        let bytes = code_bytes(&mutual);
        let same_plate = code(&[bytes[0], bytes[1], b'z', b'z', b'z', b'z']);
        assert_eq!(compute_slot_id(&mutual), compute_slot_id(&same_plate));
        nameplates.insert([bytes[0], bytes[1]]);
    }
    assert!(nameplates.len() > 150, "{} nameplates", nameplates.len());
}
