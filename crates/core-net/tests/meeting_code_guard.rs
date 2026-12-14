use core_crypto::cpace_oquake::{
    cpace_oquake_answer, cpace_oquake_confirm, cpace_oquake_offer, cpace_oquake_seal,
};
use core_crypto::oquake::DST_CPACEOQUAKE_P384_1024;
use core_crypto::pq_mlkem1024::OsEntropy;
use core_crypto::{
    MAX_AUTH_ATTEMPTS, ORG_REJOIN_SECRET_LEN, PinCode, SessionKey, compute_slot_id,
    derive_second_pin,
};
use core_net::chunk::CHUNK_FRAME_TYPE;
use core_net::cookie::{COOKIE_CHALLENGE_TYPE, COOKIE_REQUEST_TYPE};
use core_net::{
    CONTROL_MAGIC, ControlSignal, MAX_UNSCHEDULED_CODE_CHANGES, MeetingSession, WrongCode,
};
use std::time::{Duration, Instant};

const CODE: &str = "Ab3$kP";
const ROOM: u32 = 0x0101;

fn waiting_host(now: Instant) -> MeetingSession {
    MeetingSession::new_waiting_with_pin(ROOM, 1, PinCode::parse(CODE).expect("code"), now)
}

fn in_meeting(now: Instant) -> MeetingSession {
    let mut host = waiting_host(now);
    host.open_live_session(SessionKey::from_bytes([9; 32]), now)
        .expect("activate");
    host
}

fn wrong_tries(session: &mut MeetingSession, slot: [u8; 8], tries: u8) -> Vec<WrongCode> {
    (0..tries)
        .map(|_| session.record_wrong_code(slot))
        .collect()
}

#[test]
fn slot_taken_is_a_13_byte_control_frame() {
    let taken = ControlSignal::SlotTaken { slot_id: [7; 8] };
    let wire = taken.encode();
    assert_eq!(wire.len(), 13);
    assert_eq!(wire[..4], CONTROL_MAGIC);
    assert_eq!(wire[4], 15);
    assert!(![CHUNK_FRAME_TYPE, COOKIE_REQUEST_TYPE, COOKIE_CHALLENGE_TYPE].contains(&wire[4]));
    assert_eq!(ControlSignal::decode(&wire).expect("decodes"), taken);
    assert!(ControlSignal::decode(&wire[..12]).is_err());
}

#[test]
fn three_wrong_codes_give_the_host_a_new_code_with_a_new_nameplate() {
    let now = Instant::now();
    let mut host = waiting_host(now);
    let first = host.initial_slot_id().expect("a code");
    assert_eq!(host.code_slot_to_register(), Some(first));

    let early = wrong_tries(&mut host, first, MAX_AUTH_ATTEMPTS - 1);
    assert!(early.iter().all(|&w| w == WrongCode::Counted));
    assert!(host.answers_code_slot(&first));
    assert_eq!(host.record_wrong_code(first), WrongCode::ReplaceCode);
    assert!(!host.answers_code_slot(&first));
    assert_eq!(host.code_slot_to_register(), None);

    assert_eq!(host.replace_initial_code().expect("rng"), Some(first));
    let second = host.initial_slot_id().expect("a new code");
    assert_ne!(second, first);
    assert_ne!(host.initial_pin(), Some(CODE));
    assert!(host.answers_code_slot(&second));
    assert_eq!(host.code_slot_to_register(), Some(second));
    assert_eq!(host.record_wrong_code(second), WrongCode::Counted);
}

#[test]
fn other_slots_are_not_counted() {
    let now = Instant::now();
    let mut host = waiting_host(now);
    let org = [0x0e; 8];
    host.set_organizer_rejoin(org, [1; 48]);
    for _ in 0..10 {
        assert_eq!(host.record_wrong_code(org), WrongCode::NotACode);
        assert_eq!(host.record_wrong_code([0x55; 8]), WrongCode::NotACode);
    }
    assert!(host.answers_code_slot(&org));
    assert_eq!(host.code_slot_to_register(), host.initial_slot_id());
}

#[test]
fn after_eight_unplanned_changes_the_hosts_code_stays_retired() {
    let now = Instant::now();
    let mut host = waiting_host(now);
    let mut wrong = 0usize;
    for _ in 0..MAX_UNSCHEDULED_CODE_CHANGES {
        let slot = host.initial_slot_id().expect("a code");
        let outcome = wrong_tries(&mut host, slot, MAX_AUTH_ATTEMPTS);
        wrong += outcome.len();
        assert_eq!(outcome.last(), Some(&WrongCode::ReplaceCode));
        assert_eq!(host.replace_initial_code().expect("rng"), Some(slot));
    }
    let last = host.initial_slot_id().expect("a code");
    let outcome = wrong_tries(&mut host, last, MAX_AUTH_ATTEMPTS);
    wrong += outcome.len();
    assert_eq!(outcome.last(), Some(&WrongCode::Retired));
    assert_eq!(host.replace_initial_code().expect("nothing to draw"), None);
    assert!(!host.answers_code_slot(&last));
    assert_eq!(host.code_slot_to_register(), None);
    assert_eq!(wrong, 27);
}

#[test]
fn taken_slots_count_toward_the_same_limit() {
    let now = Instant::now();
    let mut host = waiting_host(now);
    for _ in 0..MAX_UNSCHEDULED_CODE_CHANGES {
        assert!(host.replace_initial_code().expect("rng").is_some());
    }
    let stuck = host.initial_slot_id().expect("a code");
    assert_eq!(host.replace_initial_code().expect("nothing to draw"), None);
    assert!(!host.answers_code_slot(&stuck));
    assert_eq!(host.code_slot_to_register(), None);
}

#[test]
fn a_mutual_code_stops_answering_after_three_wrong_tries_until_it_changes() {
    let now = Instant::now();
    let mut host = in_meeting(now);
    let mutual = host.second_slot_id().expect("a mutual code");
    assert_eq!(host.code_slot_to_register(), Some(mutual));

    let outcome = wrong_tries(&mut host, mutual, MAX_AUTH_ATTEMPTS);
    assert_eq!(
        outcome,
        vec![WrongCode::Counted, WrongCode::Counted, WrongCode::Retired]
    );
    assert!(!host.answers_code_slot(&mutual));
    assert_eq!(host.code_slot_to_register(), None);

    let rotated = host
        .tick(now + Duration::from_secs(600), true)
        .expect("rotate");
    assert_eq!(rotated, Some(mutual));
    let next = host.second_slot_id().expect("the next code");
    assert!(host.answers_code_slot(&next));
    assert_eq!(host.code_slot_to_register(), Some(next));
}

#[test]
fn a_participant_that_syncs_a_new_epoch_answers_again() {
    let now = Instant::now();
    let host = in_meeting(now);
    let mut peer = MeetingSession::new_waiting(0, 2, now).expect("rng");
    peer.join_live_session(ROOM, SessionKey::from_bytes([9; 32]), 0, 2, now)
        .expect("join");
    assert_eq!(peer.second_slot_id(), host.second_slot_id());
    assert_eq!(peer.initial_slot_id(), None);

    let mutual = peer.second_slot_id().expect("a mutual code");
    wrong_tries(&mut peer, mutual, MAX_AUTH_ATTEMPTS);
    assert!(!peer.answers_code_slot(&mutual));
    assert_eq!(peer.sync_epoch(1, now).expect("sync"), Some(mutual));
    let next = peer.second_slot_id().expect("the next code");
    assert!(peer.answers_code_slot(&next));
}

#[test]
fn wrong_tries_do_not_follow_a_new_code_onto_the_same_nameplate() {
    let key = SessionKey::from_bytes([0x24; 32]);
    let slot_at = |epoch: u64| compute_slot_id(&derive_second_pin(&key, epoch).expect("derive"));
    let epoch = (0..200_000u64)
        .find(|&e| slot_at(e) == slot_at(e + 1))
        .expect("two neighbouring epochs that share a nameplate");

    let now = Instant::now();
    let mut peer = MeetingSession::new_waiting(0, 2, now).expect("rng");
    peer.join_live_session(ROOM, key.clone(), epoch, 2, now)
        .expect("join");
    let shared = peer.second_slot_id().expect("a mutual code");
    wrong_tries(&mut peer, shared, MAX_AUTH_ATTEMPTS);
    assert!(!peer.answers_code_slot(&shared));

    assert_eq!(peer.sync_epoch(epoch + 1, now).expect("sync"), Some(shared));
    assert_eq!(peer.second_slot_id(), Some(shared));
    assert!(peer.answers_code_slot(&shared));
    assert_eq!(peer.record_wrong_code(shared), WrongCode::Counted);
}

#[test]
fn a_taken_mutual_code_moves_to_the_next_epoch_at_most_eight_times() {
    let now = Instant::now();
    let mut host = in_meeting(now);
    for round in 0..MAX_UNSCHEDULED_CODE_CHANGES {
        let before = host.second_slot_id();
        assert_eq!(host.replace_second_code(now).expect("derive"), before);
        assert_eq!(host.epoch(), u64::from(round) + 1);
    }
    let stuck = host.second_slot_id();
    assert_eq!(host.replace_second_code(now).expect("derive"), None);
    assert_eq!(host.second_slot_id(), stuck);
    assert_eq!(host.epoch(), u64::from(MAX_UNSCHEDULED_CODE_CHANGES));
}

#[test]
fn only_the_current_codes_take_attempts() {
    let now = Instant::now();
    let mut host = waiting_host(now);
    let first = host.initial_slot_id().expect("a code");
    let org_slot = [0x5A; 8];
    host.set_organizer_rejoin(org_slot, [3; ORG_REJOIN_SECRET_LEN]);
    assert!(host.accepts_code_attempt(&first));
    assert!(host.accepts_code_attempt(&org_slot));
    assert!(!host.accepts_code_attempt(&[0xEE; 8]));

    wrong_tries(&mut host, first, MAX_AUTH_ATTEMPTS - 1);
    assert!(host.accepts_code_attempt(&first));
    assert_eq!(host.record_wrong_code(first), WrongCode::ReplaceCode);
    assert!(!host.accepts_code_attempt(&first));
    host.replace_initial_code().expect("rng");
    let second = host.initial_slot_id().expect("a new code");
    assert!(!host.accepts_code_attempt(&first));
    assert!(host.accepts_code_attempt(&second));

    let mut met = in_meeting(now);
    let epoch0 = met.second_slot_id().expect("a mutual code");
    assert!(!met.accepts_code_attempt(&first));
    wrong_tries(&mut met, epoch0, MAX_AUTH_ATTEMPTS);
    assert!(!met.accepts_code_attempt(&epoch0));
    met.rotate_second_pin(now).expect("rotate");
    let epoch1 = met.second_slot_id().expect("a new mutual code");
    assert!(met.accepts_code_attempt(&epoch1));
    assert_eq!(
        met.accepts_code_attempt(&epoch0),
        epoch0 == epoch1,
        "an old mutual code takes attempts only if the new one shares its nameplate"
    );
}

fn wrong_guess() -> PinCode {
    loop {
        let guess = PinCode::generate().expect("rng");
        if guess.as_str() != CODE {
            return guess;
        }
    }
}

fn parallel_guesses(check_before_verify: bool) -> (usize, bool) {
    let now = Instant::now();
    let code = PinCode::parse(CODE).expect("code");
    let mut host = waiting_host(now);
    let slot = host.initial_slot_id().expect("a code");
    let mut in_flight = Vec::new();
    let context = core_group::v3::bind_public_context(core_net::PROTOCOL_VERSION, &slot, 2, 1);
    let mut rng = OsEntropy;
    for index in 0..12 {
        let guess = if index == 7 {
            PinCode::parse(CODE).expect("code")
        } else {
            wrong_guess()
        };
        assert!(host.accepts_code_attempt(&slot));
        let (offer, offer_msg) =
            cpace_oquake_offer(guess.as_str().as_bytes(), &context, b"", &mut rng).expect("offer");
        let (answer, answer_msg) = cpace_oquake_answer(
            &DST_CPACEOQUAKE_P384_1024,
            code.as_str().as_bytes(),
            &context,
            b"",
            &offer_msg,
            &mut rng,
        )
        .expect("answer");
        let (guest_key, seal_msg, _) = cpace_oquake_seal(
            &DST_CPACEOQUAKE_P384_1024,
            guess.as_str().as_bytes(),
            &context,
            &offer,
            &answer_msg,
            &mut rng,
        )
        .expect("seal");
        let (host_key, _) =
            cpace_oquake_confirm(&DST_CPACEOQUAKE_P384_1024, &answer, &seal_msg, &mut rng)
                .expect("confirm");
        in_flight.push((guest_key, host_key));
    }

    let mut verified = 0;
    for (guest_key, host_key) in in_flight {
        if check_before_verify && !host.accepts_code_attempt(&slot) {
            continue;
        }
        verified += 1;
        if guest_key.constant_time_eq(&host_key) {
            return (verified, true);
        }
        if host.record_wrong_code(slot) == WrongCode::ReplaceCode {
            host.replace_initial_code().expect("rng");
        }
    }
    assert_ne!(host.initial_slot_id(), Some(slot));
    (verified, false)
}

#[test]
fn handshakes_opened_in_parallel_still_get_only_three_tries() {
    let (verified, admitted) = parallel_guesses(true);
    assert_eq!(verified, usize::from(MAX_AUTH_ATTEMPTS));
    assert!(!admitted);

    let (verified, admitted) = parallel_guesses(false);
    assert_eq!(verified, 8);
    assert!(
        admitted,
        "without the check the eighth parallel guess reaches the replaced code"
    );
}
