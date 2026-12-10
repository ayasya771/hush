#![no_main]

use core_net::ControlSignal;
use core_net::chunk::{Chunk, MAX_DATAGRAM_BYTES};
use core_net::cookie::CookieFrame;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(signal) = ControlSignal::decode(data) {
        let canonical = signal.encode();
        assert_eq!(ControlSignal::decode(&canonical).ok(), Some(signal));
    }
    if let Ok(frame) = CookieFrame::decode(data) {
        assert_eq!(frame.encode(), data);
    }
    if let Ok(chunk) = Chunk::decode(data) {
        assert!(data.len() <= MAX_DATAGRAM_BYTES);
        assert!(chunk.is_well_formed());
        assert_eq!(chunk.encode(), data);
    }
});
