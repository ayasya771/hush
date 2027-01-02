#![no_main]

use core_net::chunk::{Chunk, MAX_DATAGRAM_BYTES};
use core_net::cookie::CookieFrame;
use core_net::far::{Invitation, is_knock};
use core_net::hushv3::decode_v3_probe;
use core_net::qr::QrMatrix;
use core_net::relay_link::relay_open;
use core_net::{ControlSignal, parse_relay_uri, peek_frame_version};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(signal) = ControlSignal::decode(data) {
        let canonical = signal.encode();
        assert_eq!(ControlSignal::decode(&canonical).ok(), Some(signal));
    }
    let _ = peek_frame_version(data);
    let _ = decode_v3_probe(data);
    if let Ok(frame) = CookieFrame::decode(data) {
        assert_eq!(frame.encode(), data);
    }
    if let Ok(chunk) = Chunk::decode(data) {
        assert!(data.len() <= MAX_DATAGRAM_BYTES);
        assert!(chunk.is_well_formed());
        assert_eq!(chunk.encode(), data);
    }
    let _ = relay_open(&[0x5a; 32], data);
    let _ = Invitation::unpack(data);
    let _ = is_knock(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = Invitation::read(text);
        let _ = parse_relay_uri(text);
    }
    if data.len() <= 271 {
        let _ = QrMatrix::encode(data);
    }
});
