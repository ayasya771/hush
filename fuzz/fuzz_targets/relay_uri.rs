#![no_main]

use core_net::qr::QrMatrix;
use core_net::relay_uri::parse_relay_uri;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() > 2048 {
        return;
    }
    if let Ok(raw) = std::str::from_utf8(data)
        && let Ok(cfg) = parse_relay_uri(raw)
    {
        let canonical = cfg.to_uri();
        let reparsed = parse_relay_uri(&canonical).expect("canonical URI must reparse");
        assert_eq!(reparsed.addr, cfg.addr);
        assert_eq!(reparsed.privacy, cfg.privacy);
        assert_eq!(reparsed.cbr_shaping, cfg.cbr_shaping);
        let _ = QrMatrix::encode(canonical.as_bytes());
    }
});