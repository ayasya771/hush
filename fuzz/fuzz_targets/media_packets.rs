#![no_main]

use core_crypto::{EpochMediaCipher, MEDIA_V3_HEADER_LEN, MICRO_SFU_HEADER_LEN, MediaV3Header, MicroSfuHeader, SessionKey};
use core_net::{ReceiverTelemetry, RxLinkMonitor, unpad_from_bucket};
use libfuzzer_sys::fuzz_target;
use std::time::{Duration, Instant};

fuzz_target!(|data: &[u8]| {
    if let Ok(header) = MediaV3Header::from_bytes(data) {
        assert_eq!(header.to_bytes()[..], data[..MEDIA_V3_HEADER_LEN]);
    }
    if let Ok(header) = MicroSfuHeader::from_bytes(data) {
        assert_eq!(header.to_bytes()[..], data[..MICRO_SFU_HEADER_LEN]);
    }
    let _ = unpad_from_bucket(data);
    let cipher = EpochMediaCipher::new(7, 1, [(1, SessionKey::from_bytes([0x33; 32]))]);
    let _ = cipher.open(data);
    let _ = cipher.open_for_room(42, data);
    if let Ok(report) = ReceiverTelemetry::decode(data) {
        assert_eq!(report.encode()[..14], data[..14]);
    }
    let start = Instant::now();
    let mut now = start;
    let mut monitor = RxLinkMonitor::new(start);
    for record in data.chunks_exact(9) {
        let sender_id = u16::from_be_bytes([record[0], record[1]]);
        let media_kind = record[2] % 9;
        let seq_num = u32::from_be_bytes([record[3], record[4], record[5], record[6]]);
        let gap = u16::from_be_bytes([record[7], record[8]]);
        now += Duration::from_millis(u64::from(gap % 400));
        monitor.on_packet(sender_id, media_kind, seq_num, usize::from(gap), now);
        if gap % 17 == 0 {
            let report = monitor.snapshot_and_reset(now);
            assert!(report.packet_loss_bps <= 10_000);
            assert!(report.jitter_ms <= 2_000);
        }
    }
});
