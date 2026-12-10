#![no_main]

use core_crypto::{MICRO_SFU_HEADER_LEN, MediaCipher, MicroSfuHeader, SessionKey};
use core_net::{ReceiverTelemetry, RxLinkMonitor};
use libfuzzer_sys::fuzz_target;
use std::time::{Duration, Instant};

fuzz_target!(|data: &[u8]| {
    if let Ok(header) = MicroSfuHeader::from_bytes(data) {
        assert_eq!(header.to_bytes()[..], data[..MICRO_SFU_HEADER_LEN]);
    }
    let cipher = MediaCipher::new(&SessionKey::from_bytes([7u8; 32]));
    if let Ok((header, plain)) = cipher.open_packet(data) {
        assert_eq!(
            cipher.seal_packet(header, &plain).ok().as_deref(),
            Some(data)
        );
    }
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
