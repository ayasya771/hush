#![no_main]

use core_relay::limits::Limits;
use core_relay::{MAX_LIVE_SLOTS, RelayServer};
use libfuzzer_sys::arbitrary::{self, Arbitrary};
use libfuzzer_sys::fuzz_target;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

#[derive(Arbitrary, Debug)]
struct Datagram {
    host_idx: u8,
    port: u16,
    advance_ms: u16,
    bytes: Vec<u8>,
}

fuzz_target!(|packets: Vec<Datagram>| {
    let mut now = Instant::now();
    let Ok(mut server) = RelayServer::new(None, Limits::default(), MAX_LIVE_SLOTS, now) else {
        return;
    };
    for (idx, mut pkt) in packets.into_iter().take(256).enumerate() {
        now += Duration::from_millis(u64::from(pkt.advance_ms % 4000));
        let src = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, (pkt.host_idx % 8).max(1))),
            1024 + (pkt.port % 16),
        );
        if pkt.bytes.len() > 2048 {
            pkt.bytes.truncate(2048);
        }
        server.process_packet(src, &mut pkt.bytes, now, &mut |_, _| {});
        if idx % 32 == 31 {
            server.gc(now);
        }
    }
});
