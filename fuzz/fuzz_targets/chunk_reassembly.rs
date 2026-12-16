#![no_main]

use core_net::chunk::{Chunk, MAX_MESSAGE_BYTES, Reassembler, Route, split_message};
use libfuzzer_sys::arbitrary::{self, Arbitrary};
use libfuzzer_sys::fuzz_target;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

const MAX_PENDING: usize = 6;
const MAX_PER_SOURCE: usize = 2;

#[derive(Arbitrary, Debug)]
enum Step {
    Message {
        source: u8,
        slot: u8,
        kind: u8,
        message_id: u8,
        len: u16,
        fill: u8,
        deliver: u8,
    },
    Raw {
        source: u8,
        bytes: Vec<u8>,
    },
    Wait {
        millis: u16,
    },
}

fn source(index: u8) -> SocketAddr {
    SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, index % 4)),
        4000 + u16::from(index / 4 % 2),
    )
}

fuzz_target!(|steps: Vec<Step>| {
    let mut now = Instant::now();
    let mut reassembler = Reassembler::new(MAX_PENDING, MAX_PER_SOURCE, Duration::from_secs(10));
    for step in steps {
        match step {
            Step::Message {
                source: from,
                slot,
                kind,
                message_id,
                len,
                fill,
                deliver,
            } => {
                let total = 1 + usize::from(len) % MAX_MESSAGE_BYTES;
                let message = vec![fill; total];
                let route = Route {
                    slot_id: [slot; 8],
                    sender_id: u16::from(slot),
                    kind,
                };
                let datagrams = split_message(route, u32::from(message_id), None, &message)
                    .expect("a message that fits splits");
                let mut chunks: Vec<Chunk> = datagrams
                    .iter()
                    .map(|datagram| Chunk::decode(datagram).expect("split chunks decode"))
                    .collect();
                if deliver & 4 != 0 {
                    chunks.reverse();
                }
                for (position, chunk) in chunks.into_iter().enumerate() {
                    if deliver & (1 << (position % 8)) == 0 {
                        continue;
                    }
                    let repeat = 1 + usize::from(deliver & 8 != 0);
                    for _ in 0..repeat {
                        if let Some(done) = reassembler.accept(source(from), chunk.clone(), now) {
                            assert_eq!(done.len(), total);
                        }
                    }
                }
            }
            Step::Raw {
                source: from,
                bytes,
            } => {
                if let Ok(chunk) = Chunk::decode(&bytes) {
                    let total = usize::from(chunk.total_len);
                    if let Some(done) = reassembler.accept(source(from), chunk, now) {
                        assert_eq!(done.len(), total);
                    }
                }
            }
            Step::Wait { millis } => {
                now += Duration::from_millis(u64::from(millis));
                reassembler.expire(now);
            }
        }
        assert!(reassembler.pending_count() <= MAX_PENDING);
        assert!(reassembler.pending_bytes() <= MAX_PENDING * MAX_MESSAGE_BYTES);
    }
});
