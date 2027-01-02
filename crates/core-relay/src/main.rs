#![forbid(unsafe_code)]

use core_net::{PROTOCOL_VERSION, RelayProfileConfig, bind_relay_udp};
use core_relay::limits::Limits;
use core_relay::{MAX_LIVE_SLOTS, RELAY_VERSION, RelayServer, read_relay_key};
use std::time::{Duration, Instant};

fn main() -> std::io::Result<()> {
    let flags: Vec<String> = std::env::args().skip(1).collect();
    if flags
        .iter()
        .any(|value| value == "--version" || value == "-V")
    {
        println!("hush-relay {RELAY_VERSION} protocol {PROTOCOL_VERSION}");
        return Ok(());
    }
    if flags.iter().any(|value| value == "--help" || value == "-h") {
        println!("hush-relay {RELAY_VERSION}");
        println!("usage: hush-relay [bind-address] [--print-uri <PUBLIC_IP:PORT>]");
        println!("  --version               show version");
        println!("  --help                  show this text");
        println!("  --print-uri <IP:PORT>   print shareable hush://relay URI and exit");
        println!("env HUSH_RELAY_KEY              64-hex transport authentication key");
        println!("env HUSH_RELAY_JOIN_BURST       join requests per burst");
        println!("env HUSH_RELAY_JOIN_REFILL_MS   join refill period");
        println!("env HUSH_RELAY_SLOT_BURST       new slot requests per burst");
        println!("env HUSH_RELAY_SLOT_REFILL_MS   slot refill period");
        println!("env HUSH_RELAY_MAX_LIVE_SLOTS   live slots per source");
        println!("env HUSH_RELAY_MAX_SLOTS        live slots overall");
        return Ok(());
    }
    let relay_key = match read_relay_key() {
        Ok(key) => key,
        Err(message) => {
            eprintln!("hush-relay: {message}");
            std::process::exit(2);
        }
    };
    if let Some(pos) = flags.iter().position(|f| f == "--print-uri") {
        let Some(raw_addr) = flags.get(pos + 1) else {
            eprintln!("hush-relay: --print-uri requires a numeric IP:port");
            std::process::exit(2);
        };
        let Ok(addr) = raw_addr.trim().parse() else {
            eprintln!("hush-relay: invalid --print-uri address");
            std::process::exit(2);
        };
        let mut cfg = RelayProfileConfig::new(addr, relay_key);
        cfg.privacy = core_net::PrivacyMode::ZeroTraceRelay;
        println!("{}", cfg.to_uri());
        return Ok(());
    }

    let bind_addr = flags
        .iter()
        .find(|value| !value.starts_with('-'))
        .cloned()
        .or_else(|| std::env::var("HUSH_RELAY_BIND").ok())
        .unwrap_or_else(|| "0.0.0.0:3478".to_string());

    let socket = bind_relay_udp(&bind_addr).map_err(|e| std::io::Error::other(e.to_string()))?;
    let slot_cap = std::env::var("HUSH_RELAY_MAX_SLOTS")
        .ok()
        .and_then(|value| value.trim().parse::<usize>().ok())
        .filter(|&value| value > 0)
        .unwrap_or(MAX_LIVE_SLOTS);
    eprintln!(
        "hush-relay {RELAY_VERSION} protocol {PROTOCOL_VERSION} listening on {}",
        socket
            .local_addr()
            .map(|addr| addr.to_string())
            .unwrap_or(bind_addr)
    );
    if relay_key.is_some() {
        eprintln!("hush-relay: authenticated control frames enabled");
    }

    let now = Instant::now();
    let mut server = RelayServer::new(relay_key, Limits::from_env(), slot_cap, now)
        .map_err(std::io::Error::other)?;
    let mut buf = [0u8; 2048];
    let mut last_gc = now;

    loop {
        if let Ok((len, src)) = socket.recv_from(&mut buf) {
            let now = Instant::now();
            server.process_packet(src, &mut buf[..len], now, &mut |dst, out| {
                let _ = socket.send_to(out, dst);
            });
        }
        let now = Instant::now();
        if now.duration_since(last_gc) >= Duration::from_secs(5) {
            server.gc(now);
            last_gc = now;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_crypto::MicroSfuHeader;
    use core_net::{ControlSignal, TrafficShapingConfig, hushv3};
    use core_relay::{
        MAX_ROOM_MEMBERS, RELAY_KEY_LEN, RelayServer, add_member, parse_relay_key, room_mut,
    };
    use std::net::{SocketAddr, UdpSocket};

    fn hex_key(key: &[u8; RELAY_KEY_LEN]) -> String {
        key.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn relay_key_parser_is_strict_about_malformed_values() {
        let key = [0x5a; RELAY_KEY_LEN];
        let hex = hex_key(&key);
        assert_eq!(parse_relay_key(&hex), Ok(Some(key)));
        assert_eq!(parse_relay_key(&hex.to_uppercase()), Ok(Some(key)));
        assert_eq!(parse_relay_key(&format!("  {hex}\n")), Ok(Some(key)));
        assert_eq!(parse_relay_key(""), Ok(None));
        assert_eq!(parse_relay_key(" \t\r\n"), Ok(None));

        let malformed = [
            "0".to_string(),
            "zz".to_string(),
            hex[..63].to_string(),
            format!("{hex}00"),
            format!("{}zz", &hex[..62]),
            "g".repeat(64),
        ];
        for bad in malformed {
            let error = parse_relay_key(&bad).expect_err("malformed key must fail closed");
            assert!(error.starts_with("HUSH_RELAY_KEY"), "{error}");
            assert!(
                !error.contains(&bad),
                "error leaked the configured value: {error}"
            );
        }
    }

    #[test]
    fn punch_requires_authenticated_room_member_and_source() {
        let host = UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let outsider_addr: SocketAddr = "127.0.0.1:59999".parse().unwrap();
        let host_addr = host.local_addr().unwrap();
        let peer_addr = peer.local_addr().unwrap();

        let now = Instant::now();
        let mut server = RelayServer::new(None, Limits::default(), MAX_LIVE_SLOTS, now).unwrap();
        let reg1 = ControlSignal::RegisterSlot {
            slot_id: [1; 8],
            room_id: 77,
            sender_id: 1,
            version: PROTOCOL_VERSION,
        };
        let mut link1 = core_net::relay_link::RelayLink::new(peer_addr, 1);
        let req1 = link1.cookie_request();
        let mut chg = vec![];
        server.process_packet(host_addr, &mut req1.clone(), now, &mut |_, b| {
            chg = b.to_vec()
        });
        let _ = link1.on_challenge(peer_addr, &chg, now);
        for mut d in link1.datagrams(&reg1, now).unwrap() {
            server.process_packet(host_addr, &mut d, now, &mut |_, _| {});
        }
        let join2 = ControlSignal::JoinSlot {
            slot_id: [1; 8],
            sender_id: 2,
            spake2_share: [0; 49],
            version: PROTOCOL_VERSION,
        };
        let mut link2 = core_net::relay_link::RelayLink::new(peer_addr, 2);
        server.process_packet(peer_addr, &mut link2.cookie_request(), now, &mut |_, b| {
            chg = b.to_vec()
        });
        link2.on_challenge(peer_addr, &chg, now);
        for sig_src in [
            (peer_addr, link2.datagrams(&join2, now).unwrap()),
            (
                host_addr,
                link1
                    .datagrams(
                        &ControlSignal::Spake2Reply {
                            slot_id: [1; 8],
                            sender_id: 2,
                            spake2_share: [0; 49],
                        },
                        now,
                    )
                    .unwrap(),
            ),
            (
                host_addr,
                link1
                    .datagrams(
                        &ControlSignal::HostConfirm {
                            slot_id: [1; 8],
                            target_sender_id: 2,
                            host_sender_id: 1,
                            room_id: 77,
                            epoch: 1,
                            participant_count: 2,
                            host_mac: [0; 48],
                            wrapped_room_key: [0; 48],
                        },
                        now,
                    )
                    .unwrap(),
            ),
        ] {
            for mut d in sig_src.1 {
                server.process_packet(sig_src.0, &mut d, now, &mut |_, _| {});
            }
        }

        // Outsider punch must never forward to members.
        let mut sent = vec![];
        for sig in [
            ControlSignal::PunchProbe {
                room_id: 77,
                sender_id: 3,
            },
            ControlSignal::PunchProbe {
                room_id: 77,
                sender_id: 1,
            },
        ] {
            let mut raw = link1.datagrams(&sig, now).unwrap().pop().unwrap();
            server.process_packet(outsider_addr, &mut raw, now, &mut |dst, _| sent.push(dst));
        }
        assert!(!sent.contains(&host_addr));
        assert!(!sent.contains(&peer_addr));

        // Real member punch forwards to peer_addr.
        let mut valid = link1
            .datagrams(
                &ControlSignal::PunchProbe {
                    room_id: 77,
                    sender_id: 1,
                },
                now,
            )
            .unwrap()
            .pop()
            .unwrap();
        server.process_packet(host_addr, &mut valid, now, &mut |dst, _| sent.push(dst));
        assert!(sent.contains(&peer_addr));
    }

    #[test]
    fn room_member_limit_and_sfu_filtering_and_ephemeral_sessions_work() {
        let now = Instant::now();
        let mut rooms = std::collections::HashMap::new();
        let room = room_mut(&mut rooms, 1, now);
        let addr: SocketAddr = "127.0.0.1:3478".parse().unwrap();
        for id in 0..MAX_ROOM_MEMBERS as u16 {
            assert!(add_member(room, id, addr, now));
        }
        assert!(!add_member(room, MAX_ROOM_MEMBERS as u16, addr, now));

        // Ephemeral ECDHE relay session key + bucket shaping + legacy P2C3 version check.
        let key = [0x42; 32];
        let mut server =
            RelayServer::new(Some(key), Limits::default(), MAX_LIVE_SLOTS, now).unwrap();
        let relay_addr: SocketAddr = "127.0.0.1:3478".parse().unwrap();
        let h_addr: SocketAddr = "127.0.0.1:41001".parse().unwrap();

        let mut h_link = core_net::relay_link::RelayLink::new_with_key(relay_addr, 1, key);
        h_link.set_shaping(TrafficShapingConfig::zero_trace_default());
        let mut init_pkt = h_link.initiate_session([7; 8]).unwrap();
        let mut ack_pkt = vec![];
        server.process_packet(h_addr, &mut init_pkt, now, &mut |_, b| ack_pkt = b.to_vec());
        assert!(h_link.on_session_ack(relay_addr, &ack_pkt));
        assert!(h_link.session_key().is_some());
        assert_ne!(h_link.session_key().unwrap(), key);

        // Sibling PSK client cannot open host's session-keyed frame.
        let probe = core_net::relay_link::relay_seal(&h_link.session_key().unwrap(), b"secret");
        assert!(core_net::relay_link::relay_open(&key, &probe).is_none());

        // Legacy P2C3 PakeInit probe receives an explicit P2C3 UpdateNeeded notice.
        let mut unkeyed = RelayServer::new(None, Limits::default(), MAX_LIVE_SLOTS, now).unwrap();
        let mut v3_full = vec![0u8; 23];
        v3_full[..4].copy_from_slice(&core_net::CONTROL_MAGIC_V3);
        v3_full[4] = 17;
        v3_full[5..13].copy_from_slice(&[2; 8]);
        v3_full[17..19].copy_from_slice(&9u16.to_be_bytes());
        let mut reply = vec![];
        unkeyed.process_packet(h_addr, &mut v3_full, now, &mut |_, b| reply = b.to_vec());
        assert_eq!(
            reply,
            hushv3::encode_v3_update_needed(&[2; 8], 9, PROTOCOL_VERSION)
        );

        let _ = MicroSfuHeader {
            room_id: 9,
            sender_id: 1,
            stream_tier: 3,
            media_kind: 1,
            seq_num: 1,
        };
    }
}
