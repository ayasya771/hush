use core_crypto::cpace_oquake::{
    CpaceOquakeAnswer, cpace_oquake_answer, cpace_oquake_confirm, cpace_oquake_offer,
    cpace_oquake_seal,
};
use core_crypto::oquake::{DST_CPACEOQUAKE_P384_1024, bind_public_context};
use core_crypto::pq_mlkem1024::OsEntropy;
use core_crypto::{EpochMediaCipher, PinCode, SessionKey, compute_slot_id};
use core_dsp::{AudioCodecProfile, SAMPLE_RATE_HZ};
use core_media::{
    OpusVoiceDecoder, OpusVoiceEncoder, VOICE_BUNDLE_TIER, VOICE_FRAME_SAMPLES, VoicePacketBundler,
    VoicePacketUnpacker,
};
use core_net::chunk::{Chunk, Reassembler, Route, split_message, wire_time};
use core_net::{
    ControlSignal, GccRateController, NetProfile, NetworkImpairment, PROTOCOL_VERSION, QualityTier,
    RxLinkMonitor,
};
use std::f64::consts::PI;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

fn synth_speech_20ms(frame_idx: usize) -> [f32; VOICE_FRAME_SAMPLES] {
    let mut pcm = [0.0f32; VOICE_FRAME_SAMPLES];
    let base = frame_idx * VOICE_FRAME_SAMPLES;
    for (i, slot) in pcm.iter_mut().enumerate() {
        let t = (base + i) as f64 / SAMPLE_RATE_HZ as f64;
        let v = 0.045 * (2.0 * PI * 185.0 * t).sin()
            + 0.032 * (2.0 * PI * 370.0 * t).sin()
            + 0.020 * (2.0 * PI * 555.0 * t).sin()
            + 0.012 * (2.0 * PI * 925.0 * t).sin();
        *slot = v as f32;
    }
    pcm
}

#[test]
fn a_changing_connection_never_stops_the_voice_encoder() {
    let mut enc = OpusVoiceEncoder::new(32_000).expect("encoder");
    let (mut phase, mut frame) = (0.0f64, [0.0f32; VOICE_FRAME_SAMPLES]);
    for n in 0..900usize {
        if n % 25 == 0 {
            let kbps = [2_400, 150, 60, 300, 30, 110][n / 25 % 6];
            enc.apply_profile(AudioCodecProfile::select(kbps, 600));
        }
        for (i, sample) in frame.iter_mut().enumerate() {
            let t = (n * VOICE_FRAME_SAMPLES + i) as f64 / SAMPLE_RATE_HZ as f64;
            phase += (170.0 + 60.0 * (2.0 * PI * 3.1 * t).sin()) / SAMPLE_RATE_HZ as f64;
            let loud = 0.5 + 0.5 * (2.0 * PI * 1.3 * t).sin();
            *sample = (1..=12)
                .map(|h| (2.0 * PI * h as f64 * phase).sin() / h as f64)
                .sum::<f64>() as f32
                * (0.15 * loud) as f32;
        }
        enc.process_and_encode(&frame).expect("encoded frame");
    }
}

fn enqueue_v3_frame(
    net: &mut NetworkImpairment,
    frame: &[u8],
    slot_id: [u8; 8],
    message_id: u32,
    dst: SocketAddr,
    now: Instant,
    profile: NetProfile,
) {
    let route = Route {
        slot_id,
        sender_id: 1,
        kind: frame[4],
    };
    let datagrams = split_message(route, message_id, None, frame).expect("v3 chunks");
    let mut send_at = now;
    for datagram in datagrams {
        let next = send_at + wire_time(datagram.len(), profile.bitrate_bps());
        net.enqueue(datagram, dst, send_at);
        send_at = next;
    }
}

#[test]
fn proof_p384_handshake_survives_2g_gprs_and_edge() {
    let addr_a: SocketAddr = "10.0.0.1:4001".parse().unwrap();
    let addr_b: SocketAddr = "10.0.0.2:4002".parse().unwrap();

    for profile in [NetProfile::Edge275G, NetProfile::Gprs2G] {
        let pin = PinCode::generate().unwrap();
        let slot_id = compute_slot_id(&pin);
        let mut public_context =
            bind_public_context(&slot_id, &2u16.to_be_bytes(), &1u16.to_be_bytes());
        public_context.push(PROTOCOL_VERSION);
        let prs = pin.as_str().as_bytes();
        let mut net_a_to_b = NetworkImpairment::new(profile, 0xCAFE_1234);
        let mut net_b_to_a = NetworkImpairment::new(profile, 0xBEEF_5678);
        let mut host_reassembly = Reassembler::default();
        let mut joiner_reassembly = Reassembler::default();
        let mut rng = OsEntropy;

        let (joiner_state, offer) =
            cpace_oquake_offer(prs, &public_context, b"", &mut rng).unwrap();
        let join_pkt = ControlSignal::PakeInit {
            slot_id,
            room_id: 77,
            sender_id: 2,
            target_sender_id: 1,
            payload: offer,
        }
        .encode();

        let mut host_state: Option<CpaceOquakeAnswer> = None;
        let mut host_reply_pkt: Option<Vec<u8>> = None;
        let mut host_key = None;
        let mut joiner_key = None;
        let mut joiner_finish_pkt: Option<Vec<u8>> = None;

        let t0 = Instant::now();
        let mut last_join_tx = t0 - Duration::from_secs(10);
        let mut last_finish_tx = t0 - Duration::from_secs(10);
        let mut finished_ms = 0u128;

        for step in 0..2400 {
            let now = t0 + Duration::from_millis(step * 10);

            if joiner_finish_pkt.is_none()
                && now.duration_since(last_join_tx) >= Duration::from_millis(1_500)
            {
                enqueue_v3_frame(&mut net_a_to_b, &join_pkt, slot_id, 1, addr_b, now, profile);
                last_join_tx = now;
            }
            if let Some(ref finish) = joiner_finish_pkt
                && finished_ms == 0
                && now.duration_since(last_finish_tx) >= Duration::from_millis(1_500)
            {
                enqueue_v3_frame(&mut net_a_to_b, finish, slot_id, 3, addr_b, now, profile);
                last_finish_tx = now;
            }

            for (_, raw) in net_a_to_b.pop_ready(now) {
                let Ok(chunk) = Chunk::decode(&raw) else {
                    continue;
                };
                let Some(message) = host_reassembly.accept(addr_a, chunk, now) else {
                    continue;
                };
                match ControlSignal::decode(&message).unwrap() {
                    ControlSignal::PakeInit { payload, .. } => {
                        if let Some(ref reply) = host_reply_pkt {
                            enqueue_v3_frame(
                                &mut net_b_to_a,
                                reply,
                                slot_id,
                                2,
                                addr_a,
                                now,
                                profile,
                            );
                        } else {
                            let (state, answer) = cpace_oquake_answer(
                                &DST_CPACEOQUAKE_P384_1024,
                                prs,
                                &public_context,
                                b"",
                                &payload,
                                &mut rng,
                            )
                            .unwrap();
                            let reply = ControlSignal::PakeResp {
                                slot_id,
                                room_id: 77,
                                sender_id: 1,
                                target_sender_id: 2,
                                payload: answer,
                            }
                            .encode();
                            host_state = Some(state);
                            enqueue_v3_frame(
                                &mut net_b_to_a,
                                &reply,
                                slot_id,
                                2,
                                addr_a,
                                now,
                                profile,
                            );
                            host_reply_pkt = Some(reply);
                        }
                    }
                    ControlSignal::PakeFin { payload, .. } => {
                        if host_key.is_none()
                            && let Some(state) = host_state.as_ref()
                            && let Ok((key, _)) = cpace_oquake_confirm(
                                &DST_CPACEOQUAKE_P384_1024,
                                state,
                                &payload,
                                &mut rng,
                            )
                        {
                            host_key = Some(key);
                            finished_ms = now.duration_since(t0).as_millis();
                        }
                    }
                    _ => {}
                }
            }

            for (_, raw) in net_b_to_a.pop_ready(now) {
                let Ok(chunk) = Chunk::decode(&raw) else {
                    continue;
                };
                let Some(message) = joiner_reassembly.accept(addr_b, chunk, now) else {
                    continue;
                };
                if let ControlSignal::PakeResp { payload, .. } =
                    ControlSignal::decode(&message).unwrap()
                    && joiner_finish_pkt.is_none()
                {
                    let (key, finish, _) = cpace_oquake_seal(
                        &DST_CPACEOQUAKE_P384_1024,
                        prs,
                        &public_context,
                        &joiner_state,
                        &payload,
                        &mut rng,
                    )
                    .unwrap();
                    joiner_key = Some(key);
                    let finish = ControlSignal::PakeFin {
                        slot_id,
                        room_id: 77,
                        sender_id: 2,
                        target_sender_id: 1,
                        payload: finish,
                    }
                    .encode();
                    enqueue_v3_frame(&mut net_a_to_b, &finish, slot_id, 3, addr_b, now, profile);
                    joiner_finish_pkt = Some(finish);
                    last_finish_tx = now;
                }
            }

            if host_key.is_some() && joiner_key.is_some() {
                break;
            }
        }

        assert!(
            host_key.is_some() && joiner_key.is_some(),
            "CPaceOQUAKE handshake failed on {:?}",
            profile
        );
        assert!(host_key.unwrap().constant_time_eq(&joiner_key.unwrap()));
        println!(
            "[PROOF] CPaceOQUAKE P-384 handshake on {} succeeded in {} ms (dropped_loss={})",
            profile.label(),
            finished_ms,
            net_a_to_b.packets_dropped_loss + net_b_to_a.packets_dropped_loss
        );
    }
}

struct VoiceSimResult {
    avg_wire_kbps: f64,
    active_wire_kbps: f64,
    queue_drops: u64,
    loss_drops: u64,
    packets_sent: u64,
    speech_frames_sent: u64,
    frames_recovered_clean: u64,
    frames_via_red: u64,
    frames_plc: u64,
    recovery_pct: f64,
}

fn run_voice_sim(
    profile: NetProfile,
    audio_prof: AudioCodecProfile,
    use_bundler: bool,
) -> VoiceSimResult {
    let key = SessionKey::from_bytes([0x42u8; 32]);
    let cipher = EpochMediaCipher::new(1, 0, [(1, key)]);
    let mut enc = OpusVoiceEncoder::new(audio_prof.bitrate_bps as i32).unwrap();
    enc.apply_profile(audio_prof);
    let mut bundler = VoicePacketBundler::new();
    bundler.set_profile(audio_prof);

    let mut dec = OpusVoiceDecoder::new().unwrap();
    let mut unpacker = VoicePacketUnpacker::new();
    let mut net = NetworkImpairment::new(profile, 0x1337_9999);
    let dst: SocketAddr = "10.0.0.9:3478".parse().unwrap();

    let total_frames = 500usize;
    let t0 = Instant::now();
    let mut seq = 0u32;
    let mut speech_frames_sent = 0u64;
    let mut active_wire_bytes = 0u64;
    let mut active_frames = 0u64;
    let tier = if use_bundler { VOICE_BUNDLE_TIER } else { 3 };

    for f in 0..total_frames {
        let now = t0 + Duration::from_millis((f as u64) * 20);

        let talking = (f % 250) < 125;
        let pcm = if talking {
            synth_speech_20ms(f)
        } else {
            [0.0f32; VOICE_FRAME_SAMPLES]
        };

        let (opus_bytes, _rms, _vad_active) = enc.process_and_encode(&pcm).unwrap();
        if talking {
            speech_frames_sent += 1;
            active_frames += 1;
        }

        let maybe_pkt = if use_bundler {
            bundler.push_encoded_20ms(opus_bytes, talking)
        } else {
            Some(opus_bytes)
        };

        if let Some(payload) = maybe_pkt {
            seq += 1;
            let sealed = cipher.seal(1, tier, 0, seq, &payload).unwrap();
            let wire_len = (sealed.len() + 28) as u64;
            if talking {
                active_wire_bytes += wire_len;
            }
            net.enqueue(sealed, dst, now);
        }

        for (_, pkt) in net.pop_ready(now) {
            if let Ok((hdr, plain)) = cipher.open(&pkt) {
                unpacker.push_packet(hdr.stream_tier, &plain);
                let _ = unpacker.drain_playable(&mut dec, 4);
            }
        }
    }

    let drain_end = t0 + Duration::from_millis((total_frames as u64) * 20 + 1_200);
    for (_, pkt) in net.pop_ready(drain_end) {
        if let Ok((hdr, plain)) = cipher.open(&pkt) {
            unpacker.push_packet(hdr.stream_tier, &plain);
            let _ = unpacker.drain_playable(&mut dec, 0);
        }
    }

    let avg_wire_kbps = (net.wire_bytes_transmitted as f64 * 8.0) / 10_000.0;
    let active_secs = (active_frames as f64 * 0.020).max(0.1);
    let active_wire_kbps = (active_wire_bytes as f64 * 8.0) / (active_secs * 1000.0);
    let clean = unpacker.stats.primary_frames + unpacker.stats.red_recovered_frames;
    let denom = (clean + unpacker.stats.plc_frames).max(1);
    let recovery_pct = if use_bundler {
        (clean as f64 / denom as f64) * 100.0
    } else {
        (net.packets_delivered as f64 / net.packets_submitted.max(1) as f64) * 100.0
    };

    VoiceSimResult {
        avg_wire_kbps,
        active_wire_kbps,
        queue_drops: net.packets_dropped_queue,
        loss_drops: net.packets_dropped_loss,
        packets_sent: net.packets_submitted,
        speech_frames_sent,
        frames_recovered_clean: clean,
        frames_via_red: unpacker.stats.red_recovered_frames,
        frames_plc: unpacker.stats.plc_frames,
        recovery_pct,
    }
}

#[test]
fn proof_2g_edge_and_gprs_voice_beats_the_norm() {
    let norm_prof = AudioCodecProfile::select(1_000, 0);
    let edge_prof = AudioCodecProfile::select(48, 1_500);
    let gprs_prof = AudioCodecProfile::select(24, 1_000);

    let norm_on_edge = run_voice_sim(NetProfile::Edge275G, norm_prof, false);
    let ours_on_edge = run_voice_sim(NetProfile::Edge275G, edge_prof, true);
    let ours_on_gprs = run_voice_sim(NetProfile::Gprs2G, gprs_prof, true);

    println!("\n=== 2G/EDGE VOICE PROOF (10s Conversational Speech + P-384/ChaCha20-Poly1305) ===");
    println!(
        "  [THE NORM: 20ms 32k no-DTX on 48k EDGE] avg={:.1} kbps | active={:.1} kbps | queue_drops={} | loss_drops={} | delivered={:.1}%",
        norm_on_edge.avg_wire_kbps,
        norm_on_edge.active_wire_kbps,
        norm_on_edge.queue_drops,
        norm_on_edge.loss_drops,
        norm_on_edge.recovery_pct
    );
    println!(
        "  [OUR APP:  60ms 9.5k DTX+3xRED on 48k EDGE] avg={:.1} kbps | active={:.1} kbps | queue_drops={} | loss_drops={} | RED_saved={} frames | recovery={:.1}%",
        ours_on_edge.avg_wire_kbps,
        ours_on_edge.active_wire_kbps,
        ours_on_edge.queue_drops,
        ours_on_edge.loss_drops,
        ours_on_edge.frames_via_red,
        ours_on_edge.recovery_pct
    );
    println!(
        "  [OUR APP:  80ms 6.0k DTX+1xRED on 24k GPRS] avg={:.1} kbps | active={:.1} kbps | queue_drops={} | loss_drops={} | RED_saved={} frames | recovery={:.1}%",
        ours_on_gprs.avg_wire_kbps,
        ours_on_gprs.active_wire_kbps,
        ours_on_gprs.queue_drops,
        ours_on_gprs.loss_drops,
        ours_on_gprs.frames_via_red,
        ours_on_gprs.recovery_pct
    );

    assert!(
        norm_on_edge.queue_drops >= 40,
        "baseline should overflow 48k EDGE"
    );
    assert_eq!(
        ours_on_edge.queue_drops, 0,
        "our EDGE mode must have zero queue overflow"
    );
    assert_eq!(
        ours_on_gprs.queue_drops, 0,
        "our GPRS mode must have zero queue overflow"
    );
    assert!(ours_on_edge.avg_wire_kbps < 20.0);
    assert!(ours_on_gprs.avg_wire_kbps < 15.0);
    assert!(
        ours_on_edge.frames_via_red > 0 && ours_on_edge.recovery_pct > 92.0,
        "RED must recover >92% of frames on lossy EDGE (got {:.1}%)",
        ours_on_edge.recovery_pct
    );
    assert!(ours_on_edge.recovery_pct > norm_on_edge.recovery_pct + 15.0);
    assert!(ours_on_edge.speech_frames_sent > 200 && ours_on_edge.packets_sent < 150);
    assert!(ours_on_edge.frames_recovered_clean > 0 || ours_on_edge.frames_plc == 0);
}

#[test]
fn proof_gcc_adapts_down_to_2g_audio_only_and_recovers_to_3g_hd() {
    let t0 = Instant::now();
    let mut monitor = RxLinkMonitor::new(t0);
    let mut gcc = GccRateController::new(2_400);
    let mut net = NetworkImpairment::new(NetProfile::Edge275G, 0xABCD_4321);
    let dst: SocketAddr = "10.0.0.5:3478".parse().unwrap();

    let mut seq = 0u32;
    let mut last_tick = t0;
    let mut tx_bytes = 0u64;
    let mut hit_audio_only = false;

    for step in 0..160 {
        let now = t0 + Duration::from_millis(step * 25);

        for _ in 0..2 {
            seq += 1;
            let pkt = vec![0xAAu8; 950];
            tx_bytes += (pkt.len() + 28) as u64;
            let _ = net.enqueue(pkt, dst, now);
        }
        for (_, pkt) in net.pop_ready(now) {
            monitor.on_packet(1, 1, seq, pkt.len(), now);
        }
        if now.duration_since(last_tick) >= Duration::from_millis(250) {
            let tx_kbps = ((tx_bytes * 8) / 250) as u32;
            tx_bytes = 0;
            last_tick = now;
            let report = monitor.snapshot_and_reset(now);
            let tier = gcc.on_telemetry_with_tx(now, report, tx_kbps);
            if tier == QualityTier::Tier0AudioOnly {
                hit_audio_only = true;
            }
        }
    }
    assert!(hit_audio_only, "GCC must engage Tier0AudioOnly on 2G EDGE");
    let edge_target = gcc.target_video_kbps();

    let mut now = t0 + Duration::from_secs(5);
    for _ in 0..14 {
        now += Duration::from_secs(2);
        let clean = core_net::ReceiverTelemetry {
            highest_seq: seq,
            packet_loss_bps: 0,
            jitter_ms: 14,
            estimated_goodput_kbps: 900,
            flags: 1,
        };
        let _ = gcc.on_telemetry_with_tx(now, clean, gcc.target_video_kbps());
    }
    let recovered_tier = QualityTier::from_available_kbps(gcc.target_video_kbps());
    println!(
        "[PROOF] GCC auto-adapted 2400 kbps -> {} kbps (Audio Only on EDGE) -> {} kbps ({:?} on Strong 3G)",
        edge_target,
        gcc.target_video_kbps(),
        recovered_tier
    );
    assert!(recovered_tier >= QualityTier::Tier2Medium);
}
