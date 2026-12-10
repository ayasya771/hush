use core_crypto::{
    MediaCipher, MicroSfuHeader, PinCode, SessionKey, Spake2Handshake, Spake2Role, compute_slot_id,
    unwrap_room_key, wrap_room_key,
};
use core_dsp::{AudioCodecProfile, SAMPLE_RATE_HZ};
use core_media::{
    OpusVoiceDecoder, OpusVoiceEncoder, VOICE_BUNDLE_TIER, VOICE_FRAME_SAMPLES, VoicePacketBundler,
    VoicePacketUnpacker,
};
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
fn proof_p384_handshake_survives_2g_gprs_and_edge() {
    let addr_a: SocketAddr = "10.0.0.1:4001".parse().unwrap();
    let addr_b: SocketAddr = "10.0.0.2:4002".parse().unwrap();

    for profile in [NetProfile::Edge275G, NetProfile::Gprs2G] {
        let pin = PinCode::generate().unwrap();
        let slot_id = compute_slot_id(&pin);
        let mut net_a_to_b = NetworkImpairment::new(profile, 0xCAFE_1234);
        let mut net_b_to_a = NetworkImpairment::new(profile, 0xBEEF_5678);

        let (mut joiner_hs, j_share) = Spake2Handshake::start(Spake2Role::Joiner, &pin).unwrap();
        let join_pkt = ControlSignal::JoinSlot {
            slot_id,
            sender_id: 2,
            spake2_share: j_share,
            version: PROTOCOL_VERSION,
        }
        .encode();

        let mut host_hs: Option<Spake2Handshake> = None;
        let mut host_mac = [0u8; 48];
        let mut host_reply_pkt: Option<Vec<u8>> = None;
        let mut host_key: Option<SessionKey> = None;
        let mut joiner_key: Option<SessionKey> = None;
        let mut joiner_confirm_pkt: Option<Vec<u8>> = None;

        let t0 = Instant::now();
        let mut last_join_tx = t0 - Duration::from_secs(10);
        let mut last_confirm_tx = t0 - Duration::from_secs(10);
        let mut finished_ms = 0u128;

        for step in 0..800 {
            let now = t0 + Duration::from_millis(step * 10);

            if joiner_confirm_pkt.is_none()
                && now.duration_since(last_join_tx) >= Duration::from_millis(1_500)
            {
                net_a_to_b.enqueue(join_pkt.clone(), addr_b, now);
                last_join_tx = now;
            }
            if let Some(ref kc) = joiner_confirm_pkt
                && joiner_key.is_none()
                && now.duration_since(last_confirm_tx) >= Duration::from_millis(1_500)
            {
                net_a_to_b.enqueue(kc.clone(), addr_b, now);
                last_confirm_tx = now;
            }

            for (_, raw) in net_a_to_b.pop_ready(now) {
                match ControlSignal::decode(&raw).unwrap() {
                    ControlSignal::JoinSlot { spake2_share, .. } => {
                        if let Some(ref reply) = host_reply_pkt {
                            net_b_to_a.enqueue(reply.clone(), addr_a, now);
                        } else {
                            let (mut hs, h_share) =
                                Spake2Handshake::start(Spake2Role::Host, &pin).unwrap();
                            host_mac = hs.process_peer_share(&spake2_share).unwrap();
                            let reply = ControlSignal::Spake2Reply {
                                slot_id,
                                sender_id: 2,
                                spake2_share: h_share,
                            }
                            .encode();
                            host_hs = Some(hs);
                            host_reply_pkt = Some(reply.clone());
                            net_b_to_a.enqueue(reply, addr_a, now);
                        }
                    }
                    ControlSignal::KeyConfirm { mac, .. } => {
                        if host_key.is_none()
                            && let Some(ref mut hs) = host_hs
                            && let Ok(k) = hs.verify_peer_confirmation(&mac)
                        {
                            host_key = Some(k);
                        }
                        if let Some(ref k) = host_key {
                            let wrapped = wrap_room_key(k, k, 77, 0).unwrap();
                            let hc = ControlSignal::HostConfirm {
                                slot_id,
                                target_sender_id: 2,
                                host_sender_id: 1,
                                room_id: 77,
                                epoch: 0,
                                participant_count: 2,
                                host_mac,
                                wrapped_room_key: wrapped,
                            }
                            .encode();
                            net_b_to_a.enqueue(hc, addr_a, now);
                        }
                    }
                    _ => {}
                }
            }

            for (_, raw) in net_b_to_a.pop_ready(now) {
                match ControlSignal::decode(&raw).unwrap() {
                    ControlSignal::Spake2Reply { spake2_share, .. } => {
                        if joiner_confirm_pkt.is_none() {
                            let j_mac = joiner_hs.process_peer_share(&spake2_share).unwrap();
                            let kc = ControlSignal::KeyConfirm {
                                slot_id,
                                sender_id: 2,
                                mac: j_mac,
                            }
                            .encode();
                            joiner_confirm_pkt = Some(kc.clone());
                            net_a_to_b.enqueue(kc, addr_b, now);
                            last_confirm_tx = now;
                        }
                    }
                    ControlSignal::HostConfirm {
                        host_mac: hm,
                        wrapped_room_key,
                        ..
                    } => {
                        let k = joiner_hs.verify_peer_confirmation(&hm).unwrap();
                        let rk = unwrap_room_key(&k, &wrapped_room_key, 77, 0).unwrap();
                        joiner_key = Some(rk);
                        finished_ms = now.duration_since(t0).as_millis();
                    }
                    _ => {}
                }
            }

            if host_key.is_some() && joiner_key.is_some() {
                break;
            }
        }

        assert!(
            host_key.is_some() && joiner_key.is_some(),
            "P-384 handshake failed on {:?}",
            profile
        );
        assert!(host_key.unwrap().constant_time_eq(&joiner_key.unwrap()));
        println!(
            "[PROOF] P-384 SPAKE2 handshake on {} succeeded in {} ms (dropped_loss={})",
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
    let cipher = MediaCipher::new(&key);
    let mut enc = OpusVoiceEncoder::new(audio_prof.bitrate_bps as i32).unwrap();
    enc.apply_profile(audio_prof);
    let mut bundler = VoicePacketBundler::new();
    bundler.set_profile(audio_prof);

    let mut dec = OpusVoiceDecoder::new().unwrap();
    let mut unpacker = VoicePacketUnpacker::new();
    let mut net = NetworkImpairment::new(profile, 0x1337_9999);
    let dst: SocketAddr = "10.0.0.9:3478".parse().unwrap();

    let total_frames = 500usize; // 10.0 seconds at 20 ms/frame
    let t0 = Instant::now();
    let mut seq = 0u32;
    let mut speech_frames_sent = 0u64;
    let mut active_wire_bytes = 0u64;
    let mut active_frames = 0u64;

    for f in 0..total_frames {
        let now = t0 + Duration::from_millis((f as u64) * 20);
        // Realistic 50% conversational pattern: 2.5s talk, 2.5s pause, 2.5s talk, 2.5s pause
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
            let tier = if use_bundler { VOICE_BUNDLE_TIER } else { 3 };
            let hdr = MicroSfuHeader {
                room_id: 1,
                sender_id: 1,
                stream_tier: tier,
                media_kind: 0,
                seq_num: seq,
            };
            let sealed = cipher.seal_packet(hdr, &payload).unwrap();
            let wire_len = (sealed.len() + 28) as u64;
            if talking {
                active_wire_bytes += wire_len;
            }
            net.enqueue(sealed, dst, now);
        }

        for (_, pkt) in net.pop_ready(now) {
            if let Ok((hdr, plain)) = cipher.open_packet(&pkt) {
                unpacker.push_packet(hdr.stream_tier, &plain);
                let _ = unpacker.drain_playable(&mut dec, 4);
            }
        }
    }

    let drain_end = t0 + Duration::from_millis((total_frames as u64) * 20 + 1_200);
    for (_, pkt) in net.pop_ready(drain_end) {
        if let Ok((hdr, plain)) = cipher.open_packet(&pkt) {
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
        // Simulate video sender blasting 600 kbps into a 48 kbps EDGE link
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

    // Now link upgrades to Strong 3G (clean telemetry) -> GCC recovers back above Tier2Medium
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
