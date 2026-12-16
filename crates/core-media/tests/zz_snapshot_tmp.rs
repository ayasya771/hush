use core_dsp::{AudioCodecProfile, SAMPLE_RATE_HZ, ThermalTier, YuvI420Frame};
use core_media::*;
use std::f64::consts::PI;
use std::time::{Duration, Instant};

const FNV: u64 = 0xcbf2_9ce4_8422_2325;
const PRIME: u64 = 0x100_0000_01b3;

fn mix(h: &mut u64, bytes: &[u8]) {
    for &b in bytes {
        *h ^= b as u64;
        *h = h.wrapping_mul(PRIME);
    }
}

fn mix_f32(h: &mut u64, v: f32) {
    mix(h, &v.to_bits().to_le_bytes());
}

fn mix_u64(h: &mut u64, v: u64) {
    mix(h, &v.to_le_bytes());
}

fn mix_frame(h: &mut u64, f: &YuvI420Frame) {
    mix_u64(h, f.width as u64);
    mix_u64(h, f.height as u64);
    mix(h, &f.y);
    mix(h, &f.u);
    mix(h, &f.v);
}

fn next_rand(s: &mut u32) -> u32 {
    *s = s.wrapping_mul(1664525).wrapping_add(1013904223);
    *s
}

fn bytes(seed: &mut u32, len: usize) -> Vec<u8> {
    (0..len).map(|_| (next_rand(seed) >> 24) as u8).collect()
}

fn profile_hash() -> u64 {
    let mut h = FNV;
    let currents = [
        VideoProfile::high_1to1(),
        VideoProfile::medium_group(),
        VideoProfile::low_restricted(),
        VideoProfile::screen_high(),
        VideoProfile::screen_compact(),
    ];
    let kbps_values = [0u32, 99, 100, 199, 200, 259, 260, 370, 449, 450, 479, 480, 559, 560, 899, 900, 1500, 2400];
    let ema_values = [0.0f32, 15.9, 16.0, 17.9, 18.0, 21.9, 22.0, 27.9, 28.0, 29.9, 30.0, 41.9, 42.0, 43.0, 55.0, 56.0, f32::NAN];
    for count in 0..=8usize {
        for &kbps in &kbps_values {
            for &ema in &ema_values {
                let mut add = |p: VideoProfile| {
                    mix(&mut h, &[p.tier]);
                    mix_u64(&mut h, p.width as u64);
                    mix_u64(&mut h, p.height as u64);
                    mix(&mut h, &[p.fps, p.fast_preset as u8]);
                    mix(&mut h, &p.bitrate_bps.to_le_bytes());
                };
                add(VideoProfile::select(count, kbps, ema));
                add(VideoProfile::select_screen(count, kbps, ema));
                for current in currents {
                    add(VideoProfile::select_with_hysteresis(current, count, kbps, ema));
                }
            }
        }
    }
    h
}

fn audio_profile_hash() -> u64 {
    let mut h = FNV;
    for kbps in 0..=500u32 {
        for loss in [0u16, 1, 149, 150, 151, 199, 200, 201, 399, 400, 401, 499, 500, 501, 1500, 65535] {
            let p = AudioCodecProfile::select(kbps, loss);
            mix(&mut h, &p.bitrate_bps.to_le_bytes());
            mix(&mut h, &[p.frames_per_packet, p.frame_ms, p.inband_fec as u8, p.dtx as u8, p.red_frames]);
            mix(&mut h, p.label.as_bytes());
        }
    }
    h
}

fn conversion_hash() -> u64 {
    let mut h = FNV;
    let cases = [
        (64usize, 36usize, 64usize, 36usize),
        (100, 50, 64, 36),
        (64, 100, 64, 36),
        (640, 480, 640, 360),
        (1280, 800, 1280, 720),
        (37, 29, 32, 18),
        (2, 2, 2, 2),
        (50, 50, 64, 36),
        (65, 33, 64, 36),
        (320, 176, 320, 176),
        (1280, 720, 960, 544),
        (4, 8, 8, 4),
        (96, 54, 64, 36),
    ];
    let mut seed = 0x1357_9BDFu32;
    for &(sw, sh, dw, dh) in &cases {
        let rgb = bytes(&mut seed, sw * sh * 3);
        let f = rgb8_crop_bilinear_to_yuv_i420(&rgb, sw, sh, dw, dh);
        mix_frame(&mut h, &f);
        let rgba = bytes(&mut seed, sw * sh * 4);
        let f = rgba8_fit_bilinear_to_yuv_i420(&rgba, sw, sh, dw, dh);
        mix_frame(&mut h, &f);
    }
    let mut frame_seed = 0x2468_ACE0u32;
    for &(w, hh) in &[(2usize, 2usize), (16, 8), (64, 36), (34, 22), (100, 50)] {
        let frame = YuvI420Frame {
            width: w,
            height: hh,
            y: bytes(&mut frame_seed, w * hh),
            u: bytes(&mut frame_seed, w * hh / 4),
            v: bytes(&mut frame_seed, w * hh / 4),
        };
        let out = yuv_i420_to_rgba(&frame);
        mix(&mut h, &out);
        let mut buf = vec![0xAAu8; w * hh * 4];
        yuv_i420_to_rgba_into(&frame, &mut buf);
        mix(&mut h, &buf);
    }
    h
}

fn chunk_hash() -> u64 {
    let mut h = FNV;
    let payload_sizes = [0usize, 1, 7, 1319, 1320, 1321, 2500, 5000];
    for (i, &len) in payload_sizes.iter().enumerate() {
        let payload: Vec<u8> = (0..len).map(|j| ((j * 31 + i * 17) % 251) as u8).collect();
        for frame_id in [0u32, 1, 7, u32::MAX] {
            let chunks = chunk_compressed_frame(frame_id, &payload);
            for c in &chunks {
                mix(&mut h, c);
            }
            mix_u64(&mut h, chunks.len() as u64);
        }
    }
    h
}

fn reassembler_hash() -> u64 {
    let mut h = FNV;
    let mut reasm = FrameReassembler::new();
    let base = Instant::now();
    let mut seed = 0x1122_3344u32;
    let payload_sizes = [0usize, 1, 7, 1319, 1320, 1321, 2500, 5000];
    let mut now_ms = 0u64;
    for frame_id in 1..=40u32 {
        let len = payload_sizes[frame_id as usize % payload_sizes.len()];
        let payload: Vec<u8> = (0..len).map(|j| ((j * 31 + frame_id as usize * 17) % 251) as u8).collect();
        let chunks = chunk_compressed_frame(frame_id, &payload);
        let mut order: Vec<usize> = (0..chunks.len()).collect();
        for i in (1..order.len()).rev() {
            let j = (next_rand(&mut seed) as usize) % (i + 1);
            order.swap(i, j);
        }
        for &ci in &order {
            if next_rand(&mut seed) % 10 == 0 {
                continue;
            }
            now_ms += 7;
            let now = base + Duration::from_millis(now_ms);
            if next_rand(&mut seed) % 12 == 0 {
                if let Ok(Some((id, data))) = reasm.push_chunk(&chunks[ci], now) {
                    mix_u64(&mut h, id as u64);
                    mix(&mut h, &data);
                }
            }
            match reasm.push_chunk(&chunks[ci], now) {
                Ok(Some((id, data))) => {
                    mix_u64(&mut h, id as u64);
                    mix(&mut h, &data);
                }
                Ok(None) => mix(&mut h, &[0]),
                Err(_) => mix(&mut h, &[1]),
            }
        }
        if frame_id % 3 == 0 {
            let mut missing = reasm.missing_chunks(base + Duration::from_millis(now_ms + 200));
            missing.sort();
            for (id, idx, total) in missing {
                mix_u64(&mut h, id as u64);
                mix(&mut h, &idx.to_le_bytes());
                mix(&mut h, &total.to_le_bytes());
            }
        }
        now_ms += 400;
    }
    let mut missing = reasm.missing_chunks(base + Duration::from_millis(now_ms + 500));
    missing.sort();
    for (id, idx, total) in missing {
        mix_u64(&mut h, id as u64);
        mix(&mut h, &idx.to_le_bytes());
        mix(&mut h, &total.to_le_bytes());
    }
    let now = base + Duration::from_millis(now_ms + 1000);
    for pkt in [vec![], vec![0u8; 7], vec![0, 0, 0, 5, 0, 0, 0, 0], vec![0, 0, 0, 5, 1, 0, 1, 0], vec![0, 0, 0, 5, 0, 0, 1, 0]] {
        match reasm.push_chunk(&pkt, now) {
            Ok(Some((id, data))) => {
                mix_u64(&mut h, id as u64);
                mix(&mut h, &data);
            }
            Ok(None) => mix(&mut h, &[0]),
            Err(_) => mix(&mut h, &[1]),
        }
    }
    h
}

fn voice_hash() -> u64 {
    let mut h = FNV;
    let profiles = [
        AudioCodecProfile::select(1000, 0),
        AudioCodecProfile::select(48, 1500),
        AudioCodecProfile::select(24, 1000),
        AudioCodecProfile::select(120, 300),
        AudioCodecProfile::select(300, 450),
    ];
    for (pi, &profile) in profiles.iter().enumerate() {
        let mut bundler = VoicePacketBundler::new();
        bundler.set_profile(profile);
        let mut seed = 0x99AA_BBCCu32 ^ (pi as u32 * 1013);
        let mut packets: Vec<Vec<u8>> = Vec::new();
        for f in 0..120usize {
            let speaking = (f % 70) < 38;
            let len = 8 + (next_rand(&mut seed) as usize % 70);
            let encoded: Vec<u8> = (0..len).map(|_| (next_rand(&mut seed) >> 24) as u8).collect();
            if let Some(pkt) = bundler.push_encoded_20ms(encoded, speaking) {
                packets.push(pkt);
            }
        }
        for pkt in &packets {
            mix(&mut h, pkt);
            mix_u64(&mut h, pkt.len() as u64);
        }
        let _ = profile;
    }
    let profiles = [
        AudioCodecProfile::select(1000, 0),
        AudioCodecProfile::select(48, 1500),
        AudioCodecProfile::select(24, 1000),
        AudioCodecProfile::select(120, 300),
    ];
    for (pi, &profile) in profiles.iter().enumerate() {
        let mut enc = OpusVoiceEncoder::new(profile.bitrate_bps as i32).unwrap();
        enc.apply_profile(profile);
        enc.set_thermal_tier(if pi == 2 { ThermalTier::CriticalThermal } else { ThermalTier::Nominal });
        let mut bundler = VoicePacketBundler::new();
        bundler.set_profile(profile);
        let mut dec = OpusVoiceDecoder::new().unwrap();
        let mut unpacker = VoicePacketUnpacker::new();
        let mut packets: Vec<Vec<u8>> = Vec::new();
        for f in 0..110usize {
            let talking = (f % 60) < 35;
            let mut pcm = [0.0f32; VOICE_FRAME_SAMPLES];
            for (i, slot) in pcm.iter_mut().enumerate() {
                let t = (f * VOICE_FRAME_SAMPLES + i) as f64 / SAMPLE_RATE_HZ as f64;
                let voice = 0.045 * (2.0 * PI * 185.0 * t).sin()
                    + 0.032 * (2.0 * PI * 370.0 * t).sin()
                    + 0.020 * (2.0 * PI * 555.0 * t).sin()
                    + 0.012 * (2.0 * PI * 925.0 * t).sin();
                *slot = if talking { voice as f32 } else { 0.0 };
            }
            let (raw, rms, speaking) = enc.process_and_encode(&pcm).unwrap();
            mix_f32(&mut h, rms);
            mix(&mut h, &[speaking as u8]);
            if let Some(pkt) = bundler.push_encoded_20ms(raw, speaking) {
                packets.push(pkt);
            }
        }
        for (i, pkt) in packets.iter().enumerate() {
            if (i + pi) % 9 == 3 {
                continue;
            }
            unpacker.push_packet(VOICE_BUNDLE_TIER, pkt);
            for (pcm, ok) in unpacker.drain_playable(&mut dec, 4) {
                for &v in &pcm {
                    mix_f32(&mut h, v);
                }
                mix(&mut h, &[ok as u8]);
            }
        }
        for (pcm, ok) in unpacker.drain_playable(&mut dec, 0) {
            for &v in &pcm {
                mix_f32(&mut h, v);
            }
            mix(&mut h, &[ok as u8]);
        }
        mix_u64(&mut h, unpacker.stats.primary_frames);
        mix_u64(&mut h, unpacker.stats.red_recovered_frames);
        mix_u64(&mut h, unpacker.stats.plc_frames);
        mix_u64(&mut h, unpacker.stats.dtx_keepalives);
    }
    h
}

fn rms_hash() -> u64 {
    let mut h = FNV;
    let mut seed = 0x5151_5151u32;
    for len in [0usize, 1, 2, 7, 480, 960] {
        let vals: Vec<f32> = (0..len).map(|_| ((next_rand(&mut seed) >> 8) as f32 / 8_388_608.0) - 1.0).collect();
        mix_f32(&mut h, frame_rms_f32(&vals));
    }
    h
}

#[test]
fn snapshot_media_behavior() {
    println!("SNAP video.profiles {:016x}", profile_hash());
    println!("SNAP audio.profiles {:016x}", audio_profile_hash());
    println!("SNAP conversion {:016x}", conversion_hash());
    println!("SNAP chunks {:016x}", chunk_hash());
    println!("SNAP reassembler {:016x}", reassembler_hash());
    println!("SNAP voice {:016x}", voice_hash());
    println!("SNAP rms {:016x}", rms_hash());
}
