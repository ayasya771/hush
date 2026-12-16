use core_dsp::{
    AudioCodecProfile, FRAME_20MS_SAMPLES, LocalCameraEnhancer, SAMPLE_RATE_HZ, ThermalTier,
    VoiceEnhancer, YuvI420Frame,
};
use std::f64::consts::PI;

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

fn hash_bytes(bytes: &[u8]) -> u64 {
    let mut h = FNV;
    mix(&mut h, bytes);
    h
}

fn voice_noise_hum(mut seed: u32, frames: usize, far_end: bool, thermal: ThermalTier) -> u64 {
    let mut enhancer = VoiceEnhancer::new();
    enhancer.set_thermal_tier(thermal);
    let mut hash = FNV;
    let mut sample_idx = 0usize;
    for frame_idx in 0..frames {
        let mut frame = [0.0f32; FRAME_20MS_SAMPLES];
        for slot in &mut frame {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            let white = ((seed >> 8) as f32 / 8_388_608.0) - 1.0;
            let t = sample_idx as f64 / SAMPLE_RATE_HZ as f64;
            let hum =
                (0.08 * (2.0 * PI * 50.0 * t).sin() + 0.04 * (2.0 * PI * 100.0 * t).sin()) as f32;
            *slot = (white * 0.08 + hum).clamp(-1.0, 1.0);
            sample_idx += 1;
        }
        if far_end && frame_idx % 3 == 0 {
            enhancer.feed_render_20ms(&frame);
        }
        if frame_idx % 11 == 0 {
            enhancer.feed_far_end_rms(0.02 + (frame_idx % 5) as f32 * 0.02);
        }
        let out = enhancer.process_20ms(&frame);
        for &v in &out {
            mix_f32(&mut hash, v);
        }
        mix_f32(&mut hash, enhancer.last_vad_prob());
        mix(&mut hash, &[enhancer.is_speech_active() as u8]);
    }
    hash
}

fn voice_speech(seed: u32, frames: usize, far_end: bool) -> u64 {
    let mut enhancer = VoiceEnhancer::new();
    let mut hash = FNV;
    let mut sample_idx = 0usize;
    for frame_idx in 0..frames {
        let mut frame = [0.0f32; FRAME_20MS_SAMPLES];
        for slot in &mut frame {
            let t = sample_idx as f64 / SAMPLE_RATE_HZ as f64;
            let v = 0.008 * (2.0 * PI * 185.0 * t).sin()
                + 0.006 * (2.0 * PI * 370.0 * t).sin()
                + 0.004 * (2.0 * PI * 555.0 * t).sin()
                + 0.003 * (2.0 * PI * 925.0 * t).sin();
            *slot = v as f32;
            sample_idx += 1;
        }
        if far_end && frame_idx >= 10 && frame_idx < 22 {
            let mut playback = [0.0f32; FRAME_20MS_SAMPLES];
            for (i, s) in playback.iter_mut().enumerate() {
                let t = (frame_idx * FRAME_20MS_SAMPLES + i) as f64 / SAMPLE_RATE_HZ as f64;
                *s = (0.06 * (2.0 * PI * 300.0 * t).sin()) as f32;
            }
            enhancer.feed_render_20ms(&playback);
        }
        if frame_idx % 9 == 0 {
            enhancer.feed_far_end_rms(0.01 + (frame_idx % 4) as f32 * 0.02);
        }
        let out = enhancer.process_20ms(&frame);
        for &v in &out {
            mix_f32(&mut hash, v);
        }
        mix_f32(&mut hash, enhancer.last_vad_prob());
        mix(&mut hash, &[enhancer.is_speech_active() as u8]);
    }
    let _ = seed;
    hash
}

fn camera_frame(width: usize, height: usize, seed: &mut u32, base_y: u8) -> YuvI420Frame {
    let mut next = || {
        *seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
        (*seed >> 24) as u8
    };
    let y = (0..width * height)
        .map(|i| {
            (base_y as i32 + ((i % 17) as i32 - 8) + (next() as i32 % 24 - 12)).clamp(0, 255) as u8
        })
        .collect();
    let uv = (0..width * height / 4)
        .map(|i| ((i % 9) as u8).wrapping_mul(13).wrapping_add(next() % 30))
        .collect();
    let v = (0..width * height / 4)
        .map(|i| ((i % 7) as u8).wrapping_mul(19).wrapping_add(next() % 30))
        .collect();
    YuvI420Frame {
        width,
        height,
        y,
        u: uv,
        v,
    }
}

fn camera_scenario(thermal: ThermalTier, sequence: &[(usize, usize, u8)]) -> u64 {
    let mut enhancer = LocalCameraEnhancer::new();
    let mut hash = FNV;
    let mut seed = 0xCAFE_1234u32;
    for &(w, h, base) in sequence {
        let mut frame = camera_frame(w, h, &mut seed, base);
        enhancer.process_in_place(&mut frame, 100, thermal).unwrap();
        mix(&mut hash, &frame.y);
        mix(&mut hash, &frame.u);
        mix(&mut hash, &frame.v);
    }
    hash
}

#[test]
fn snapshot_dsp_behavior() {
    println!(
        "SNAP voice.noise.hum.nominal {:016x}",
        voice_noise_hum(0x1234_5678, 55, false, ThermalTier::Nominal)
    );
    println!(
        "SNAP voice.noise.hum.far {:016x}",
        voice_noise_hum(0x8765_4321, 70, true, ThermalTier::Nominal)
    );
    println!(
        "SNAP voice.noise.hum.critical {:016x}",
        voice_noise_hum(0x1234_5678, 55, true, ThermalTier::CriticalThermal)
    );
    println!(
        "SNAP voice.noise.hum.warm {:016x}",
        voice_noise_hum(0x1111_2222, 40, true, ThermalTier::WarmOrLowBattery)
    );
    println!(
        "SNAP voice.speech.nofar {:016x}",
        voice_speech(1, 35, false)
    );
    println!("SNAP voice.speech.far {:016x}", voice_speech(2, 60, true));
    let seq = [
        (64, 36, 56),
        (64, 36, 56),
        (64, 36, 70),
        (64, 36, 56),
        (64, 36, 56),
        (32, 18, 90),
        (64, 36, 56),
        (64, 36, 56),
        (64, 36, 200),
    ];
    let mut long = Vec::new();
    for _ in 0..3 {
        long.extend_from_slice(&seq);
    }
    println!(
        "SNAP camera.nominal {:016x}",
        camera_scenario(ThermalTier::Nominal, &long)
    );
    println!(
        "SNAP camera.warm {:016x}",
        camera_scenario(ThermalTier::WarmOrLowBattery, &long)
    );
    println!(
        "SNAP camera.critical {:016x}",
        camera_scenario(ThermalTier::CriticalThermal, &long)
    );
    let mut profile_hash = FNV;
    for kbps in 0..=500u32 {
        for loss in [
            0u16, 1, 149, 150, 151, 199, 200, 201, 399, 400, 401, 499, 500, 501, 1500, 65535,
        ] {
            let p = AudioCodecProfile::select(kbps, loss);
            mix(&mut profile_hash, &p.bitrate_bps.to_le_bytes());
            mix(
                &mut profile_hash,
                &[
                    p.frames_per_packet,
                    p.frame_ms,
                    p.inband_fec as u8,
                    p.dtx as u8,
                    p.red_frames,
                ],
            );
            mix(&mut profile_hash, p.label.as_bytes());
        }
    }
    println!("SNAP audio.profiles {:016x}", profile_hash);
    let mut thermal_hash = FNV;
    for headroom in [0.0f32, 0.5, 0.7199, 0.72, 0.8999, 0.9, 1.0, f32::NAN] {
        for battery in [0u8, 19, 20, 100] {
            let t = ThermalTier::from_telemetry(headroom, battery);
            mix(&mut thermal_hash, &[t.max_fps(), t as u8]);
        }
    }
    println!("SNAP thermal.tiers {:016x}", thermal_hash);
    let _ = hash_bytes(&[]);
}
