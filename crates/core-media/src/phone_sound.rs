use crate::{InputResampler, OutputResampler};
use core_dsp::SAMPLE_RATE_HZ;
use oboe::{
    AudioInputCallback, AudioInputStreamSafe, AudioOutputCallback, AudioOutputStreamSafe,
    AudioStream, AudioStreamAsync, AudioStreamBuilder, AudioStreamSafe, DataCallbackResult, Error,
    Input, Mono, Output, PerformanceMode, SharingMode, Stereo,
};
use ringbuf::{HeapCons, HeapProd};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const LOOK_AFTER_DEVICES: Duration = Duration::from_millis(400);
const BURSTS_AHEAD: i32 = 2;

struct Speaker {
    ran_empty: Arc<AtomicUsize>,
    rate: u32,
    resampler: OutputResampler,
    rx: HeapCons<f32>,
}

impl Speaker {
    fn play_at(&mut self, rate: u32) {
        if self.rate != rate {
            self.rate = rate;
            self.resampler =
                OutputResampler::new(SAMPLE_RATE_HZ, rate, Arc::clone(&self.ran_empty));
        }
    }
}

struct Microphone {
    muted: Arc<AtomicBool>,
    rate: u32,
    resampler: InputResampler,
    tx: HeapProd<f32>,
}

impl Microphone {
    fn record_at(&mut self, rate: u32) {
        if self.rate != rate {
            self.rate = rate;
            self.resampler = InputResampler::new(rate, SAMPLE_RATE_HZ);
        }
    }
}

fn usable_rate(rate: i32) -> u32 {
    u32::try_from(rate)
        .ok()
        .filter(|rate| (8_000..=192_000).contains(rate))
        .unwrap_or(SAMPLE_RATE_HZ)
}

struct SpeakerCallback {
    speaker: Arc<Mutex<Speaker>>,
    lost: Arc<AtomicBool>,
}

struct MicrophoneCallback {
    microphone: Arc<Mutex<Microphone>>,
    lost: Arc<AtomicBool>,
}

impl AudioOutputCallback for SpeakerCallback {
    type FrameType = (f32, Stereo);

    fn on_audio_ready(
        &mut self,
        stream: &mut dyn AudioOutputStreamSafe,
        frames: &mut [(f32, f32)],
    ) -> DataCallbackResult {
        match self.speaker.try_lock() {
            Ok(mut speaker) => {
                speaker.play_at(usable_rate(stream.get_sample_rate()));
                let Speaker { resampler, rx, .. } = &mut *speaker;
                for frame in frames {
                    let (l, r) = resampler.next_stereo(rx);
                    *frame = (l.clamp(-1.0, 1.0), r.clamp(-1.0, 1.0));
                }
            }
            Err(_) => frames.fill((0.0, 0.0)),
        }
        DataCallbackResult::Continue
    }

    fn on_error_after_close(&mut self, _stream: &mut dyn AudioOutputStreamSafe, _error: Error) {
        self.lost.store(true, Ordering::Release);
    }
}

impl AudioInputCallback for MicrophoneCallback {
    type FrameType = (f32, Mono);

    fn on_audio_ready(
        &mut self,
        stream: &mut dyn AudioInputStreamSafe,
        frames: &[f32],
    ) -> DataCallbackResult {
        if let Ok(mut microphone) = self.microphone.try_lock() {
            microphone.record_at(usable_rate(stream.get_sample_rate()));
            let Microphone {
                muted,
                resampler,
                tx,
                ..
            } = &mut *microphone;
            if !muted.load(Ordering::Relaxed) {
                for &sample in frames {
                    resampler.push_sample(sample, tx);
                }
            }
        }
        DataCallbackResult::Continue
    }

    fn on_error_after_close(&mut self, _stream: &mut dyn AudioInputStreamSafe, _error: Error) {
        self.lost.store(true, Ordering::Release);
    }
}

fn open_speaker(
    speaker: &Arc<Mutex<Speaker>>,
    lost: &Arc<AtomicBool>,
) -> Option<AudioStreamAsync<Output, SpeakerCallback>> {
    let mut stream = AudioStreamBuilder::default()
        .set_output()
        .set_f32()
        .set_stereo()
        .set_performance_mode(PerformanceMode::LowLatency)
        .set_sharing_mode(SharingMode::Shared)
        .set_channel_conversion_allowed(true)
        .set_format_conversion_allowed(true)
        .set_callback(SpeakerCallback {
            speaker: Arc::clone(speaker),
            lost: Arc::clone(lost),
        })
        .open_stream()
        .ok()?;
    let burst = stream.get_frames_per_burst();
    let _ = stream.set_buffer_size_in_frames(burst * BURSTS_AHEAD);
    stream.start().ok()?;
    Some(stream)
}

fn open_microphone(
    microphone: &Arc<Mutex<Microphone>>,
    lost: &Arc<AtomicBool>,
) -> Option<AudioStreamAsync<Input, MicrophoneCallback>> {
    let mut stream = AudioStreamBuilder::default()
        .set_input()
        .set_f32()
        .set_mono()
        .set_performance_mode(PerformanceMode::LowLatency)
        .set_sharing_mode(SharingMode::Shared)
        .set_channel_conversion_allowed(true)
        .set_format_conversion_allowed(true)
        .set_callback(MicrophoneCallback {
            microphone: Arc::clone(microphone),
            lost: Arc::clone(lost),
        })
        .open_stream()
        .ok()?;
    stream.start().ok()?;
    Some(stream)
}

pub(crate) fn run(
    muted: Arc<AtomicBool>,
    ran_empty: Arc<AtomicUsize>,
    mic_tx: HeapProd<f32>,
    spk_rx: HeapCons<f32>,
    until_dropped: &Receiver<()>,
) {
    let speaker = Arc::new(Mutex::new(Speaker {
        resampler: OutputResampler::new(SAMPLE_RATE_HZ, SAMPLE_RATE_HZ, Arc::clone(&ran_empty)),
        ran_empty,
        rate: SAMPLE_RATE_HZ,
        rx: spk_rx,
    }));
    let microphone = Arc::new(Mutex::new(Microphone {
        muted,
        rate: SAMPLE_RATE_HZ,
        resampler: InputResampler::new(SAMPLE_RATE_HZ, SAMPLE_RATE_HZ),
        tx: mic_tx,
    }));
    let speaker_lost = Arc::new(AtomicBool::new(false));
    let microphone_lost = Arc::new(AtomicBool::new(false));
    let mut playing = None;
    let mut recording = None;
    loop {
        if speaker_lost.swap(false, Ordering::AcqRel) {
            playing = None;
        }
        if microphone_lost.swap(false, Ordering::AcqRel) {
            recording = None;
        }
        if playing.is_none() {
            playing = open_speaker(&speaker, &speaker_lost);
        }
        if recording.is_none() {
            recording = open_microphone(&microphone, &microphone_lost);
        }
        match until_dropped.recv_timeout(LOOK_AFTER_DEVICES) {
            Err(RecvTimeoutError::Timeout) => {}
            _ => return,
        }
    }
}
