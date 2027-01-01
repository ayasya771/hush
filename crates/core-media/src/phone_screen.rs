use crate::{
    ScreenSourceInfo, ScreenSourceKind, fast_sample_hash, rgba8_fit_bilinear_to_yuv_i420_scratch,
};
use core_dsp::YuvI420Frame;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

static SCREEN_SIZE: AtomicU32 = AtomicU32::new(0);
static CAPTURE_HOOKS: OnceLock<(fn(u16, u16), fn())> = OnceLock::new();
static NEXT_ID: AtomicU64 = AtomicU64::new(1);
static ACTIVE: Mutex<Option<ActiveShare>> = Mutex::new(None);

struct ActiveShare {
    id: u64,
    latest: Arc<Mutex<Option<YuvI420Frame>>>,
    last_frame: Option<YuvI420Frame>,
    target_cfg: Arc<Mutex<(usize, usize, u8)>>,
    active: Arc<AtomicBool>,
    ended: Arc<AtomicBool>,
    force_next: Arc<AtomicBool>,
    row_scratch: Vec<u8>,
    x_lut: Vec<(usize, usize, i32)>,
    last_hash: Option<u64>,
    last_pushed: Instant,
}

pub fn set_screen_size(width: u16, height: u16) {
    SCREEN_SIZE.store(
        (u32::from(width) << 16) | u32::from(height),
        Ordering::Release,
    );
}

pub fn set_capture_hooks(start: fn(u16, u16), stop: fn()) {
    let _ = CAPTURE_HOOKS.set((start, stop));
}

pub(crate) fn sources() -> Vec<ScreenSourceInfo> {
    let packed = SCREEN_SIZE.load(Ordering::Acquire);
    let (w, h) = ((packed >> 16) as u16, (packed & 0xffff) as u16);
    let (w, h) = if w > 0 && h > 0 { (w, h) } else { (1080, 1920) };
    vec![ScreenSourceInfo {
        id: 0,
        kind: ScreenSourceKind::Monitor,
        label: "Screen 1".to_string(),
        detail: format!("{w}x{h} · Primary"),
    }]
}

pub(crate) fn start(
    latest: Arc<Mutex<Option<YuvI420Frame>>>,
    target_cfg: Arc<Mutex<(usize, usize, u8)>>,
    active: Arc<AtomicBool>,
    ended: Arc<AtomicBool>,
    force_next: Arc<AtomicBool>,
    target_width: usize,
    target_height: usize,
) -> u64 {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    if let Ok(mut guard) = ACTIVE.lock() {
        *guard = Some(ActiveShare {
            id,
            latest,
            last_frame: None,
            target_cfg,
            active,
            ended: Arc::clone(&ended),
            force_next,
            row_scratch: Vec::new(),
            x_lut: Vec::new(),
            last_hash: None,
            last_pushed: Instant::now() - Duration::from_secs(5),
        });
    }
    if let Some(&(start_fn, _)) = CAPTURE_HOOKS.get() {
        start_fn(target_width as u16, target_height as u16);
    } else {
        ended.store(true, Ordering::Relaxed);
    }
    id
}

pub fn push_frame(rgba: &[u8], width: usize, height: usize) {
    let Some(expected) = width.checked_mul(height).and_then(|n| n.checked_mul(4)) else {
        return;
    };
    if width < 2 || height < 2 || rgba.len() < expected {
        return;
    }
    let Ok(mut guard) = ACTIVE.lock() else {
        return;
    };
    let Some(share) = guard.as_mut() else {
        return;
    };
    let (mut dst_w, mut dst_h, fps) = share
        .target_cfg
        .lock()
        .map(|g| *g)
        .unwrap_or((1280, 720, 12));
    if height > width && dst_w > dst_h {
        std::mem::swap(&mut dst_w, &mut dst_h);
    }
    let now = Instant::now();
    let forced = share.force_next.swap(false, Ordering::AcqRel);
    let interval = Duration::from_millis(1000 / fps.max(1) as u64);
    if !forced && now.duration_since(share.last_pushed) < interval {
        return;
    }
    let hash = fast_sample_hash(rgba) ^ ((width as u64) << 32) ^ (height as u64);
    if !forced
        && share.last_hash == Some(hash)
        && now.duration_since(share.last_pushed) < Duration::from_millis(1_100)
    {
        return;
    }
    let yuv = rgba8_fit_bilinear_to_yuv_i420_scratch(
        rgba,
        width,
        height,
        dst_w,
        dst_h,
        &mut share.row_scratch,
        &mut share.x_lut,
    );
    share.last_hash = Some(hash);
    share.last_pushed = now;
    share.last_frame = Some(yuv.clone());
    if let Ok(mut slot) = share.latest.lock() {
        *slot = Some(yuv);
    }
    share.active.store(true, Ordering::Relaxed);
}

pub(crate) fn take_latest(
    latest: &Mutex<Option<YuvI420Frame>>,
    force_next: &AtomicBool,
) -> Option<YuvI420Frame> {
    if let Some(frame) = latest.lock().ok().and_then(|mut g| g.take()) {
        return Some(frame);
    }
    if force_next.swap(false, Ordering::AcqRel)
        && let Ok(guard) = ACTIVE.lock()
    {
        return guard.as_ref().and_then(|s| s.last_frame.clone());
    }
    None
}

pub fn mark_stopped() {
    if let Ok(guard) = ACTIVE.lock()
        && let Some(share) = guard.as_ref()
    {
        share.active.store(false, Ordering::Relaxed);
        share.ended.store(true, Ordering::Relaxed);
    }
}

pub(crate) fn stop(id: u64) {
    let removed = ACTIVE
        .lock()
        .ok()
        .and_then(|mut guard| guard.take_if(|s| s.id == id))
        .is_some();
    if removed && let Some(&(_, stop_fn)) = CAPTURE_HOOKS.get() {
        stop_fn();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn android_screen_sources_and_portrait_capture_work() {
        set_screen_size(1080, 2400);
        let list = sources();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].kind, ScreenSourceKind::Monitor);
        assert_eq!(list[0].detail, "1080x2400 · Primary");

        let latest = Arc::new(Mutex::new(None));
        let cfg = Arc::new(Mutex::new((1280, 720, 12)));
        let active = Arc::new(AtomicBool::new(false));
        let ended = Arc::new(AtomicBool::new(false));
        let force = Arc::new(AtomicBool::new(false));
        let id = start(
            Arc::clone(&latest),
            cfg,
            Arc::clone(&active),
            Arc::clone(&ended),
            Arc::clone(&force),
            1280,
            720,
        );
        ended.store(false, Ordering::Relaxed);
        let rgba = vec![128u8; 36 * 80 * 4];
        push_frame(&rgba, 36, 80);
        assert!(active.load(Ordering::Relaxed));
        let frame = take_latest(&latest, &force).unwrap();
        assert_eq!((frame.width, frame.height), (720, 1280));
        force.store(true, Ordering::Release);
        assert!(take_latest(&latest, &force).is_some());
        mark_stopped();
        assert!(ended.load(Ordering::Relaxed));
        stop(id);
    }
}
