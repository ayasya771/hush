use crate::{YuvI420Frame, rgba8_fit_bilinear_to_yuv_i420_scratch, sleep_interruptible};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

const SHOWN_AGAIN_AFTER: Duration = Duration::from_millis(1_000);
const LOOK_AGAIN: Duration = Duration::from_millis(100);

#[derive(Default)]
struct Picture {
    width: usize,
    height: usize,
    pixels: Vec<u8>,
}

struct Feed {
    newest: Option<Picture>,
    is_open: bool,
}

static FEED: Mutex<Feed> = Mutex::new(Feed {
    newest: None,
    is_open: false,
});
static NEWS: Condvar = Condvar::new();
static CLOSER: OnceLock<fn()> = OnceLock::new();

pub fn set_closer(closer: fn()) {
    let _ = CLOSER.set(closer);
}

pub fn close() {
    if let Some(closer) = CLOSER.get() {
        closer();
    }
}

pub fn opened() {
    if let Ok(mut feed) = FEED.lock() {
        *feed = Feed {
            newest: None,
            is_open: true,
        };
    }
}

pub fn closed() {
    if let Ok(mut feed) = FEED.lock() {
        *feed = Feed {
            newest: None,
            is_open: false,
        };
    }
    NEWS.notify_all();
}

pub fn offer(pixels: &[u8], width: usize, height: usize, stride: usize) {
    let Some(row) = width.checked_mul(4) else {
        return;
    };
    let Some(needed) = height
        .checked_sub(1)
        .and_then(|rows| stride.checked_mul(rows))
        .and_then(|off| off.checked_add(row))
    else {
        return;
    };
    if width < 2 || height < 2 || stride < row || pixels.len() < needed {
        return;
    }
    let mut picture = FEED
        .lock()
        .ok()
        .and_then(|mut feed| feed.newest.take())
        .unwrap_or_default();
    (picture.width, picture.height) = (width, height);
    picture.pixels.clear();
    for line in pixels.chunks(stride).take(height) {
        picture.pixels.extend_from_slice(&line[..row]);
    }
    if let Ok(mut feed) = FEED.lock()
        && feed.is_open
    {
        feed.newest = Some(picture);
        NEWS.notify_all();
    }
}

fn wait_for_picture() -> (Option<Picture>, bool) {
    let Ok(feed) = FEED.lock() else {
        return (None, false);
    };
    let waits = |feed: &mut Feed| feed.newest.is_none() && feed.is_open;
    match NEWS.wait_timeout_while(feed, LOOK_AGAIN, waits) {
        Ok((mut feed, _)) => (feed.newest.take(), feed.is_open),
        Err(_) => (None, false),
    }
}

fn fit(width: usize, height: usize, longest: usize) -> (usize, usize) {
    let side = width.max(height).max(1);
    let scale = |length: usize| (length * longest.min(side) / side).max(2) & !1;
    (scale(width), scale(height))
}

pub(crate) fn run(
    latest: &Mutex<Option<YuvI420Frame>>,
    wanted: &Mutex<(usize, usize, u8)>,
    active: &AtomicBool,
    ended: &AtomicBool,
    again: &AtomicBool,
    stop: &AtomicBool,
) {
    let (mut row_scratch, mut x_lut) = (Vec::new(), Vec::new());
    let mut newest = Picture::default();
    let mut shown_at: Option<Instant> = None;
    while !stop.load(Ordering::Relaxed) {
        let (news, is_open) = wait_for_picture();
        if !is_open {
            ended.store(true, Ordering::Relaxed);
            break;
        }
        let is_new = news.is_some();
        newest = news.unwrap_or(newest);
        let is_old = shown_at.is_none_or(|at| at.elapsed() >= SHOWN_AGAIN_AFTER);
        if newest.pixels.is_empty() || !(is_new || is_old || again.swap(false, Ordering::AcqRel)) {
            continue;
        }
        let began = Instant::now();
        let (width, height, fps) = wanted.lock().map_or((1_280, 720, 12), |wanted| *wanted);
        let (fit_width, fit_height) = fit(newest.width, newest.height, width.max(height));
        let frame = rgba8_fit_bilinear_to_yuv_i420_scratch(
            &newest.pixels,
            newest.width,
            newest.height,
            fit_width,
            fit_height,
            &mut row_scratch,
            &mut x_lut,
        );
        if let Ok(mut latest) = latest.lock() {
            *latest = Some(frame);
        }
        active.store(true, Ordering::Relaxed);
        shown_at = Some(began);
        let pause = Duration::from_millis(1_000 / u64::from(fps.max(1)));
        sleep_interruptible(pause.saturating_sub(began.elapsed()), stop);
    }
    active.store(false, Ordering::Relaxed);
    if !ended.load(Ordering::Relaxed) {
        close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_upright_phone_keeps_its_shape() {
        assert_eq!(fit(1_080, 2_400, 1_280), (576, 1_280));
        assert_eq!(fit(2_400, 1_080, 1_280), (1_280, 576));
        assert_eq!(fit(576, 1_280, 960), (432, 960));
        assert_eq!(fit(301, 203, 1_280), (300, 202));
    }

    #[test]
    fn the_screen_of_a_phone_is_shown_until_it_closes() {
        let latest = Mutex::new(None);
        let wanted = Mutex::new((1_280, 720, 30));
        let flags = [(); 4].map(|()| AtomicBool::new(false));
        let [active, ended, again, stop] = &flags;
        opened();
        let take = |limit_ms: u64| {
            let began = Instant::now();
            while began.elapsed() < Duration::from_millis(limit_ms) {
                if let Some(frame) = latest.lock().unwrap().take() {
                    let frame: YuvI420Frame = frame;
                    return Some((frame.width, frame.height, frame.y[0], began.elapsed()));
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            None
        };
        std::thread::scope(|scope| {
            scope.spawn(|| run(&latest, &wanted, active, ended, again, stop));
            let stride = 64 * 4 + 32;
            let picture = |light: u8| vec![light; stride * 128];
            offer(&picture(250), 64, 128, stride);
            let (width, height, light, _) = take(500).unwrap();
            assert_eq!((width, height), (64, 128));
            assert!(light > 200);
            let (_, _, light, after) = take(1_500).unwrap();
            assert!(light > 200 && after > Duration::from_millis(800));
            offer(&picture(5), 64, 128, stride);
            assert!(take(300).unwrap().2 < 60);
            offer(&picture(5)[..900], 64, 128, stride);
            assert!(take(300).is_none());
            offer(&picture(5), usize::MAX, 128, stride);
            assert!(take(100).is_none());
            closed();
        });
        assert!(ended.load(Ordering::Relaxed) && !active.load(Ordering::Relaxed));
    }
}