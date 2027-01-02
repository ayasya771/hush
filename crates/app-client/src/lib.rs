slint::include_modules!();

mod cleanup;
mod far_call;
mod host_line;
pub mod keystore;
mod passing_on;
pub mod protection;
mod screen;
pub mod share;
mod update;

pub use core_media::set_screen_turn_source;

use core_crypto::cpace_oquake::{
    CpaceOquakeAnswer, CpaceOquakeOffer, cpace_oquake_answer, cpace_oquake_confirm,
    cpace_oquake_offer, cpace_oquake_seal,
};
use core_crypto::oquake::DST_CPACEOQUAKE_P384_1024;
use core_crypto::pq_mlkem1024::OsEntropy;
use core_crypto::{
    MediaV3Header, ORG_REJOIN_SECRET_LEN, PIN_ALPHABET, PIN_LEN, PinCode, SessionKey,
    compute_slot_id, derive_organizer_rejoin, derive_room_peer_tag,
};
use core_dsp::{AudioCodecProfile, ThermalTier};
use core_group::v3::{
    HushMeeting, bind_public_context, open_key_package, open_welcome, seal_key_package,
    seal_welcome,
};
use core_media::picture_line::{NEAR, PictureLine, WHOLE_PICTURE};
use core_media::repair::{spares_for, spares_needed};
use core_media::{
    CameraCapture, CaptureTarget, EncodedVideoPacket, LockFreeAudioEngine, OpusMediaEncoder,
    OpusVoiceDecoder, OpusVoiceEncoder, ScreenCapture, ScreenSourceKind, SystemAudioCapture,
    VOICE_BUNDLE_TIER, VOICE_FRAME_SAMPLES, VideoDecodeWorker, VideoEncodeWorker, VideoProfile,
    VoicePacketBundler, VoicePacketUnpacker, VoicePlayout, can_switch_camera, frame_rms_f32,
    list_screen_sources, use_back_camera, wants_back_camera,
};
use core_net::chunk::{CHUNK_FRAME_TYPE, Chunk, Reassembler, Route, content_id, split_message};
use core_net::cookie::COOKIE_CHALLENGE_TYPE;
use core_net::far::{Invitation, is_public, minutes_now};
use core_net::hushv3::HUSH_BROADCAST;
use core_net::relay_link::{RelayLink, route_slot};
use core_net::wire::Wire;
use core_net::{
    CONTROL_MAGIC, CONTROL_MAGIC_V3, ControlSignal, MEDIA_KIND_COVER, MeetingSession, NetProfile,
    NetworkImpairment, PROTOCOL_VERSION, QualityTier, ReceiverTelemetry, RxLinkMonitor,
    TELEMETRY_INTERVAL, TrafficShapingConfig, WrongCode, bind_lan_discovery_udp,
    bind_udp_for_target,
    hushv3::{decode_v3_probe, encode_v3_update_needed},
    lan_announce_targets,
    qr::QrMatrix,
    relay_uri::{PrivacyMode, RelayProfileConfig, parse_relay_uri},
};
use far_call::Far;
use host_line::{HostLine, Load};
use passing_on::{PassingOn, pass_on};
use screen::{CallUi, CallView, PersonView, Picture};
use slint::{ModelRc, Timer, TimerMode, VecModel};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel};
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const LOCAL_SPEAK_HOLD: Duration = Duration::from_millis(260);
const REMOTE_SPEAK_HOLD: Duration = Duration::from_millis(280);
const SCREEN_AUDIO_HOLD: Duration = Duration::from_millis(320);
const CODE_COPIED_HOLD: Duration = Duration::from_millis(1_400);
#[cfg(not(target_os = "android"))]
const CLIPBOARD_CLEAR_LIMIT: Duration = Duration::from_secs(1);
const CAM_KEYFRAME_REQUEST_INTERVAL: Duration = Duration::from_millis(300);
const SCREEN_KEYFRAME_REQUEST_INTERVAL: Duration = Duration::from_millis(600);
const LAN_ROUTE_PATIENCE: Duration = Duration::from_millis(600);
const LAN_ROUNDS: u32 = 4;
const RELAY_ROUTE_PATIENCE: Duration = Duration::from_millis(3_000);
const RELAY_ROUNDS: u32 = 2;
const JOIN_CONFIRM_LIMIT: Duration = Duration::from_secs(12);
const LAN_JOIN_RETRIES_MS: [u64; 5] = [120, 200, 300, 400, 600];
const RELAY_JOIN_RETRIES_MS: [u64; 4] = [400, 700, 1_200, 2_000];
const FASTEST_CONFIRM_RETRY: Duration = Duration::from_millis(200);
const WELCOME_KEPT_FOR: Duration = Duration::from_secs(15);
const WELCOME_REPEAT_AFTER: Duration = Duration::from_millis(150);
const RETIRED_SLOT_GRACE: Duration = Duration::from_secs(5);
const MOST_COMMITS_KEPT: usize = 40;
const MOST_WAITING: usize = 64;
const LONGEST_ASK_GAP: Duration = Duration::from_secs(1);
const GOVERNOR_EVERY: Duration = Duration::from_millis(500);
const HEARD_RMS: f32 = 0.0035;
const MOST_PEOPLE: usize = 32;
const CALL_STACK: usize = 8 * 1024 * 1024;
const SPEAKER_MEMORY: Duration = Duration::from_secs(600);
const TALKING_TOGETHER: Duration = Duration::from_secs(2);
const CAMERA_TURN: Duration = Duration::from_secs(1);
const CAMERA_RESTS: u8 = 0x80;
const CAMERA_LIMIT_SHIFT: u32 = 3;
const CAMERA_LIMIT_MASK: u8 = 0x0f;
const QUIET_GROUP: usize = 5;
const BIG_GROUP: usize = 9;
const PIECES_KEPT_FOR: Duration = Duration::from_millis(600);
const MOST_PIECES_KEPT: usize = 600;
const MOST_WANTED: usize = 60;
const ECHO_EVERY: Duration = Duration::from_secs(1);
const WATCHFUL_ECHO_EVERY: Duration = Duration::from_millis(250);
const ECHOES_REMEMBERED: usize = 16;
const CLOCKS_DIFFER_MINUTES: u32 = 1_440;
const INVITATION_OVER: &str = "This invitation has ended. Ask for a new one.";
const NO_INVITATION: &str = "There is no invitation on the clipboard.";
const BAD_INVITATION: &str =
    "This invitation cannot be read. Copy all of it again, or update hush.";
const REPLY_NOT_HERE: &str =
    "This is a guest's reply. Paste it on the device that started the call.";
const WAITING_FOR_HOST: &str = "Waiting for your host to paste your reply...";
const ECHOES_TOGETHER: Duration = Duration::from_millis(200);
const STILL_CONNECTED: Duration = Duration::from_secs(4);
const COMMIT_REPEAT_AFTER: Duration = Duration::from_millis(400);
const COMMIT_MARGIN: Duration = Duration::from_millis(60);
const MOST_COMMITS_REPEATED: usize = 4;
const MOST_VOICE_FRAMES_HELD: u32 = 8;
const LEAST_PACKETS_TO_JUDGE_LOSS: u32 = 4;
const GOODBYE_COPIES: usize = 3;
const RELAY_EXPIRED_LAN_GRACE: Duration = Duration::from_millis(450);
const QUALITY_HOLD: Duration = Duration::from_secs(8);
const CALL_STEP: Duration = Duration::from_millis(3);
const VIEW_STEP: Duration = Duration::from_millis(15);
const ENDING_LIMIT: Duration = Duration::from_millis(400);
const DEFAULT_RELAY_ADDR: &str = "127.0.0.1:3478";
const LICENSE_VERSION: &str = "2027-01-01";
const LICENSE_TEXT: &str = include_str!("../../../LICENSE");
const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
static DIRECT_CONTROL_MESSAGE_ID: AtomicU32 = AtomicU32::new(1);
const UNKNOWN_PERMISSIONS: u32 = 4;
static MEDIA_PERMISSIONS: AtomicU32 = AtomicU32::new(UNKNOWN_PERMISSIONS);
static MEDIA_PERMISSION_NOTIFY: std::sync::Mutex<Option<PermissionNotice>> =
    std::sync::Mutex::new(None);
static MEDIA_PERMISSION_REQUEST: OnceLock<fn()> = OnceLock::new();
static CLIPBOARD_WRITER: OnceLock<fn(&str)> = OnceLock::new();
static CLIPBOARD_CLEARER: OnceLock<fn(&[String])> = OnceLock::new();
static CLIPBOARD_READER: OnceLock<fn() -> Option<String>> = OnceLock::new();
#[cfg(not(target_os = "android"))]
static CODE_CLIPBOARD: std::sync::Mutex<Option<arboard::Clipboard>> = std::sync::Mutex::new(None);
#[cfg(not(target_os = "android"))]
static CODE_CLEARING: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>> =
    std::sync::Mutex::new(None);
static PROFILE_ROOT_OVERRIDE: OnceLock<PathBuf> = OnceLock::new();
static CALL_LISTENER: OnceLock<fn(bool)> = OnceLock::new();
static SCREEN_ASKER: OnceLock<fn()> = OnceLock::new();
static DEEP_LINKS: std::sync::Mutex<VecDeque<String>> = std::sync::Mutex::new(VecDeque::new());
static PASTED_RELAY: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

#[cfg(test)]
use core_net::relay_link::relay_open_in_place;
#[cfg(test)]
use core_net::relay_link::relay_seal;
#[cfg(test)]
use std::borrow::Cow;

pub fn push_deep_link(uri: &str) {
    let clean = uri.trim();
    if !clean.is_empty()
        && clean.len() <= 2048
        && let Ok(mut queue) = DEEP_LINKS.lock()
    {
        if queue.len() >= 16 {
            queue.pop_front();
        }
        queue.push_back(clean.to_owned());
    }
}
static OPEN_CALLS: std::sync::Mutex<u32> = std::sync::Mutex::new(0);
static LAST_MEETING: std::sync::Mutex<Option<LastMeeting>> = std::sync::Mutex::new(None);

pub fn set_media_permission_state(camera: bool, microphone: bool) {
    let state = u32::from(camera) | (u32::from(microphone) << 1);
    let is_news = MEDIA_PERMISSIONS.swap(state, Ordering::AcqRel) != state;
    if is_news
        && let Ok(notify) = MEDIA_PERMISSION_NOTIFY.lock()
        && let Some(notify) = notify.as_ref()
    {
        notify(camera, microphone);
    }
}

pub fn set_media_permission_request(request: fn()) {
    let _ = MEDIA_PERMISSION_REQUEST.set(request);
}

pub fn request_media_permissions() {
    if let Some(request) = MEDIA_PERMISSION_REQUEST.get() {
        request();
    }
}

pub fn media_permission_state() -> Option<(bool, bool)> {
    if !cfg!(target_os = "android") {
        return None;
    }
    let state = MEDIA_PERMISSIONS.load(Ordering::Acquire);
    Some((state & 1 != 0, state & 2 != 0))
}

pub fn set_screen_asker(asker: fn()) {
    let _ = SCREEN_ASKER.set(asker);
}

#[cfg(target_os = "android")]
pub mod phone_screen {
    pub use core_media::phone_screen::{closed, offer, set_closer};

    pub fn opened() {
        core_media::phone_screen::opened();
        let window = super::UPDATE_WINDOW.lock().ok();
        let window = window.and_then(|window| window.clone());
        let shows = window.is_some_and(|window| {
            window
                .upgrade_in_event_loop(|ui| {
                    if super::OPEN_CALL.with_borrow(Option::is_some) {
                        ui.invoke_select_share_source(0, false, false);
                    } else {
                        core_media::phone_screen::close();
                    }
                })
                .is_ok()
        });
        if !shows {
            core_media::phone_screen::close();
        }
    }
}

pub fn set_call_listener(listener: fn(bool)) {
    let _ = CALL_LISTENER.set(listener);
}

fn count_calls(change: impl FnOnce(u32) -> u32) {
    let Ok(mut open) = OPEN_CALLS.lock() else {
        return;
    };
    let was_in_call = *open > 0;
    *open = change(*open);
    let in_call = *open > 0;
    if was_in_call != in_call
        && let Some(listener) = CALL_LISTENER.get()
    {
        listener(in_call);
    }
}

pub fn set_clipboard_writer(writer: fn(&str)) {
    let _ = CLIPBOARD_WRITER.set(writer);
}

pub fn set_clipboard_reader(reader: fn() -> Option<String>) {
    let _ = CLIPBOARD_READER.set(reader);
}

pub fn set_clipboard_clearer(clearer: fn(&[String])) {
    let _ = CLIPBOARD_CLEARER.set(clearer);
}

pub fn set_profile_root(path: PathBuf) {
    #[cfg(target_os = "android")]
    if let Some(parent) = path.parent() {
        update::set_download_dir(parent.join("cache").join("updates"));
    }
    let _ = PROFILE_ROOT_OVERRIDE.set(path);
}

#[cfg(target_os = "android")]
pub fn set_android_update(
    fetcher: fn(&str) -> Option<String>,
    downloader: fn(&str, &std::path::Path) -> bool,
    installer: fn(&std::path::Path) -> bool,
) {
    update::set_platform(fetcher, downloader, installer);
}

fn agreement_text() -> String {
    LICENSE_TEXT
        .lines()
        .map(|line| match line.strip_prefix('#') {
            Some(rest) => format!("**{}**", rest.trim_start_matches('#').trim()),
            None if line.trim().is_empty() => "\n\u{a0}\n".to_string(),
            None => line.to_string(),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn agreement_styled() -> slint::StyledText {
    let text = agreement_text();
    slint::StyledText::from_markdown(&text)
        .unwrap_or_else(|_| slint::StyledText::from_plain_text(&text))
}

fn resolve_relay_addr() -> Result<SocketAddr, String> {
    let default = DEFAULT_RELAY_ADDR
        .parse::<SocketAddr>()
        .expect("the default relay address parses");
    match std::env::var("HUSH_RELAY_ADDR") {
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Ok(default)
            } else {
                trimmed
                    .parse::<SocketAddr>()
                    .map_err(|_| format!("HUSH_RELAY_ADDR address is not valid: {trimmed}"))
            }
        }
        Err(_) => Ok(default),
    }
}

const RELAY_KEY_ERROR: &str = "HUSH_RELAY_KEY is invalid: expected 64 hexadecimal characters";

fn parse_relay_key(value: &str) -> Result<Option<[u8; 32]>, String> {
    let bytes = value.trim().as_bytes();
    if bytes.is_empty() {
        return Ok(None);
    }
    if bytes.len() != 64 {
        return Err(RELAY_KEY_ERROR.to_string());
    }
    let mut key = [0u8; 32];
    for (byte, pair) in key.iter_mut().zip(bytes.as_chunks::<2>().0) {
        let (Some(high), Some(low)) = (hex_nibble(pair[0]), hex_nibble(pair[1])) else {
            return Err(RELAY_KEY_ERROR.to_string());
        };
        *byte = (high << 4) | low;
    }
    Ok(Some(key))
}

fn read_relay_key() -> Result<Option<[u8; 32]>, String> {
    match std::env::var("HUSH_RELAY_KEY") {
        Ok(value) => parse_relay_key(&value),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(RELAY_KEY_ERROR.to_string()),
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn emit(lines: &[&str]) {
    use std::io::Write;
    let mut out = std::io::stdout();
    for line in lines {
        let _ = writeln!(out, "{line}");
    }
    let _ = out.flush();
}

#[cfg(windows)]
fn detach_console() {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn FreeConsole() -> i32;
    }
    unsafe {
        FreeConsole();
    }
}

#[cfg(target_os = "windows")]
fn setup_capture_watch(ui: &AppWindow) {
    use std::time::Instant;

    const VK_MENU: i32 = 0x12;
    const VK_SHIFT: i32 = 0x10;
    const VK_LWIN: i32 = 0x5B;
    const VK_RWIN: i32 = 0x5C;
    const VK_SNAPSHOT: i32 = 0x2C;
    const VK_S: i32 = 0x53;
    const VK_G: i32 = 0x47;
    const VK_R: i32 = 0x52;
    const CF_BITMAP: u32 = 2;
    const CF_DIB: u32 = 8;
    const CF_DIBV5: u32 = 17;
    const SCREENSHOT_APPS: &[&str] = &[
        "snippingtool.exe",
        "screenclippinghost.exe",
        "ms-screenclip.exe",
        "snipaste.exe",
        "sharex.exe",
        "greenshot.exe",
        "lightshot.exe",
        "flameshot.exe",
    ];
    const RECORDER_APPS: &[&str] = &[
        "obs64.exe",
        "obs32.exe",
        "streamlabs obs.exe",
        "bdcam.exe",
        "camtasiastudio.exe",
        "camtasiarecorder.exe",
        "screentogif.exe",
        "loom.exe",
        "action.exe",
        "fraps.exe",
        "twitchstudio.exe",
        "psr.exe",
        "ezvid.exe",
        "movavi screen recorder.exe",
        "screenrec.exe",
        "xsplit broadcaster.exe",
        "icecream screen recorder.exe",
    ];
    const SCREENSHOT_WARNING: &str = "Screenshots are blocked during a meeting";
    const RECORDING_WARNING: &str = "Screen recording is blocked during a meeting";

    #[repr(C)]
    struct ProcessEntry32W {
        dw_size: u32,
        cnt_usage: u32,
        th32_process_id: u32,
        th32_default_heap_id: usize,
        th32_module_id: u32,
        cnt_threads: u32,
        th32_parent_process_id: u32,
        pc_pri_class_base: i32,
        dw_flags: u32,
        sz_exe_file: [u16; 260],
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetAsyncKeyState(vk: i32) -> i16;
        fn GetClipboardSequenceNumber() -> u32;
        fn IsClipboardFormatAvailable(format: u32) -> i32;
        fn GetForegroundWindow() -> *mut core::ffi::c_void;
        fn GetWindowThreadProcessId(hwnd: *mut core::ffi::c_void, pid: *mut u32) -> u32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut core::ffi::c_void;
        fn QueryFullProcessImageNameW(
            handle: *mut core::ffi::c_void,
            flags: u32,
            buffer: *mut u16,
            size: *mut u32,
        ) -> i32;
        fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> *mut core::ffi::c_void;
        fn Process32FirstW(snapshot: *mut core::ffi::c_void, entry: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(snapshot: *mut core::ffi::c_void, entry: *mut ProcessEntry32W) -> i32;
        fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
    }

    fn key_down(vk: i32) -> bool {
        unsafe { (GetAsyncKeyState(vk) as u16 & 0x8000) != 0 }
    }

    fn key_pressed(vk: i32) -> bool {
        unsafe { (GetAsyncKeyState(vk) & 1) != 0 }
    }

    fn clipboard_image() -> bool {
        unsafe {
            IsClipboardFormatAvailable(CF_DIB) != 0
                || IsClipboardFormatAvailable(CF_DIBV5) != 0
                || IsClipboardFormatAvailable(CF_BITMAP) != 0
        }
    }

    fn foreground_process() -> Option<String> {
        unsafe {
            let hwnd = GetForegroundWindow();
            if hwnd.is_null() {
                return None;
            }
            let mut pid = 0u32;
            GetWindowThreadProcessId(hwnd, &mut pid);
            if pid == 0 {
                return None;
            }
            let handle = OpenProcess(0x1000, 0, pid);
            if handle.is_null() {
                return None;
            }
            let mut buffer = [0u16; 1024];
            let mut size = buffer.len() as u32;
            let ok = QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut size);
            CloseHandle(handle);
            if ok == 0 {
                return None;
            }
            let path = String::from_utf16_lossy(&buffer[..size as usize]);
            Some(
                path.rsplit(['\\', '/'])
                    .next()
                    .unwrap_or_default()
                    .to_ascii_lowercase(),
            )
        }
    }

    fn running_processes() -> Vec<String> {
        unsafe {
            let snapshot = CreateToolhelp32Snapshot(0x0000_0002, 0);
            if snapshot.is_null() || snapshot as isize == -1 {
                return Vec::new();
            }
            let mut entry: ProcessEntry32W = std::mem::zeroed();
            entry.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;
            let mut names = Vec::new();
            if Process32FirstW(snapshot, &mut entry) != 0 {
                loop {
                    let end = entry
                        .sz_exe_file
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.sz_exe_file.len());
                    if end > 0 {
                        names.push(
                            String::from_utf16_lossy(&entry.sz_exe_file[..end])
                                .to_ascii_lowercase(),
                        );
                    }
                    if Process32NextW(snapshot, &mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snapshot);
            names
        }
    }

    let ui_weak = ui.as_weak();
    let timer = Box::leak(Box::new(Timer::default()));
    let mut last_clipboard = unsafe { GetClipboardSequenceNumber() };
    let mut baseline: Option<Vec<String>> = None;
    let mut warn_until: Option<Instant> = None;
    let mut warn_text: &'static str = "";
    let mut tick: u32 = 0;
    timer.start(TimerMode::Repeated, Duration::from_millis(120), move || {
        let Some(ui) = ui_weak.upgrade() else { return };
        if ui.get_screen_mode() != 1 {
            baseline = None;
            warn_until = None;
            warn_text = "";
            last_clipboard = unsafe { GetClipboardSequenceNumber() };
            if !ui.get_capture_warning().as_str().is_empty() {
                ui.set_capture_warning("".into());
            }
            return;
        }
        if baseline.is_none() {
            baseline = Some(running_processes());
            last_clipboard = unsafe { GetClipboardSequenceNumber() };
        }
        let now = Instant::now();
        let mut screenshot = key_pressed(VK_SNAPSHOT);
        if !screenshot
            && key_pressed(VK_S)
            && key_down(VK_SHIFT)
            && (key_down(VK_LWIN) || key_down(VK_RWIN))
        {
            screenshot = true;
        }
        let sequence = unsafe { GetClipboardSequenceNumber() };
        if sequence != last_clipboard {
            last_clipboard = sequence;
            if clipboard_image() {
                screenshot = true;
            }
        }
        let win_down = key_down(VK_LWIN) || key_down(VK_RWIN);
        let alt_down = key_down(VK_MENU);
        let mut recording = win_down && alt_down && (key_pressed(VK_R) || key_pressed(VK_G));
        tick = tick.wrapping_add(1);
        if tick.is_multiple_of(8) {
            if let Some(name) = foreground_process() {
                if RECORDER_APPS.contains(&name.as_str()) {
                    recording = true;
                } else if SCREENSHOT_APPS.contains(&name.as_str()) {
                    screenshot = true;
                }
            }
            if !recording && let Some(baseline_names) = baseline.as_ref() {
                let running = running_processes();
                if running.iter().any(|name| {
                    RECORDER_APPS.contains(&name.as_str()) && !baseline_names.contains(name)
                }) {
                    recording = true;
                }
            }
        }
        if screenshot || recording {
            warn_text = if recording {
                RECORDING_WARNING
            } else {
                SCREENSHOT_WARNING
            };
            warn_until = Some(now + Duration::from_millis(3200));
        }
        let show = warn_until.is_some_and(|until| now < until);
        let desired = if show { warn_text } else { "" };
        if ui.get_capture_warning().as_str() != desired {
            ui.set_capture_warning(desired.into());
        }
    });
}

#[cfg(target_os = "windows")]
fn focus_window(window: &slint::Window) {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    let window_handle = window.window_handle();
    let Ok(handle) = window_handle.window_handle() else {
        return;
    };
    let RawWindowHandle::Win32(win32) = handle.as_raw() else {
        return;
    };
    #[link(name = "user32")]
    unsafe extern "system" {
        fn SetForegroundWindow(hwnd: *mut core::ffi::c_void) -> i32;
    }
    let hwnd = win32.hwnd.get() as *mut core::ffi::c_void;
    unsafe {
        SetForegroundWindow(hwnd);
    }
}

#[cfg(target_os = "macos")]
fn setup_capture_watch(ui: &AppWindow) {
    let ui_weak = ui.as_weak();
    let timer = Box::leak(Box::new(Timer::default()));
    let mut tick: u32 = 0;
    let mut warn_until: Option<Instant> = None;
    timer.start(TimerMode::Repeated, Duration::from_millis(120), move || {
        let Some(ui) = ui_weak.upgrade() else { return };
        if ui.get_screen_mode() != 1 {
            warn_until = None;
            if !ui.get_capture_warning().as_str().is_empty() {
                ui.set_capture_warning("".into());
            }
            return;
        }
        let now = Instant::now();
        tick = tick.wrapping_add(1);
        if tick.is_multiple_of(8) && protection::capture_detected_macos() {
            warn_until = Some(now + Duration::from_millis(3200));
        }
        let desired = if warn_until.is_some_and(|until| now < until) {
            "Screenshots and recording are blocked during a meeting"
        } else {
            ""
        };
        if ui.get_capture_warning().as_str() != desired {
            ui.set_capture_warning(desired.into());
        }
    });
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct LocalProfile {
    name: String,
    device_key: [u8; 32],
    dark_mode: bool,
    license_accepted: bool,
    zero_trace: bool,
    cbr_shaping: bool,
    relay_uri: Option<String>,
}

fn fresh_device_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    getrandom::fill(&mut key).expect("os csprng failure");
    key
}

fn profile_root() -> PathBuf {
    if let Some(root) = PROFILE_ROOT_OVERRIDE.get() {
        return root.join("hush");
    }
    let base = if cfg!(target_os = "windows") {
        std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."))
    } else if cfg!(target_os = "macos") {
        std::env::var_os("HOME")
            .map(|h| PathBuf::from(h).join("Library/Application Support"))
            .unwrap_or_else(|| PathBuf::from("."))
    } else {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
            .unwrap_or_else(|| PathBuf::from("."))
    };
    base.join("hush")
}

fn profile_file_path(selection: Option<&str>) -> PathBuf {
    let slug: String = selection
        .unwrap_or_default()
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '-' || *ch == '_')
        .take(48)
        .collect();
    let root = profile_root();
    if slug.is_empty() {
        root.join("profile.txt")
    } else {
        root.join(format!("profile_{slug}.txt"))
    }
}

fn selected_profile_path() -> PathBuf {
    let selection = std::env::args().skip(1).find(|value| {
        !value.starts_with('-') && !value.starts_with("hush://") && !value.trim().is_empty()
    });
    profile_file_path(selection.as_deref())
}

#[cfg(test)]
fn hex_key(key: &[u8; 32]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(64);
    for byte in key {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn unhex_key(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64 || !value.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (index, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn profile_body(profile: &LocalProfile) -> String {
    let device_sealed = keystore::seal_secret_hex("device", &profile.device_key)
        .map(|s| format!("device_sealed={s}\n"))
        .unwrap_or_default();
    let relay_sealed = profile
        .relay_uri
        .as_deref()
        .filter(|u| !u.is_empty())
        .and_then(|u| keystore::seal_secret_hex("relay", u.as_bytes()))
        .map(|s| format!("relay_sealed={s}\n"))
        .unwrap_or_default();
    format!(
        "name={}\ntheme={}\nzero_trace={}\ncbr_shaping={}\n{}{device_sealed}{relay_sealed}license={}\n",
        profile.name.replace(['\r', '\n'], " "),
        if profile.dark_mode { "dark" } else { "light" },
        u8::from(profile.zero_trace),
        u8::from(profile.cbr_shaping),
        "",
        if profile.license_accepted {
            LICENSE_VERSION
        } else {
            ""
        },
    )
}

#[cfg(unix)]
fn create_profile_dir(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true).mode(0o700).create(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn create_profile_dir(path: &Path) -> std::io::Result<()> {
    fs::create_dir_all(path)
}

#[cfg(unix)]
fn write_profile_temp(path: &Path, body: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    if let Err(error) = file.write_all(body.as_bytes()) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(error);
    }
    Ok(())
}

#[cfg(not(unix))]
fn write_profile_temp(path: &Path, body: &str) -> std::io::Result<()> {
    let result = fs::write(path, body);
    if result.is_err() {
        let _ = fs::remove_file(path);
    }
    result
}

fn save_profile(path: &Path, profile: &LocalProfile) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        create_profile_dir(parent)?;
    }
    let temporary = path.with_extension(format!("tmp{}", random_u32()));
    write_profile_temp(&temporary, &profile_body(profile))?;
    if let Err(error) = fs::rename(&temporary, path) {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    Ok(())
}

fn sync_pin_boxes(ui: &AppWindow, code: &str) {
    let chars: Vec<char> = code.chars().take(PIN_LEN).collect();
    let get_ch =
        |idx: usize| -> String { chars.get(idx).map(|c| c.to_string()).unwrap_or_default() };
    ui.set_pin_c0(get_ch(0).into());
    ui.set_pin_c1(get_ch(1).into());
    ui.set_pin_c2(get_ch(2).into());
    ui.set_pin_c3(get_ch(3).into());
    ui.set_pin_c4(get_ch(4).into());
    ui.set_pin_c5(get_ch(5).into());
    ui.set_pin_len(chars.len() as i32);
}

fn is_default_placeholder_name(s: &str) -> bool {
    let lower = s.trim().to_ascii_lowercase();
    if matches!(lower.as_str(), "" | "user" | "your name" | "participant") {
        return true;
    }
    lower.strip_prefix("user").is_some_and(|rest| {
        let rest = rest.trim();
        !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
    })
}

fn load_profile(path: &Path) -> LocalProfile {
    let raw = fs::read_to_string(path).unwrap_or_default();
    let mut profile = LocalProfile {
        name: String::new(),
        device_key: [0u8; 32],
        dark_mode: false,
        license_accepted: false,
        zero_trace: false,
        cbr_shaping: false,
        relay_uri: None,
    };
    let mut device = None;
    let mut device_sealed: Option<String> = None;
    let mut relay_sealed: Option<String> = None;
    for line in raw.lines() {
        if let Some(value) = line.strip_prefix("name=") {
            let value = value.trim();
            if !is_default_placeholder_name(value) {
                profile.name = value.chars().take(32).collect();
            }
        } else if let Some(value) = line.strip_prefix("theme=") {
            profile.dark_mode = value.trim().eq_ignore_ascii_case("dark");
        } else if let Some(value) = line.strip_prefix("zero_trace=") {
            profile.zero_trace = value.trim() == "1";
        } else if let Some(value) = line.strip_prefix("cbr_shaping=") {
            profile.cbr_shaping = value.trim() == "1";
        } else if let Some(value) = line.strip_prefix("device_sealed=") {
            device_sealed = Some(value.trim().to_string());
        } else if let Some(value) = line.strip_prefix("relay_sealed=") {
            relay_sealed = Some(value.trim().to_string());
        } else if let Some(value) = line.strip_prefix("device=") {
            device = unhex_key(value.trim());
        } else if let Some(value) = line.strip_prefix("license=") {
            profile.license_accepted = value.trim() == LICENSE_VERSION;
        }
    }
    if let Some(sealed) = device_sealed
        && let Some(bytes) = keystore::open_secret_hex("device", &sealed)
        && let Ok(key) = <[u8; 32]>::try_from(bytes.as_slice())
    {
        device = Some(key);
    }
    if let Some(sealed) = relay_sealed
        && let Some(bytes) = keystore::open_secret_hex("relay", &sealed)
        && let Ok(uri) = String::from_utf8(bytes.to_vec())
        && parse_relay_uri(&uri).is_ok()
    {
        profile.relay_uri = Some(uri);
    }
    profile.device_key = device.unwrap_or_else(fresh_device_key);
    let _ = core_crypto::memlock::lock_bytes(&profile.device_key);
    profile
}

fn name_initial(name: &str, is_local: bool) -> String {
    name.trim()
        .chars()
        .next()
        .map(|c| c.to_uppercase().collect::<String>())
        .unwrap_or_else(|| {
            if is_local {
                "Y".to_string()
            } else {
                "?".to_string()
            }
        })
}

fn populate_share_sources(ui: &AppWindow) {
    let mut screens = Vec::new();
    let mut windows = Vec::new();
    for src in list_screen_sources() {
        let is_window = match src.kind {
            ScreenSourceKind::Monitor => false,
            ScreenSourceKind::Window => true,
        };
        let list = if is_window {
            &mut windows
        } else {
            &mut screens
        };
        let idx = list.len() as i32;
        list.push(ShareSourceItem {
            id: src.id as i32,
            is_window,
            label: src.label.into(),
            detail: src.detail.into(),
            card_col: idx % 2,
            card_row: idx / 2,
        });
    }
    let selected = screens
        .first()
        .map(|source| (source.id, false))
        .or_else(|| windows.first().map(|source| (source.id, true)))
        .unwrap_or((-1, false));
    ui.set_share_selected_id(selected.0);
    ui.set_share_selected_is_window(selected.1);
    ui.set_share_screens_rows(screens.len().div_ceil(2) as i32);
    ui.set_share_windows_rows(windows.len().div_ceil(2) as i32);
    ui.set_share_screens(ModelRc::new(VecModel::from(screens)));
    ui.set_share_windows(ModelRc::new(VecModel::from(windows)));
}

struct PendingHostPake {
    responder: Option<CpaceOquakeAnswer>,
    pake_key: Option<SessionKey>,
    slot_id: [u8; 8],
    msg1: Vec<u8>,
    reply: Vec<u8>,
    early_package: Option<Vec<u8>>,
    created_at: Instant,
}

struct PendingGuestPake {
    initiator: Option<CpaceOquakeOffer>,
    pake_key: Option<SessionKey>,
    prs: Zeroizing<Vec<u8>>,
    slot_id: [u8; 8],
    room_id: u32,
    host_sender_id: u16,
}

struct LastMeeting {
    codes: Vec<Zeroizing<String>>,
    slot_id: [u8; 8],
    secret: Zeroizing<[u8; ORG_REJOIN_SECRET_LEN]>,
    invitation: Option<(Invitation, bool)>,
}

struct JoinRoute {
    slot_id: [u8; 8],
    secret: Zeroizing<Vec<u8>>,
}

struct JoinPlan {
    routes: Vec<JoinRoute>,
    step: usize,
    step_started: Instant,
    offer: ControlSignal,
    lan_message_id: u32,
    lan_sends: usize,
    next_lan_send: Instant,
    relay_sends: usize,
    next_relay_send: Instant,
    last_offer_sent: Instant,
}

struct JoinFinish {
    signals: [ControlSignal; 2],
    host: SocketAddr,
    answered_at: Instant,
    next_send: Instant,
    gap: Duration,
}

struct SentWelcome {
    slot_id: [u8; 8],
    signal: ControlSignal,
    first_sent: Instant,
    last_sent: Instant,
}

struct SentPiece {
    stream: u8,
    frame_id: u32,
    index: u16,
    sealed: Vec<u8>,
    at: Instant,
}

type PermissionNotice = Box<dyn Fn(bool, bool) + Send + Sync>;

#[derive(Zeroize, ZeroizeOnDrop)]
struct CallProfile {
    name: String,
    device_key: [u8; 32],
}

#[derive(Clone, Default)]
struct CallFlags {
    mic_muted: Arc<AtomicBool>,
    camera_on: Arc<AtomicBool>,
    sharing: Arc<AtomicBool>,
}

impl CallFlags {
    fn reset(&self) {
        for flag in [&self.mic_muted, &self.camera_on, &self.sharing] {
            flag.store(false, Ordering::Relaxed);
        }
    }
}

struct CallNetwork {
    socket: UdpSocket,
    relay_addr: SocketAddr,
    relay_key: Option<[u8; 32]>,
    hop2: Option<(SocketAddr, Option<[u8; 32]>)>,
    zero_trace: bool,
    cbr_shaping: bool,
}

enum CallStart {
    Host(PinCode),
    Guest(PinCode),
    Far(Box<Invitation>, bool),
}

enum CallCommand {
    Rename(String),
    Microphone { muted: bool },
    Camera { on: bool },
    SwitchCamera,
    ShareScreen { target: CaptureTarget, sound: bool },
    StopSharing,
    Invite { strangers: bool },
    TakeReply(String),
    ReplySent,
}

struct OpenCall {
    commands: Option<Sender<CallCommand>>,
    thread: Option<JoinHandle<()>>,
    flags: CallFlags,
    share_worker: Option<JoinHandle<bool>>,
    copied_codes: Vec<String>,
}

thread_local! {
    static INVITED: RefCell<Option<Invitation>> = const { RefCell::new(None) };
    static OPEN_CALL: RefCell<Option<OpenCall>> = const { RefCell::new(None) };
    static COPIED_NOTICE: Cell<u64> = const { Cell::new(0) };
}

struct ActiveRuntime {
    socket: Wire,
    lan_socket: Option<Wire>,
    configured_relay: SocketAddr,
    relay_link: RefCell<RelayLink>,
    relay_addr: SocketAddr,
    zero_trace: bool,
    cbr_shaping: bool,
    relay_session_sent: Option<Instant>,
    last_sfu_sub: Instant,
    last_tx_any: Instant,
    cover_seq: u32,
    has_relay_peers: bool,
    direct_peers: HashMap<u16, SocketAddr>,
    session: MeetingSession,
    v3: HushMeeting,
    is_group_host: bool,
    group_host: u16,
    last_silence: Option<Instant>,
    took_over_in_silence: bool,
    said_goodbye: HashSet<u16>,
    member_slot: [u8; 8],
    group_sas_dirty: bool,
    control_reassembler: Reassembler,
    pending_host_pakes: HashMap<u16, PendingHostPake>,
    pending_guest_pake: Option<PendingGuestPake>,
    joiner_awaiting_host_confirm: bool,
    join_plan: Option<JoinPlan>,
    join_finish: Option<JoinFinish>,
    sent_welcomes: HashMap<u16, SentWelcome>,
    recent_commits: VecDeque<(u32, ControlSignal, Instant)>,
    commits_repeated: HashMap<u16, (u32, Instant)>,
    early_commits: BTreeMap<u64, Vec<u8>>,
    retired_slots: Vec<([u8; 8], Instant)>,
    known_codes: Vec<Zeroizing<String>>,
    media_seen: HashMap<(u16, u8), u32>,
    relay_expired_at: Option<Instant>,
    relay_key: Option<[u8; 32]>,
    audio: Option<LockFreeAudioEngine>,
    opus_enc: OpusVoiceEncoder,
    voice_bundler: VoicePacketBundler,
    opus_decs: HashMap<u16, OpusVoiceDecoder>,
    voice_unpackers: HashMap<u16, VoicePacketUnpacker>,
    active_audio_profile: AudioCodecProfile,
    rx_monitor: RxLinkMonitor,
    net_sim: Option<NetworkImpairment>,
    tx_bytes_window: u64,
    last_tx_kbps: u32,
    screen_audio: Option<SystemAudioCapture>,
    screen_audio_enc: Option<OpusMediaEncoder>,
    opus_screen_decs: HashMap<u16, (OpusVoiceDecoder, u32)>,
    camera: Option<CameraCapture>,
    screen: Option<ScreenCapture>,
    cam_encode_worker: VideoEncodeWorker,
    screen_encode_worker: Option<VideoEncodeWorker>,
    cam_decode_worker: VideoDecodeWorker,
    screen_decode_worker: VideoDecodeWorker,
    active_profile: VideoProfile,
    active_screen_profile: VideoProfile,
    active_thermal: ThermalTier,
    cam_reassemblers: HashMap<u16, PictureLine>,
    screen_reassemblers: HashMap<u16, PictureLine>,
    picture_tiers: HashMap<(u16, u8), u8>,
    round_trips: HashMap<u16, Duration>,
    asked_echoes: VecDeque<(u32, Instant)>,
    echoes: Vec<(u16, [u8; 4], Instant)>,
    echoes_sent: Instant,
    repair_seq: [u32; 4],
    sent_pieces: VecDeque<SentPiece>,
    far: Far,
    began: Instant,
    camera_turn_ends: Instant,
    camera_rests: bool,
    remote_cam_rests: HashMap<u16, bool>,
    cameras_allowed: Option<usize>,
    host_line_is_full: bool,
    sent_bytes: std::cell::Cell<[u64; 2]>,
    load: Load,
    load_since: Instant,
    others_heard_me: Instant,
    host_line: HostLine,
    passing_on: PassingOn,
    remote_order: Vec<u16>,
    remote_cam_on: HashMap<u16, bool>,
    remote_screen_on: HashMap<u16, bool>,
    remote_cam_off_at: HashMap<u16, Instant>,
    remote_screen_off_at: HashMap<u16, Instant>,
    remote_cam_last_frame: HashMap<u16, Instant>,
    remote_screen_last_frame: HashMap<u16, Instant>,
    remote_last_pli: HashMap<(u16, u8), Instant>,
    pli_seq: u32,
    remote_muted: HashMap<u16, bool>,
    remote_names: HashMap<u16, String>,
    remote_tags: HashMap<u16, [u8; 8]>,
    remote_last_seen: HashMap<u16, Instant>,
    remote_audio_last_rx: HashMap<u16, Instant>,
    remote_speaking_until: HashMap<u16, Instant>,
    remote_screen_audio_until: HashMap<u16, Instant>,
    remote_last_spoke: HashMap<u16, Instant>,
    local_last_spoke: Instant,
    local_screen_audio_until: Instant,
    sticky_speaker: Option<u16>,
    cam_pkt_seq: u32,
    screen_pkt_seq: u32,
    audio_seq: u32,
    screen_audio_seq: u32,
    telemetry_seq: u32,
    meta_seq: u32,
    org_sync_seq: u32,
    meta_burst_remaining: u8,
    last_meta_burst: Instant,
    org_sync_wanted: bool,
    rx_bytes_window: u64,
    local_speaking_until: Instant,
    last_keyframe_force: Instant,
    last_governor_tick: Instant,
    quality_hold_until: Instant,
    last_register_ping: Instant,
    last_telemetry_send: Instant,
    last_meta_send: Instant,
    last_org_sync_send: Instant,
    last_view: Instant,
    shown_speaking: bool,
    shown_code: String,
    security_code_shown: bool,
    profile: Arc<CallProfile>,
    playout: VoicePlayout,
    media_packets_sent: [u32; 2],
}

fn enqueue_meeting_media(
    v3: &HushMeeting,
    session: &mut MeetingSession,
    media_kind: u8,
    stream_tier: u8,
    seq_num: u32,
    plaintext: &[u8],
) -> Result<(), core_group::v3::HushMeetingError> {
    let sealed =
        v3.seal_media_checked(session.room_id, stream_tier, media_kind, seq_num, plaintext)?;
    if matches!(media_kind, 1 | 7 | 9 | 10) {
        session.tx_queue.push_video(sealed);
    } else {
        session.tx_queue.push_audio(sealed);
    }
    Ok(())
}

impl ActiveRuntime {
    #[allow(clippy::too_many_arguments)]
    fn new(
        socket: Wire,
        lan_socket: Option<Wire>,
        relay_addr: SocketAddr,
        relay_link: RefCell<RelayLink>,
        relay_key: Option<[u8; 32]>,
        zero_trace: bool,
        cbr_shaping: bool,
        session: MeetingSession,
        v3: HushMeeting,
        is_group_host: bool,
        audio: Option<LockFreeAudioEngine>,
        opus_enc: OpusVoiceEncoder,
        cam_encode_worker: VideoEncodeWorker,
        active_profile: VideoProfile,
        active_screen_profile: VideoProfile,
        profile: Arc<CallProfile>,
        now: Instant,
    ) -> Self {
        count_calls(|open| open + 1);
        let past = now - Duration::from_secs(30);
        let mut member_slot = [0u8; 8];
        getrandom::fill(&mut member_slot).expect("os csprng failure");
        let group_host = if is_group_host {
            session.local_sender_id
        } else {
            HUSH_BROADCAST
        };
        Self {
            socket,
            lan_socket,
            configured_relay: relay_addr,
            relay_link,
            relay_addr,
            zero_trace,
            cbr_shaping,
            relay_session_sent: None,
            last_sfu_sub: past,
            last_tx_any: now,
            cover_seq: 0,
            has_relay_peers: false,
            direct_peers: HashMap::new(),
            session,
            v3,
            is_group_host,
            group_host,
            last_silence: None,
            took_over_in_silence: false,
            said_goodbye: HashSet::new(),
            member_slot,
            group_sas_dirty: false,
            control_reassembler: Reassembler::default(),
            pending_host_pakes: HashMap::new(),
            pending_guest_pake: None,
            joiner_awaiting_host_confirm: false,
            join_plan: None,
            join_finish: None,
            sent_welcomes: HashMap::new(),
            recent_commits: VecDeque::new(),
            commits_repeated: HashMap::new(),
            early_commits: BTreeMap::new(),
            retired_slots: Vec::new(),
            known_codes: Vec::new(),
            media_seen: HashMap::new(),
            relay_expired_at: None,
            relay_key,
            audio,
            opus_enc,
            voice_bundler: VoicePacketBundler::new(),
            opus_decs: HashMap::new(),
            voice_unpackers: HashMap::new(),
            active_audio_profile: AudioCodecProfile::select(2_400, 0),
            rx_monitor: RxLinkMonitor::new(now),
            net_sim: NetProfile::from_env().map(|p| NetworkImpairment::new(p, random_u32() as u64)),
            tx_bytes_window: 0,
            last_tx_kbps: 0,
            screen_audio: None,
            screen_audio_enc: None,
            opus_screen_decs: HashMap::new(),
            camera: None,
            screen: None,
            cam_encode_worker,
            screen_encode_worker: None,
            cam_decode_worker: VideoDecodeWorker::start(),
            screen_decode_worker: VideoDecodeWorker::start(),
            active_profile,
            active_screen_profile,
            active_thermal: ThermalTier::Nominal,
            cam_reassemblers: HashMap::new(),
            screen_reassemblers: HashMap::new(),
            picture_tiers: HashMap::new(),
            round_trips: HashMap::new(),
            asked_echoes: VecDeque::from([(0, past)]),
            echoes: Vec::new(),
            echoes_sent: past,
            repair_seq: [0; 4],
            sent_pieces: VecDeque::new(),
            far: Far::default(),
            began: now,
            camera_turn_ends: past,
            camera_rests: false,
            remote_cam_rests: HashMap::new(),
            cameras_allowed: None,
            host_line_is_full: false,
            sent_bytes: std::cell::Cell::default(),
            load: Load::default(),
            load_since: now,
            others_heard_me: past,
            host_line: HostLine::default(),
            passing_on: PassingOn::default(),
            remote_order: Vec::new(),
            remote_cam_on: HashMap::new(),
            remote_screen_on: HashMap::new(),
            remote_cam_off_at: HashMap::new(),
            remote_screen_off_at: HashMap::new(),
            remote_cam_last_frame: HashMap::new(),
            remote_screen_last_frame: HashMap::new(),
            remote_last_pli: HashMap::new(),
            pli_seq: 0,
            remote_muted: HashMap::new(),
            remote_names: HashMap::new(),
            remote_tags: HashMap::new(),
            remote_last_seen: HashMap::new(),
            remote_audio_last_rx: HashMap::new(),
            remote_speaking_until: HashMap::new(),
            remote_screen_audio_until: HashMap::new(),
            remote_last_spoke: HashMap::new(),
            local_last_spoke: past,
            local_screen_audio_until: past,
            sticky_speaker: None,
            cam_pkt_seq: 0,
            screen_pkt_seq: 0,
            audio_seq: 0,
            screen_audio_seq: 0,
            telemetry_seq: 0,
            meta_seq: 0,
            org_sync_seq: 0,
            meta_burst_remaining: 0,
            last_meta_burst: now,
            org_sync_wanted: false,
            rx_bytes_window: 0,
            local_speaking_until: now,
            last_keyframe_force: now,
            last_governor_tick: now,
            quality_hold_until: now,
            last_register_ping: now,
            last_telemetry_send: now,
            last_meta_send: now,
            last_org_sync_send: now,
            last_view: now - VIEW_STEP,
            shown_speaking: false,
            shown_code: String::new(),
            security_code_shown: false,
            profile,
            playout: VoicePlayout::new(),
            media_packets_sent: [0; 2],
        }
    }

    fn enqueue_sealed_media(
        &mut self,
        media_kind: u8,
        stream_tier: u8,
        seq_num: u32,
        plaintext: &[u8],
    ) -> Result<(), core_group::v3::HushMeetingError> {
        enqueue_meeting_media(
            &self.v3,
            &mut self.session,
            media_kind,
            stream_tier,
            seq_num,
            plaintext,
        )
    }

    fn note_code(&mut self, code: &str) {
        if !code.is_empty() && !self.known_codes.iter().any(|known| known.as_str() == code) {
            self.known_codes.push(Zeroizing::new(code.to_owned()));
        }
    }

    fn say_goodbye(&mut self) {
        let now = Instant::now();
        if self.session.live_key().is_some() {
            let introductions = if self.zero_trace {
                Vec::new()
            } else {
                far_call::introductions(self)
            };
            for (index, (there, letter)) in introductions.iter().enumerate() {
                let bye = [b"BYE", letter.as_slice()].concat();
                let seq = index as u32 + 2;
                if let Ok(bye) = self
                    .v3
                    .seal_media_checked(self.session.room_id, 0, 3, seq, &bye)
                {
                    for _ in 0..GOODBYE_COPIES {
                        send_datagram(&self.socket, &mut self.net_sim, &bye, *there, now);
                    }
                }
            }
            if (introductions.is_empty() || self.has_relay_peers)
                && let Ok(bye) = self.v3.seal_media_checked(
                    self.session.room_id,
                    0,
                    3,
                    introductions.len() as u32 + 2,
                    b"BYE",
                )
            {
                for _ in 0..GOODBYE_COPIES {
                    send_media_packet(self, &bye, now);
                }
            }
        }
        if !self.is_group_host || !self.remote_order.is_empty() {
            return;
        }
        let mut slots = Vec::from_iter(self.session.second_slot_id());
        if !self.took_over_in_silence {
            slots.extend(self.session.return_slot_ids());
            slots.extend(self.retired_slots.drain(..).map(|(slot_id, _)| slot_id));
            slots.extend(self.session.initial_slot_id());
            slots.extend(self.session.organizer_rejoin_slot_id());
        }
        for slot_id in slots {
            burn_slot(self, slot_id);
        }
    }

    fn remember_for_return(&mut self) {
        let Some((slot_id, secret)) = self.session.organizer_rejoin() else {
            return;
        };
        if self.session.live_key().is_none() || self.known_codes.is_empty() {
            return;
        }
        let Ok(mut last) = LAST_MEETING.lock() else {
            return;
        };
        let mut codes = match last.take() {
            Some(same) if same.slot_id == slot_id => same.codes,
            _ => Vec::new(),
        };
        for code in std::mem::take(&mut self.known_codes) {
            if !codes.contains(&code) {
                codes.push(code);
            }
        }
        *last = Some(LastMeeting {
            codes,
            slot_id,
            secret: Zeroizing::new(secret),
            invitation: far_call::way_back(self),
        });
    }
}

impl Drop for ActiveRuntime {
    fn drop(&mut self) {
        count_calls(|open| open.saturating_sub(1));
        self.say_goodbye();
        self.remember_for_return();
        self.relay_key.zeroize();
    }
}

impl Drop for OpenCall {
    fn drop(&mut self) {
        self.commands = None;
        clear_copied_codes(self.share_worker.take(), &self.copied_codes);
    }
}

fn tell_call(command: CallCommand) {
    OPEN_CALL.with_borrow(|call| {
        if let Some(commands) = call.as_ref().and_then(|call| call.commands.as_ref()) {
            let _ = commands.send(command);
        }
    });
}

fn remember_copied_code(code: &str) {
    OPEN_CALL.with_borrow_mut(|call| {
        if let Some(call) = call.as_mut()
            && !call.copied_codes.iter().any(|known| known == code)
        {
            call.copied_codes.push(code.to_owned());
        }
    });
}

fn was_copied_here(code: &str) -> bool {
    OPEN_CALL.with_borrow(|call| {
        call.as_ref()
            .is_some_and(|call| call.copied_codes.iter().any(|known| known == code))
    })
}

fn show_code_copied(ui: &AppWindow) {
    ui.set_code_copied(true);
    let notice = COPIED_NOTICE.get() + 1;
    COPIED_NOTICE.set(notice);
    let ui_weak = ui.as_weak();
    Timer::single_shot(CODE_COPIED_HOLD, move || {
        if COPIED_NOTICE.get() == notice
            && let Some(ui) = ui_weak.upgrade()
        {
            ui.set_code_copied(false);
        }
    });
}

fn random_u32() -> u32 {
    let mut b = [0u8; 4];
    getrandom::fill(&mut b).expect("os csprng failure");
    u32::from_be_bytes(b)
}

static UPDATE_WINDOW: std::sync::Mutex<Option<slint::Weak<AppWindow>>> =
    std::sync::Mutex::new(None);
static UPDATE_IN_PROGRESS: AtomicBool = AtomicBool::new(false);

pub fn publish_update(version: String, url: String, digest: String) {
    update::set_pending(version.clone(), url, digest);
    let Some(weak) = UPDATE_WINDOW.lock().ok().and_then(|weak| weak.clone()) else {
        return;
    };
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(ui) = weak.upgrade() {
            ui.set_update_available(true);
            ui.set_update_label(format!("Update to {version}").into());
        }
    });
}

fn spawn_update_check() {
    std::thread::spawn(|| {
        let Some((version, url, digest)) = update::check_release() else {
            return;
        };
        if !update::is_newer(&version, APP_VERSION) {
            return;
        }
        publish_update(version, url, digest);
    });
}

fn set_update_label(weak: &slint::Weak<AppWindow>, label: &str) {
    let weak = weak.clone();
    let label = label.to_string();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(ui) = weak.upgrade() {
            ui.set_update_label(label.into());
        }
    });
}

fn random_u16() -> u16 {
    let mut b = [0u8; 2];
    getrandom::fill(&mut b).expect("os csprng failure");
    u16::from_be_bytes(b).max(1)
}

fn active_code(ui: &AppWindow) -> slint::SharedString {
    let mutual = ui.get_mutual_pin();
    if mutual.is_empty() {
        ui.get_initial_pin()
    } else {
        mutual
    }
}

fn read_clipboard() -> String {
    #[cfg(not(target_os = "android"))]
    let text = arboard::Clipboard::new().and_then(|mut held| held.get_text());
    #[cfg(target_os = "android")]
    let text = CLIPBOARD_READER.get().and_then(|reader| reader()).ok_or(());
    text.unwrap_or_default()
}

fn with_clipboard(ui: &AppWindow, then: fn(&AppWindow, &str)) {
    let ui = ui.as_weak();
    std::thread::spawn(move || {
        let text = read_clipboard();
        let _ = ui.upgrade_in_event_loop(move |ui| then(&ui, &text));
    });
}

fn hand_out(ui: &AppWindow, text: &str, say_copied: fn(&AppWindow, bool)) {
    if cfg!(target_os = "android") {
        let text = text.to_owned();
        std::thread::spawn(move || share::share_code(&text));
        return;
    }
    if !copy_text_to_clipboard(text) {
        return;
    }
    remember_copied_code(text);
    say_copied(ui, true);
    let ui = ui.as_weak();
    Timer::single_shot(CODE_COPIED_HOLD, move || {
        if let Some(ui) = ui.upgrade() {
            say_copied(&ui, false);
        }
    });
}

fn tell_guest(ui: &AppWindow, is_error: bool, text: &str) {
    ui.set_status_is_error(is_error);
    ui.set_status_banner(text.into());
}

fn take_invitation(ui: &AppWindow, text: &str) -> bool {
    let Some(invitation) = Invitation::read(text) else {
        let problem = if text.contains("hush-reply:") {
            REPLY_NOT_HERE
        } else if text.contains("hush:") || text.contains("/hush/join/") {
            BAD_INVITATION
        } else {
            return false;
        };
        ui.set_join_pin_input("".into());
        sync_pin_boxes(ui, "");
        tell_guest(ui, true, problem);
        return true;
    };
    ui.set_join_pin_input("".into());
    sync_pin_boxes(ui, "");
    if invitation.ends_at.saturating_add(CLOCKS_DIFFER_MINUTES) <= minutes_now() {
        tell_guest(ui, true, INVITATION_OVER);
        return true;
    }
    tell_guest(ui, false, "");
    let asks = !invitation.drawers.is_empty();
    INVITED.set(Some(invitation));
    if asks {
        ui.set_far_state(1);
    } else {
        ui.invoke_join_far(false);
    }
    true
}

fn copy_text_to_clipboard(text: &str) -> bool {
    #[cfg(not(target_os = "android"))]
    {
        let Ok(mut held) = CODE_CLIPBOARD.lock() else {
            return false;
        };
        if held.is_none() {
            *held = arboard::Clipboard::new().ok();
        }
        held.as_mut()
            .is_some_and(|cb| set_private_clipboard_text(cb, text).is_ok())
    }
    #[cfg(target_os = "android")]
    {
        let Some(writer) = CLIPBOARD_WRITER.get() else {
            return false;
        };
        writer(text);
        true
    }
}

#[cfg(windows)]
fn set_private_clipboard_text(
    cb: &mut arboard::Clipboard,
    text: &str,
) -> Result<(), arboard::Error> {
    use arboard::SetExtWindows;
    cb.set().exclude_from_monitoring().text(text)
}

#[cfg(target_os = "macos")]
fn set_private_clipboard_text(
    cb: &mut arboard::Clipboard,
    text: &str,
) -> Result<(), arboard::Error> {
    use arboard::SetExtApple;
    cb.set().exclude_from_history().text(text)
}

#[cfg(all(
    unix,
    not(any(target_os = "macos", target_os = "android", target_os = "emscripten"))
))]
fn set_private_clipboard_text(
    cb: &mut arboard::Clipboard,
    text: &str,
) -> Result<(), arboard::Error> {
    use arboard::SetExtLinux;
    cb.set().exclude_from_history().text(text)
}

#[cfg(not(target_os = "android"))]
fn clear_if_copied(mut cb: arboard::Clipboard, codes: &[String]) {
    if let Ok(current) = cb.get_text()
        && codes.contains(&current)
    {
        let _ = cb.clear();
    }
}

fn clear_copied_codes(share_worker: Option<JoinHandle<bool>>, codes: &[String]) {
    #[cfg(not(target_os = "android"))]
    {
        if codes.is_empty() {
            return;
        }
        let codes = codes.to_vec();
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            if let Some(worker) = share_worker {
                let _ = worker.join();
            }
            let held = CODE_CLIPBOARD.lock().ok().and_then(|mut held| held.take());
            if let Some(cb) = held {
                clear_if_copied(cb, &codes);
            }
            let _ = done.send(());
        });
        if let Ok(mut clearing) = CODE_CLEARING.lock() {
            *clearing = Some(finished);
        }
    }
    #[cfg(target_os = "android")]
    {
        if let Some(worker) = share_worker {
            let _ = worker.join();
        }
        if !codes.is_empty()
            && let Some(clearer) = CLIPBOARD_CLEARER.get()
        {
            clearer(codes);
        }
    }
}

fn finish_clearing_codes() {
    #[cfg(not(target_os = "android"))]
    if let Some(clearing) = CODE_CLEARING.lock().ok().and_then(|mut last| last.take()) {
        let _ = clearing.recv_timeout(CLIPBOARD_CLEAR_LIMIT);
    }
}

fn bridge_voice_gaps(rt: &mut ActiveRuntime) {
    for (&peer_id, dec) in &mut rt.opus_decs {
        let source = (peer_id, 0);
        let Some(unpacker) = rt.voice_unpackers.get_mut(&peer_id) else {
            continue;
        };
        let runs_dry = rt.playout.runs_dry(source);
        if runs_dry {
            unpacker.skip_missing(rt.playout.concealed_frames(source));
        } else if rt.playout.is_silent(source) {
            unpacker.skip_missing(u32::MAX);
        } else {
            continue;
        }
        let held = unpacker.drain_playable(dec, 0);
        if held.is_empty() && runs_dry && rt.playout.may_conceal(source) {
            rt.playout.push_concealment(source, &dec.decode_plc_20ms());
        }
        for (pcm, _) in held {
            rt.playout.push(source, &pcm);
        }
    }
}

fn hear_voice(
    rt: &mut ActiveRuntime,
    peer_id: u16,
    stream_tier: u8,
    payload: &[u8],
    now: Instant,
) -> Vec<[f32; VOICE_FRAME_SAMPLES]> {
    rt.remote_audio_last_rx.insert(peer_id, now);
    if let std::collections::hash_map::Entry::Vacant(v) = rt.opus_decs.entry(peer_id)
        && let Ok(dec) = OpusVoiceDecoder::new()
    {
        v.insert(dec);
    }
    let unpacker = rt.voice_unpackers.entry(peer_id).or_default();
    unpacker.push_packet(stream_tier, payload);
    let Some(dec) = rt.opus_decs.get_mut(&peer_id) else {
        return Vec::new();
    };
    let hold = if rt.playout.is_silent((peer_id, 0)) {
        u32::MAX
    } else {
        MOST_VOICE_FRAMES_HELD
    };
    let mut frames = Vec::new();
    for (pcm, is_real) in unpacker.drain_playable(dec, hold) {
        if is_real {
            let rms = frame_rms_f32(&pcm);
            let tracker = rt.session.speakers.entry(peer_id).or_default();
            let _ = tracker.update_20ms(rms, 0.012);
            if rms > HEARD_RMS {
                rt.remote_speaking_until
                    .insert(peer_id, now + REMOTE_SPEAK_HOLD);
                rt.remote_last_spoke.insert(peer_id, now);
                rt.sticky_speaker = Some(peer_id);
            }
        }
        frames.push(pcm);
    }
    frames
}

fn crowd_factor(rt: &ActiveRuntime) -> u32 {
    ((1 + rt.remote_order.len()) as u32).div_ceil(8)
}

fn cameras_shown(people: usize) -> usize {
    match people {
        0..=9 => people,
        10..=16 => 6,
        _ => 4,
    }
}

fn steer_cameras(rt: &mut ActiveRuntime, now: Instant) {
    let people = 1 + rt.remote_order.len();
    if !rt.is_group_host {
        return;
    }
    if people < 3 || rt.has_relay_peers || rt.direct_peers.is_empty() {
        rt.host_line = HostLine::default();
        rt.host_line_is_full = false;
        rt.cameras_allowed = None;
        return;
    }
    let on_air = rt.remote_cam_on.values().filter(|&&on| on).count()
        + usize::from(now < rt.camera_turn_ends);
    let is_far = rt.direct_peers.values().any(|&addr| is_public(addr));
    let load = measured_load(rt, now);
    if rt
        .host_line
        .steer(cameras_shown(people), on_air, load, is_far, now)
        || rt.host_line.is_told_again(on_air)
    {
        rt.meta_burst_remaining = 3;
    }
    rt.cameras_allowed = rt.host_line.allowed();
    rt.host_line_is_full = rt.host_line.is_full(now);
}

fn measured_load(rt: &mut ActiveRuntime, now: Instant) -> Load {
    let time = now.duration_since(rt.load_since);
    if time >= GOVERNOR_EVERY * 4 / 5 {
        let [video, other] = rt.sent_bytes.replace([0; 2]);
        let kbps = |bytes: u64| bytes as f32 * 8.0 / time.as_millis() as f32;
        rt.load = Load {
            video_kbps: kbps(video),
            other_kbps: kbps(other),
        };
        rt.load_since = now;
    }
    rt.load
}

fn note_sent(rt: &ActiveRuntime, packet: &[u8]) {
    let is_video = matches!(packet.get(7), Some(1 | 7 | 9 | 10));
    let mut sent = rt.sent_bytes.get();
    sent[usize::from(!is_video)] += packet.len() as u64 + 28;
    rt.sent_bytes.set(sent);
}

fn loss_to_repair(rt: &ActiveRuntime) -> u16 {
    if rt.host_line_is_full {
        0
    } else {
        rt.session.rate_controller.line_loss_bps()
    }
}

fn camera_limit_code(limit: Option<usize>, line_is_full: bool) -> u8 {
    match limit {
        None => 0,
        Some(limit) if line_is_full && limit <= 4 => 11 + limit as u8,
        Some(limit) => 1 + limit.min(9) as u8,
    }
}

fn read_camera_limit(code: u8) -> (Option<usize>, bool) {
    match code {
        0 => (None, false),
        1..=10 => (Some(usize::from(code) - 1), false),
        _ => (Some(usize::from(code) - 11), true),
    }
}

fn take_camera_turn(rt: &mut ActiveRuntime, now: Instant) -> bool {
    let people = 1 + rt.remote_order.len();
    let shown = cameras_shown(people).min(rt.cameras_allowed.unwrap_or(people));
    let rank = |at: Option<&Instant>, id: u16| {
        let silent = at.map_or(SPEAKER_MEMORY, |&at| now.saturating_duration_since(at));
        let silent = if silent < TALKING_TOGETHER {
            Duration::ZERO
        } else {
            silent.min(SPEAKER_MEMORY)
        };
        (silent, id)
    };
    let waits_for_host = !rt.is_group_host
        && rt.v3.member_count() > 2
        && !rt.remote_tags.contains_key(&rt.group_host);
    let i_spoke = Some(&rt.others_heard_me).filter(|&&at| at >= rt.began);
    let me = rank(i_spoke, rt.session.local_sender_id);
    let is_on = |id: &u16| {
        let set = |flags: &HashMap<u16, bool>| flags.get(id).is_some_and(|&on| on);
        !rt.remote_tags.contains_key(id) || set(&rt.remote_cam_on) || set(&rt.remote_cam_rests)
    };
    let before_me = rt
        .remote_order
        .iter()
        .filter(|&id| is_on(id))
        .filter(|&&id| rank(rt.remote_last_spoke.get(&id), id) < me)
        .count();
    if !waits_for_host && (shown >= people || before_me < shown) {
        if now >= rt.camera_turn_ends {
            rt.cam_encode_worker.request_keyframe();
        }
        rt.camera_turn_ends = now + CAMERA_TURN;
    }
    let rests = now >= rt.camera_turn_ends;
    if rests != rt.camera_rests {
        rt.camera_rests = rests;
        rt.meta_burst_remaining = 3;
    }
    !rests
}

fn is_near(rt: &ActiveRuntime) -> bool {
    !rt.round_trips.is_empty() && rt.round_trips.values().all(|&time| time <= NEAR)
}

fn send_picture(rt: &mut ActiveRuntime, stream: u8, encoded: &EncodedVideoPacket, now: Instant) {
    let is_big = rt.remote_order.len() >= BIG_GROUP;
    let loss = if is_big || rt.is_group_host && rt.host_line.is_in_trouble(now) {
        0
    } else {
        loss_to_repair(rt)
    };
    let spares = spares_for(encoded, loss, is_near(rt));
    for piece in &encoded.chunks {
        let seq = if stream == 1 {
            &mut rt.cam_pkt_seq
        } else {
            &mut rt.screen_pkt_seq
        };
        *seq = seq.wrapping_add(1);
        let seq = *seq;
        let room_id = rt.session.room_id;
        let Ok(sealed) = rt
            .v3
            .seal_media_checked(room_id, encoded.tier, stream, seq, piece)
        else {
            continue;
        };
        if let (Some(id), Some(index)) = (piece.first_chunk(), piece[4..].first_chunk()) {
            rt.sent_pieces.push_back(SentPiece {
                stream,
                frame_id: u32::from_be_bytes(*id),
                index: u16::from_be_bytes(*index),
                sealed: sealed.clone(),
                at: now,
            });
        }
        rt.session.tx_queue.push_video(sealed);
    }
    let old = |sent: &SentPiece| now.duration_since(sent.at) > PIECES_KEPT_FOR;
    while rt.sent_pieces.len() > MOST_PIECES_KEPT || rt.sent_pieces.front().is_some_and(old) {
        rt.sent_pieces.pop_front();
    }
    let kind = if stream == 1 { 9 } else { 10 };
    for spare in spares {
        let seq = next_repair_seq(rt, usize::from(kind) - 9);
        let _ = rt.enqueue_sealed_media(kind, encoded.tier, seq, &spare);
    }
}

fn next_repair_seq(rt: &mut ActiveRuntime, index: usize) -> u32 {
    rt.repair_seq[index] = rt.repair_seq[index].wrapping_add(1);
    rt.repair_seq[index]
}

fn send_again(rt: &mut ActiveRuntime, to: u16, request: &[u8]) {
    let Some((&[stream, high, low], wanted)) = request.split_first_chunk() else {
        return;
    };
    if u16::from_be_bytes([high, low]) != rt.session.local_sender_id {
        return;
    }
    let there = rt.direct_peers.get(&to).filter(|_| rt.is_group_host);
    let (wanted, _) = wanted.as_chunks::<6>();
    for &[a, b, c, d, high, low] in wanted.iter().take(MOST_WANTED) {
        let (frame_id, index) = (
            u32::from_be_bytes([a, b, c, d]),
            u16::from_be_bytes([high, low]),
        );
        for sent in rt.sent_pieces.iter().filter(|sent| {
            sent.stream == stream
                && sent.frame_id == frame_id
                && (index == WHOLE_PICTURE || sent.index == index)
        }) {
            if let Some(&there) = there {
                note_sent(rt, &sent.sealed);
                let _ = rt.socket.send_to(&sent.sealed, there);
            } else {
                rt.session.tx_queue.push_video_first(sent.sealed.clone());
            }
        }
    }
}

fn measure_distance(rt: &mut ActiveRuntime, now: Instant) {
    if !rt.echoes.is_empty() && now.duration_since(rt.echoes_sent) >= ECHOES_TOGETHER {
        rt.echoes_sent = now;
        let mut packet = vec![1u8];
        for (peer_id, call, at) in rt.echoes.drain(..) {
            packet.extend(peer_id.to_be_bytes());
            packet.extend(call);
            packet.push(now.duration_since(at).as_millis().min(255) as u8);
        }
        let seq = next_repair_seq(rt, 2);
        let _ = rt.enqueue_sealed_media(11, 0, seq, &packet);
    }
    let every = if !rt.is_group_host || rt.cameras_allowed.is_none() {
        ECHO_EVERY * crowd_factor(rt).pow(2)
    } else if rt.host_line.is_watching(now) {
        WATCHFUL_ECHO_EVERY
    } else {
        ECHO_EVERY
    };
    let (last, asked_at) = rt.asked_echoes.back().copied().unwrap_or((0, now));
    if rt.session.live_key().is_some() && now.duration_since(asked_at) >= every {
        let call = last.wrapping_add(1);
        rt.asked_echoes.push_back((call, now));
        if rt.asked_echoes.len() > ECHOES_REMEMBERED {
            rt.asked_echoes.pop_front();
        }
        let mut packet = vec![0u8];
        packet.extend(call.to_be_bytes());
        let seq = next_repair_seq(rt, 2);
        let _ = rt.enqueue_sealed_media(11, 0, seq, &packet);
    }
}

fn hear_echo(rt: &mut ActiveRuntime, peer_id: u16, packet: &[u8], now: Instant) {
    match *packet {
        [0, a, b, c, d] if crowd_factor(rt) == 1 || peer_id == rt.group_host => {
            let [high, low] = peer_id.to_be_bytes();
            let seq = next_repair_seq(rt, 2);
            let _ = rt.enqueue_sealed_media(11, 0, seq, &[1, a, b, c, d, high, low]);
        }
        [0, a, b, c, d] if rt.echoes.len() < MOST_PEOPLE => {
            rt.echoes.push((peer_id, [a, b, c, d], now));
        }
        [1, a, b, c, d, high, low] => {
            note_round_trip(rt, peer_id, [high, low], [a, b, c, d], 0, now);
        }
        [1, ref answers @ ..] => {
            for &[high, low, a, b, c, d, held] in answers.as_chunks::<7>().0 {
                note_round_trip(rt, peer_id, [high, low], [a, b, c, d], held, now);
            }
        }
        _ => {}
    }
}

fn note_round_trip(
    rt: &mut ActiveRuntime,
    peer_id: u16,
    asked_by: [u8; 2],
    call: [u8; 4],
    held_ms: u8,
    now: Instant,
) {
    let call = u32::from_be_bytes(call);
    let asked = rt.asked_echoes.iter().find(|(asked, _)| *asked == call);
    let Some(&(_, asked_at)) = asked else { return };
    if u16::from_be_bytes(asked_by) != rt.session.local_sender_id {
        return;
    }
    let held = Duration::from_millis(u64::from(held_ms));
    let time = now.duration_since(asked_at).saturating_sub(held);
    if rt.is_group_host {
        rt.host_line.hear_delay(peer_id, time, now);
    }
    let known = rt.round_trips.entry(peer_id).or_insert(time);
    *known = known.mul_f32(0.7) + time.mul_f32(0.3);
}

fn pass_on_pictures(rt: &mut ActiveRuntime, now: Instant) {
    for stream in [1, 7] {
        let lines = if stream == 1 {
            &mut rt.cam_reassemblers
        } else {
            &mut rt.screen_reassemblers
        };
        let (mut ready, mut wanted) = (Vec::new(), Vec::new());
        for (&peer_id, line) in lines {
            let time = rt.round_trips.get(&peer_id).copied();
            ready.extend(line.ready(time, now).into_iter().map(|p| (peer_id, p)));
            wanted.push((peer_id, line.wanted(time, now)));
        }
        for (peer_id, (frame_id, picture)) in ready {
            let tier = *rt.picture_tiers.get(&(peer_id, stream)).unwrap_or(&1);
            let (worker, pause) = if stream == 1 {
                (&rt.cam_decode_worker, CAM_KEYFRAME_REQUEST_INTERVAL)
            } else {
                (&rt.screen_decode_worker, SCREEN_KEYFRAME_REQUEST_INTERVAL)
            };
            if worker.submit(peer_id, tier, frame_id, picture) {
                request_peer_keyframe(rt, peer_id, stream, pause, now);
            }
        }
        for (peer_id, wanted) in wanted.into_iter().filter(|(_, wanted)| !wanted.is_empty()) {
            let mut packet = vec![stream];
            packet.extend(peer_id.to_be_bytes());
            for (frame_id, index) in wanted.into_iter().take(MOST_WANTED) {
                packet.extend(frame_id.to_be_bytes());
                packet.extend(index.to_be_bytes());
            }
            let seq = next_repair_seq(rt, 3);
            let _ = rt.enqueue_sealed_media(12, 0, seq, &packet);
        }
    }
}

fn feed_speaker(rt: &mut ActiveRuntime, now: Instant) {
    let wanted = rt
        .audio
        .as_mut()
        .map_or(0, |audio| audio.wanted_playback_frames(now));
    for _ in 0..wanted {
        bridge_voice_gaps(rt);
        let (left, right) = rt.playout.next_stereo_frame();
        let mut mono = [0.0f32; VOICE_FRAME_SAMPLES];
        for ((m, &l), &r) in mono.iter_mut().zip(left.iter()).zip(right.iter()) {
            *m = (l + r) * 0.5;
        }
        rt.opus_enc.feed_render_20ms(&mono);
        if let Some(audio) = rt.audio.as_mut() {
            audio.push_playback_stereo(&left, &right);
        }
    }
}

fn send_through_relay(socket: &Wire, relay_link: &RefCell<RelayLink>, signal: &ControlSignal) {
    let mut link = relay_link.borrow_mut();
    let relay = link.relay();
    if let Ok(datagrams) = link.datagrams(signal, Instant::now()) {
        for datagram in datagrams {
            let _ = socket.send_to(&datagram, relay);
        }
    }
}

fn burn_slot(rt: &ActiveRuntime, slot_id: [u8; 8]) {
    let burn = ControlSignal::BurnSlot { slot_id };
    send_through_relay(&rt.socket, &rt.relay_link, &burn);
}

fn send_control(
    socket: &Wire,
    relay_link: &RefCell<RelayLink>,
    signal: &ControlSignal,
    dst: SocketAddr,
) {
    let relay = relay_link.borrow().relay();
    if dst == relay {
        send_through_relay(socket, relay_link, signal);
    } else {
        let message = signal.encode();
        if message.len() <= core_net::chunk::MAX_DATAGRAM_BYTES {
            let _ = socket.send_to(&message, dst);
            return;
        }
        let route = Route {
            slot_id: route_slot(signal),
            sender_id: relay_link.borrow().sender_id(),
            kind: message[4],
        };
        if let Ok(datagrams) = split_message(route, content_id(&message), None, &message) {
            for datagram in datagrams {
                let _ = socket.send_to(&datagram, dst);
            }
        }
    }
}

fn send_join_on_lan(socket: &Wire, sender_id: u16, message_id: u32, offer: &ControlSignal) {
    let message = offer.encode();
    let route = Route {
        slot_id: route_slot(offer),
        sender_id,
        kind: message[4],
    };
    let Ok(datagrams) = split_message(route, message_id, None, &message) else {
        return;
    };
    let targets = if cfg!(test) {
        Vec::new()
    } else {
        lan_announce_targets()
    };
    for target in targets {
        for datagram in &datagrams {
            let _ = socket.send_to(datagram, target);
        }
    }
}

fn join_routes(pin: &PinCode, device_key: &[u8; 32]) -> Vec<JoinRoute> {
    let mut routes = Vec::with_capacity(3);
    let mut add = |slot_id: [u8; 8], secret: &[u8]| {
        if !routes
            .iter()
            .any(|route: &JoinRoute| route.slot_id == slot_id)
        {
            routes.push(JoinRoute {
                slot_id,
                secret: Zeroizing::new(secret.to_vec()),
            });
        }
    };
    if let Ok(last) = LAST_MEETING.lock()
        && let Some(last) = last.as_ref()
        && last.codes.iter().any(|code| code.as_str() == pin.as_str())
    {
        add(last.slot_id, last.secret.as_slice());
    }
    add(compute_slot_id(pin), pin.as_str().as_bytes());
    let (slot_id, secret) = derive_organizer_rejoin(device_key, pin);
    add(slot_id, &secret);
    routes
}

fn start_join_step(
    rt: &mut ActiveRuntime,
    routes: Vec<JoinRoute>,
    step: usize,
    now: Instant,
) -> bool {
    let route = &routes[step % routes.len()];
    let sender_id = rt.session.local_sender_id;
    let public_context =
        bind_public_context(PROTOCOL_VERSION, &route.slot_id, sender_id, HUSH_BROADCAST);
    let mut rng = OsEntropy;
    let Ok((initiator, msg1)) = cpace_oquake_offer(&route.secret, &public_context, &[], &mut rng)
    else {
        return false;
    };
    rt.pending_guest_pake = Some(PendingGuestPake {
        initiator: Some(initiator),
        pake_key: None,
        prs: route.secret.clone(),
        slot_id: route.slot_id,
        room_id: 0,
        host_sender_id: HUSH_BROADCAST,
    });
    rt.joiner_awaiting_host_confirm = false;
    rt.relay_expired_at = None;
    rt.join_finish = None;
    let offer = ControlSignal::PakeInit {
        slot_id: route.slot_id,
        room_id: 0,
        sender_id,
        target_sender_id: HUSH_BROADCAST,
        payload: msg1,
    };
    rt.join_plan = Some(JoinPlan {
        routes,
        step,
        step_started: now,
        offer,
        lan_message_id: DIRECT_CONTROL_MESSAGE_ID.fetch_add(1, Ordering::Relaxed),
        lan_sends: 0,
        next_lan_send: now,
        relay_sends: 0,
        next_relay_send: now,
        last_offer_sent: now,
    });
    true
}

fn send_due_offers(rt: &mut ActiveRuntime, now: Instant) {
    let sender_id = rt.session.local_sender_id;
    let Some(plan) = rt.join_plan.as_mut() else {
        return;
    };
    let retry =
        |waits: &[u64], sends: usize| Duration::from_millis(waits[sends.min(waits.len() - 1)]);
    if now >= plan.next_lan_send {
        send_join_on_lan(&rt.socket, sender_id, plan.lan_message_id, &plan.offer);
        plan.next_lan_send = now + retry(&LAN_JOIN_RETRIES_MS, plan.lan_sends);
        plan.lan_sends += 1;
        plan.last_offer_sent = now;
    }
    if far_call::send_offer(rt, now) {
        return;
    }
    let Some(plan) = rt.join_plan.as_mut() else {
        return;
    };
    if now >= plan.next_relay_send {
        send_through_relay(&rt.socket, &rt.relay_link, &plan.offer);
        plan.next_relay_send = now + retry(&RELAY_JOIN_RETRIES_MS, plan.relay_sends);
        plan.relay_sends += 1;
        plan.last_offer_sent = now;
    }
}

fn drive_join(rt: &mut ActiveRuntime, now: Instant) -> Option<String> {
    if let Some(finish) = rt.join_finish.as_mut() {
        if now.duration_since(finish.answered_at) >= JOIN_CONFIRM_LIMIT {
            return Some("Call was missed".to_string());
        }
        if now >= finish.next_send {
            finish.gap = (finish.gap * 2).min(LONGEST_ASK_GAP);
            finish.next_send = now + finish.gap;
            for signal in &finish.signals {
                send_control(&rt.socket, &rt.relay_link, signal, finish.host);
            }
        }
        return None;
    }
    let plan = rt.join_plan.as_ref()?;
    let relay_answers = rt.relay_link.borrow().cookie().is_some();
    let (patience, rounds) = if relay_answers {
        (RELAY_ROUTE_PATIENCE, RELAY_ROUNDS)
    } else {
        (LAN_ROUTE_PATIENCE, LAN_ROUNDS)
    };
    let round = (plan.step / plan.routes.len()) as u32;
    if let Some(message) = far_call::gives_up(rt, now) {
        return Some(message.to_string());
    }
    let (patience, rounds) = match far_call::limit(rt) {
        Some(limit) => (limit, 1),
        None => (patience * (round + 1), rounds),
    };
    let relay_gave_up = rt
        .relay_expired_at
        .filter(|_| rt.far.guest.is_none())
        .is_some_and(|at| now.duration_since(at) >= RELAY_EXPIRED_LAN_GRACE);
    if relay_gave_up || now.duration_since(plan.step_started) >= patience {
        let plan = rt.join_plan.take()?;
        let next = plan.step + 1;
        if next >= plan.routes.len() * rounds as usize
            || !start_join_step(rt, plan.routes, next, now)
        {
            let message = match far_call::why_not(rt) {
                Some(why) => why,
                None if relay_gave_up => "Meeting ended",
                None => "Call was missed",
            };
            return Some(message.to_string());
        }
    }
    send_due_offers(rt, now);
    None
}

fn drain_udp_packets(socket: &Wire, buf: &mut [u8], out: &mut Vec<(Vec<u8>, SocketAddr)>) {
    for _ in 0..160 {
        match socket.recv_from(buf) {
            Ok((len, src)) => out.push((buf[..len].to_vec(), src)),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => break,
            Err(_) => {}
        }
    }
}

fn send_datagram(
    socket: &Wire,
    net_sim: &mut Option<NetworkImpairment>,
    pkt: &[u8],
    dst: SocketAddr,
    now: Instant,
) {
    if let Some(sim) = net_sim {
        let _ = sim.enqueue(pkt.to_vec(), dst, now);
    } else {
        let _ = socket.send_to(pkt, dst);
    }
}

#[cfg(test)]
fn seal_relay_packet(relay_key: Option<[u8; 32]>, pkt: &[u8]) -> Cow<'_, [u8]> {
    match relay_key {
        Some(key) => Cow::Owned(relay_seal(&key, pkt)),
        None => Cow::Borrowed(pkt),
    }
}

#[cfg(test)]
fn open_relay_packet(
    relay_key: Option<[u8; 32]>,
    configured_relay: SocketAddr,
    src: SocketAddr,
    mut pkt: Vec<u8>,
) -> Option<Vec<u8>> {
    match relay_key {
        Some(key) if src == configured_relay => {
            let len = relay_open_in_place(&key, &mut pkt)?;
            pkt.truncate(len);
            Some(pkt)
        }
        _ => Some(pkt),
    }
}

fn media_targets(rt: &ActiveRuntime) -> Vec<SocketAddr> {
    let mut targets = Vec::with_capacity(rt.direct_peers.len() + 1);
    if rt.direct_peers.is_empty() || rt.has_relay_peers {
        targets.push(rt.relay_addr);
    }
    for &dst in rt.direct_peers.values() {
        if !targets.contains(&dst) {
            targets.push(dst);
        }
    }
    targets
}

fn send_media_packet(rt: &mut ActiveRuntime, pkt: &[u8], now: Instant) {
    rt.last_tx_any = now;
    rt.tx_bytes_window = rt.tx_bytes_window.saturating_add((pkt.len() + 28) as u64);
    for dst in media_targets(rt) {
        note_sent(rt, pkt);
        if dst == rt.relay_addr {
            let sealed = rt.relay_link.borrow().wrap_outbound(pkt);
            send_datagram(&rt.socket, &mut rt.net_sim, &sealed, dst, now);
        } else {
            send_datagram(&rt.socket, &mut rt.net_sim, pkt, dst, now);
        }
    }
}

fn forward_lan_media(rt: &ActiveRuntime, sender_id: u16, src: SocketAddr, pkt: &[u8]) {
    if !rt.is_group_host || rt.direct_peers.is_empty() {
        return;
    }
    for (&peer_id, &dst) in &rt.direct_peers {
        if peer_id != sender_id && dst != src {
            note_sent(rt, pkt);
            let _ = rt.socket.send_to(pkt, dst);
        }
    }
    if rt.has_relay_peers && src != rt.relay_addr {
        let sealed = rt.relay_link.borrow().wrap_outbound(pkt);
        let _ = rt.socket.send_to(&sealed, rt.relay_addr);
    }
}

fn encode_peer_meta(
    cam_on: bool,
    screen_on: bool,
    mic_muted: bool,
    epoch: u64,
    peer_tag: [u8; 8],
    name: &str,
) -> Vec<u8> {
    let trimmed = name.trim();
    let display = if is_default_placeholder_name(trimmed) {
        ""
    } else {
        trimmed
    };
    let name_bytes = display.as_bytes();
    let take_len = name_bytes.len().min(48);
    let flags = u8::from(cam_on) | (u8::from(screen_on) << 1) | (u8::from(mic_muted) << 2);
    let mut out = Vec::with_capacity(17 + take_len);
    out.push(flags);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&peer_tag);
    out.extend_from_slice(&name_bytes[..take_len]);
    out
}

fn decode_peer_meta(payload: &[u8]) -> Option<(bool, bool, bool, u64, [u8; 8], String)> {
    if payload.len() < 17 {
        return None;
    }
    let flags = payload[0];
    let cam_on = (flags & 0x01) != 0;
    let screen_on = (flags & 0x02) != 0;
    let mic_muted = (flags & 0x04) != 0;
    let epoch = u64::from_be_bytes(payload[1..9].try_into().ok()?);
    let peer_tag: [u8; 8] = payload[9..17].try_into().ok()?;
    let name = String::from_utf8_lossy(&payload[17..]);
    let name = name.trim();
    let clean = if is_default_placeholder_name(name) {
        String::new()
    } else {
        name.chars().take(64).collect()
    };
    Some((cam_on, screen_on, mic_muted, epoch, peer_tag, clean))
}

fn encode_org_rejoin_meta(
    slot: [u8; 8],
    secret: [u8; ORG_REJOIN_SECRET_LEN],
) -> [u8; 8 + ORG_REJOIN_SECRET_LEN] {
    let mut out = [0u8; 8 + ORG_REJOIN_SECRET_LEN];
    out[0..8].copy_from_slice(&slot);
    out[8..8 + ORG_REJOIN_SECRET_LEN].copy_from_slice(&secret);
    out
}

fn decode_org_rejoin_meta(payload: &[u8]) -> Option<([u8; 8], [u8; ORG_REJOIN_SECRET_LEN])> {
    if payload.len() < 8 + ORG_REJOIN_SECRET_LEN {
        return None;
    }
    Some((
        payload[..8].try_into().ok()?,
        payload[8..8 + ORG_REJOIN_SECRET_LEN].try_into().ok()?,
    ))
}

fn is_slot_leader(rt: &ActiveRuntime) -> bool {
    rt.pending_guest_pake.is_none()
        && rt
            .remote_order
            .first()
            .is_none_or(|&id| id >= rt.session.local_sender_id)
}

fn request_screen_keyframes(rt: &mut ActiveRuntime) {
    if let Some(ref scr_enc) = rt.screen_encode_worker {
        scr_enc.request_keyframe();
    }
    if let Some(ref scr) = rt.screen {
        scr.request_refresh();
    }
}

fn request_keyframes(rt: &mut ActiveRuntime) {
    rt.cam_encode_worker.request_keyframe();
    request_screen_keyframes(rt);
}

fn maybe_force_keyframe(rt: &mut ActiveRuntime, now: Instant) {
    if now.duration_since(rt.last_keyframe_force) >= Duration::from_millis(1200) {
        request_keyframes(rt);
        rt.last_keyframe_force = now;
    }
}

fn request_peer_keyframe(
    rt: &mut ActiveRuntime,
    peer_id: u16,
    stream_kind: u8,
    min_interval: Duration,
    now: Instant,
) {
    let can_send = rt
        .remote_last_pli
        .get(&(peer_id, stream_kind))
        .is_none_or(|&t| now.duration_since(t) >= min_interval);
    if can_send {
        rt.remote_last_pli.insert((peer_id, stream_kind), now);
        rt.pli_seq = rt.pli_seq.wrapping_add(1);
        let _ = rt.enqueue_sealed_media(8, 0, rt.pli_seq, &[stream_kind]);
    }
}

fn local_media_flags(rt: &ActiveRuntime, cam_enabled: bool, scr_enabled: bool) -> (bool, bool) {
    let scr_live = scr_enabled && rt.screen.is_some();
    (cam_enabled, scr_live)
}

fn send_peer_meta_now(
    rt: &mut ActiveRuntime,
    cam_on: bool,
    screen_on: bool,
    mic_muted: bool,
    device_key: &[u8; 32],
    name: &str,
) {
    if rt.session.live_key().is_none() {
        return;
    }
    rt.meta_seq = rt.meta_seq.wrapping_add(1);
    let peer_tag = derive_room_peer_tag(device_key, rt.session.room_id);
    let rests = cam_on && rt.camera_rests;
    let mut payload = encode_peer_meta(
        cam_on && !rests,
        screen_on,
        mic_muted,
        rt.session.epoch(),
        peer_tag,
        name,
    );
    payload[0] |= if rests { CAMERA_RESTS } else { 0 };
    if rt.is_group_host {
        let code = camera_limit_code(rt.cameras_allowed, rt.host_line_is_full);
        payload[0] |= code << CAMERA_LIMIT_SHIFT;
    }
    let _ = rt.enqueue_sealed_media(4, 0, rt.meta_seq, &payload);
}

fn send_local_meta(rt: &mut ActiveRuntime, cam_on: bool, screen_on: bool, mic_muted: bool) {
    let profile = Arc::clone(&rt.profile);
    let (cam_live, scr_live) = local_media_flags(rt, cam_on, screen_on);
    send_peer_meta_now(
        rt,
        cam_live,
        scr_live,
        mic_muted,
        &profile.device_key,
        &profile.name,
    );
}

fn announce_soon(rt: &mut ActiveRuntime) {
    rt.meta_burst_remaining = 3;
    rt.org_sync_wanted = true;
}

fn send_org_rejoin_now(rt: &mut ActiveRuntime) {
    if !rt.is_group_host || rt.session.live_key().is_none() {
        return;
    }
    let Some((org_slot, org_secret)) = rt.session.organizer_rejoin() else {
        return;
    };
    rt.org_sync_seq = rt.org_sync_seq.wrapping_add(1);
    let payload = encode_org_rejoin_meta(org_slot, org_secret);
    let _ = rt.enqueue_sealed_media(5, 0, rt.org_sync_seq, &payload);
}

fn rotate_organizer_rejoin(rt: &mut ActiveRuntime) {
    let Some((old_slot, _)) = rt.session.organizer_rejoin() else {
        return;
    };
    let mut slot = [0u8; 8];
    let mut secret = [0u8; ORG_REJOIN_SECRET_LEN];
    if getrandom::fill(&mut slot).is_err() || getrandom::fill(&mut secret).is_err() {
        return;
    }
    if slot == old_slot {
        slot[0] ^= 1;
    }
    rt.session.set_organizer_rejoin(slot, secret);
    burn_slot(rt, old_slot);
    register_active_slots(rt);
    send_org_rejoin_now(rt);
}

fn register_slot(
    socket: &Wire,
    relay_link: &RefCell<RelayLink>,
    slot_id: [u8; 8],
    room_id: u32,
    sender_id: u16,
) {
    let reg = ControlSignal::RegisterSlot {
        slot_id,
        room_id,
        sender_id,
        version: PROTOCOL_VERSION,
    };
    send_through_relay(socket, relay_link, &reg);
}

fn register_active_slots(rt: &ActiveRuntime) {
    let room_id = rt.session.room_id;
    let sender_id = rt.session.local_sender_id;
    let slots = if rt.is_group_host {
        let mut slots = rt.session.return_slot_ids();
        slots.extend(rt.session.organizer_rejoin_slot_id());
        slots.extend(rt.session.code_slot_to_register());
        slots
    } else {
        vec![rt.member_slot]
    };
    for slot_id in slots {
        register_slot(&rt.socket, &rt.relay_link, slot_id, room_id, sender_id);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Departure {
    Goodbye,
    Silence,
}

fn next_group_host(roster: &[u16], local: u16, present: &[u16]) -> Option<u16> {
    roster
        .iter()
        .copied()
        .filter(|id| *id == local || present.contains(id))
        .min()
}

fn hand_over_hosting(rt: &mut ActiveRuntime, leaving: u16, how: Departure, now: Instant) {
    if rt.group_host != leaving {
        return;
    }
    let Ok(roster) = rt.v3.member_sender_ids() else {
        return;
    };
    let recent = |at: &Instant| now.duration_since(*at) < STILL_CONNECTED;
    let mut present = rt.remote_order.clone();
    if how == Departure::Silence {
        present.retain(|id| rt.remote_last_seen.get(id).is_some_and(recent));
        let others_were_here =
            !rt.remote_order.is_empty() || rt.last_silence.as_ref().is_some_and(recent);
        if present.is_empty() && others_were_here {
            return;
        }
    }
    let local = rt.session.local_sender_id;
    if let Some(next) = next_group_host(&roster, local, &present) {
        rt.group_host = next;
        rt.is_group_host = next == local;
        far_call::meet_introduced(rt, now);
        rt.host_line = HostLine::default();
        rt.host_line_is_full = false;
        rt.sent_bytes.set([0; 2]);
        rt.load_since = now;
        rt.took_over_in_silence = rt.is_group_host && how == Departure::Silence;
        if rt.is_group_host {
            rt.org_sync_wanted = true;
        }
    }
}

fn keep_code_for_return(rt: &mut ActiveRuntime, now: Instant) {
    for slot_id in rt.session.keep_code_for_return(now) {
        rt.retired_slots.push((slot_id, now));
    }
    let known: Vec<PinCode> = rt
        .known_codes
        .iter()
        .filter_map(|code| PinCode::parse(code.as_str()).ok())
        .collect();
    for pin in known {
        for slot_id in rt.session.keep_pin_for_return(pin, now) {
            rt.retired_slots.push((slot_id, now));
        }
    }
}

fn remove_absent_members(rt: &mut ActiveRuntime, tell_them: bool, now: Instant) {
    let Ok(roster) = rt.v3.member_sender_ids() else {
        return;
    };
    let local = rt.session.local_sender_id;
    let mut changed = false;
    for id in roster {
        if id == local || rt.remote_order.contains(&id) {
            continue;
        }
        let Ok(commit) = rt.v3.remove_sender(id) else {
            continue;
        };
        changed = true;
        if tell_them || !rt.remote_order.is_empty() {
            let slot_id = rt
                .session
                .second_slot_id()
                .or_else(|| rt.session.initial_slot_id())
                .unwrap_or([0; 8]);
            spread_group_commit(rt, slot_id, commit, Some(id));
        }
    }
    if changed {
        adopt_group_code_key(rt, false, now);
        rt.group_sas_dirty = true;
        rotate_organizer_rejoin(rt);
    }
}

fn publish_group_sas(rt: &mut ActiveRuntime, ui: &CallUi) {
    let slot_epoch = rt.v3.epoch().unwrap_or_default().to_be_bytes();
    if let Ok((line_1, line_2)) =
        rt.v3
            .bound_security_code(rt.session.room_id, &slot_epoch, PROTOCOL_VERSION)
    {
        rt.security_code_shown = true;
        ui.update(move |ui| {
            ui.set_security_code_line_1(line_1.into());
            ui.set_security_code_line_2(line_2.into());
        });
    }
}

fn align_group_roster(rt: &mut ActiveRuntime, before: &[u16]) {
    let Ok(members) = rt.v3.member_sender_ids() else {
        return;
    };
    let now = Instant::now();
    let local = rt.session.local_sender_id;
    for &peer_id in members
        .iter()
        .filter(|id| **id != local && !before.contains(id))
    {
        rt.said_goodbye.remove(&peer_id);
        rt.session.note_sender_id(peer_id);
        insert_remote_peer_sorted(rt, peer_id);
        rt.remote_last_seen.entry(peer_id).or_insert(now);
    }
    let stale: Vec<u16> = rt
        .remote_order
        .iter()
        .copied()
        .filter(|id| !members.contains(id))
        .collect();
    for peer_id in stale {
        remove_remote_peer(rt, peer_id, Departure::Goodbye);
    }
    rt.session.sync_participant_count(1 + rt.remote_order.len());
}

fn adopt_group_code_key(rt: &mut ActiveRuntime, activate: bool, now: Instant) {
    let Ok(code_key) = rt.v3.meeting_code_key() else {
        return;
    };
    let changed = if activate && rt.session.live_key().is_none() {
        rt.session.open_live_session(code_key, now)
    } else {
        rt.session.adopt_group_key(code_key)
    };
    if let Ok(Some(old_slot)) = changed
        && rt.session.return_pin(&old_slot).is_none()
    {
        rt.retired_slots.push((old_slot, now + RETIRED_SLOT_GRACE));
    }
    register_active_slots(rt);
}

fn burn_retired_slots(rt: &mut ActiveRuntime, now: Instant) {
    let mut due = Vec::new();
    rt.retired_slots.retain(|&(slot_id, at)| {
        if now >= at {
            due.push(slot_id);
        }
        now < at
    });
    for slot_id in due {
        burn_slot(rt, slot_id);
    }
}

fn spread_group_commit(
    rt: &mut ActiveRuntime,
    slot_id: [u8; 8],
    payload: Vec<u8>,
    exclude: Option<u16>,
) {
    let signal = ControlSignal::Commit {
        slot_id,
        room_id: rt.session.room_id,
        sender_id: rt.session.local_sender_id,
        target_sender_id: HUSH_BROADCAST,
        payload,
    };
    send_through_relay(&rt.socket, &rt.relay_link, &signal);
    for (&peer_id, &dst) in &rt.direct_peers {
        if Some(peer_id) != exclude {
            send_control(&rt.socket, &rt.relay_link, &signal, dst);
        }
    }
    let replaced_epoch = (rt.v3.epoch().unwrap_or_default() as u32).wrapping_sub(1);
    rt.recent_commits
        .push_back((replaced_epoch, signal, Instant::now()));
    if rt.recent_commits.len() > MOST_COMMITS_KEPT {
        rt.recent_commits.pop_front();
    }
}

fn repeat_missed_commits(rt: &mut ActiveRuntime, pkt: &[u8], src: SocketAddr, now: Instant) {
    let Ok(header) = MediaV3Header::from_bytes(pkt) else {
        return;
    };
    let current = rt.v3.epoch().unwrap_or_default() as u32;
    let id = header.sender_id;
    let known_address = src == rt.configured_relay || rt.direct_peers.get(&id) == Some(&src);
    if !rt.is_group_host
        || !known_address
        || header.room_id != rt.session.room_id
        || header.epoch >= current
        || !rt.remote_order.contains(&id)
    {
        return;
    }
    let way = rt.round_trips.get(&id);
    let patience = way.map_or(COMMIT_REPEAT_AFTER, |way| way.mul_f32(1.25) + COMMIT_MARGIN);
    let is_long_ago = |at: Instant| now.duration_since(at) >= patience;
    let repeated = rt.commits_repeated.get(&id);
    if repeated.is_some_and(|&(epoch, at)| epoch >= header.epoch && !is_long_ago(at)) {
        return;
    }
    let missed = rt
        .recent_commits
        .iter()
        .filter(|(epoch, _, sent_at)| *epoch >= header.epoch && is_long_ago(*sent_at));
    let mut last = None;
    for (epoch, signal, _) in missed.take(MOST_COMMITS_REPEATED) {
        send_control(&rt.socket, &rt.relay_link, signal, src);
        last = Some((*epoch, now));
    }
    if let Some(last) = last {
        rt.commits_repeated.insert(id, last);
    }
}

fn keep_early_commit(
    rt: &mut ActiveRuntime,
    room_id: u32,
    sender_id: u16,
    src: SocketAddr,
    payload: &[u8],
) -> bool {
    let from_host = src == rt.configured_relay || rt.direct_peers.get(&sender_id) == Some(&src);
    let is_in = rt.session.live_key().is_some();
    let fits = if is_in {
        room_id == rt.session.room_id
    } else {
        rt.joiner_awaiting_host_confirm
    };
    if !from_host || !fits {
        return false;
    }
    let Some(epoch) = HushMeeting::commit_epoch(payload) else {
        return false;
    };
    let is_early = !is_in || Some(epoch) > rt.v3.epoch();
    if is_early && rt.early_commits.len() < MOST_COMMITS_KEPT {
        rt.early_commits.entry(epoch).or_insert(payload.to_vec());
    }
    is_early
}

fn catch_up(rt: &mut ActiveRuntime) -> bool {
    while let Some(now_at) = rt.v3.epoch() {
        rt.early_commits.retain(|epoch, _| *epoch >= now_at);
        let Some(next) = rt.early_commits.remove(&now_at) else {
            break;
        };
        match rt.v3.process_commit(&next) {
            Ok(true) => {}
            Ok(false) => return false,
            Err(_) => break,
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn admit_group_member(
    rt: &mut ActiveRuntime,
    ui: &CallUi,
    pending: &PendingHostPake,
    payload: &[u8],
    sender_id: u16,
    src: SocketAddr,
    now: Instant,
    device_key: &[u8; 32],
    local_cam_on: bool,
    local_screen_on: bool,
    local_muted: bool,
    local_name: &str,
) {
    let slot_id = pending.slot_id;
    let Some(pake_key) = pending.pake_key.as_ref() else {
        return;
    };
    if rt.v3.member_count() >= MOST_PEOPLE {
        return;
    }
    let Ok(key_package) = open_key_package(pake_key, &slot_id, sender_id, payload) else {
        refuse_meeting_attempt(rt, ui, device_key, slot_id, sender_id, src);
        return;
    };
    let before = rt.v3.member_sender_ids().unwrap_or_default();
    let Ok((commit, welcome)) = rt.v3.add_member(&key_package) else {
        return;
    };
    let Ok(sealed_welcome) = seal_welcome(pake_key, &slot_id, rt.session.local_sender_id, &welcome)
    else {
        return;
    };
    spread_group_commit(rt, slot_id, commit, Some(sender_id));
    let welcome_signal = ControlSignal::Welcome {
        slot_id,
        room_id: rt.session.room_id,
        sender_id: rt.session.local_sender_id,
        target_sender_id: sender_id,
        payload: sealed_welcome,
    };
    send_control(&rt.socket, &rt.relay_link, &welcome_signal, src);
    rt.sent_welcomes.insert(
        sender_id,
        SentWelcome {
            slot_id,
            signal: welcome_signal,
            first_sent: now,
            last_sent: now,
        },
    );

    rt.session.note_sender_id(sender_id);
    rt.remote_last_seen.insert(sender_id, now);
    if src == rt.configured_relay {
        rt.has_relay_peers = true;
    } else {
        rt.direct_peers.insert(sender_id, src);
    }
    let first_member = rt.session.live_key().is_none();
    adopt_group_code_key(rt, first_member, now);
    align_group_roster(rt, &before);
    publish_group_sas(rt, ui);
    ui.update(|ui| ui.set_e2ee_verified(false));
    maybe_force_keyframe(rt, now);
    steer_cameras(rt, now);
    send_peer_meta_now(
        rt,
        local_cam_on,
        local_screen_on,
        local_muted,
        device_key,
        local_name,
    );
    send_org_rejoin_now(rt);
    let probe = ControlSignal::PunchProbe {
        room_id: rt.session.room_id,
        sender_id: rt.session.local_sender_id,
    };
    send_control(&rt.socket, &rt.relay_link, &probe, src);
}

fn refuse_meeting_attempt(
    rt: &mut ActiveRuntime,
    ui: &CallUi,
    device_key: &[u8; 32],
    slot_id: [u8; 8],
    sender_id: u16,
    src: SocketAddr,
) {
    let fail = ControlSignal::AuthFailed { slot_id, sender_id };
    send_control(&rt.socket, &rt.relay_link, &fail, src);
    match rt.session.record_wrong_code(slot_id) {
        WrongCode::ReplaceCode => replace_initial_code(rt, ui, device_key),
        WrongCode::Retired if rt.session.initial_slot_id() == Some(slot_id) => {
            retire_initial_code(rt, ui, slot_id);
        }
        WrongCode::Retired if rt.session.return_pin(&slot_id).is_some() => burn_slot(rt, slot_id),
        _ => {}
    }
}

fn retire_initial_code(rt: &ActiveRuntime, ui: &CallUi, slot_id: [u8; 8]) {
    burn_slot(rt, slot_id);
    ui.update(|ui| ui.set_initial_pin("".into()));
}

fn replace_initial_code(rt: &mut ActiveRuntime, ui: &CallUi, device_key: &[u8; 32]) {
    let old_org_slot = rt.session.organizer_rejoin_slot_id();
    let current_slot = rt.session.initial_slot_id();
    let Ok(Some(old_slot)) = rt.session.replace_initial_code() else {
        if let Some(slot_id) = current_slot {
            retire_initial_code(rt, ui, slot_id);
        }
        return;
    };
    burn_slot(rt, old_slot);
    if let Some(pin) = rt
        .session
        .initial_pin()
        .and_then(|s| PinCode::parse(s).ok())
    {
        let (org_slot, org_secret) = derive_organizer_rejoin(device_key, &pin);
        if let Some(old_org) = old_org_slot
            && old_org != org_slot
        {
            burn_slot(rt, old_org);
        }
        rt.session.set_organizer_rejoin(org_slot, org_secret);
        rt.note_code(pin.as_str());
        let shown = pin.as_str().to_owned();
        ui.update(move |ui| ui.set_initial_pin(shown.into()));
    }
    register_active_slots(rt);
}

fn insert_remote_peer_sorted(rt: &mut ActiveRuntime, sender_id: u16) -> bool {
    if rt.remote_order.contains(&sender_id) {
        return false;
    }
    rt.remote_order.push(sender_id);
    rt.remote_order.sort_unstable();
    true
}

fn stop_screen_share(rt: &mut ActiveRuntime, ui: &CallUi, flags: &CallFlags, now: Instant) {
    let mic_muted = flags.mic_muted.load(Ordering::Relaxed);
    let cam_on = flags.camera_on.load(Ordering::Relaxed);
    flags.sharing.store(false, Ordering::Relaxed);
    rt.screen = None;
    rt.screen_audio = None;
    rt.screen_audio_enc = None;
    rt.local_screen_audio_until = now;
    if let Some(ref enc) = rt.screen_encode_worker {
        enc.invalidate();
    }
    rt.screen_encode_worker = None;
    rt.session.tx_queue.clear_video();
    ui.update(|ui| {
        ui.set_screen_sharing(false);
        ui.set_screen_zoom(1.0);
        ui.set_share_picker_open(false);
    });

    if cam_on {
        if let Some(ref cam) = rt.camera {
            cam.set_target(
                rt.active_profile.width,
                rt.active_profile.height,
                rt.active_profile.fps,
            );
        }
        rt.cam_encode_worker.request_keyframe();
    }
    let profile = Arc::clone(&rt.profile);
    send_peer_meta_now(
        rt,
        cam_on,
        false,
        mic_muted,
        &profile.device_key,
        &profile.name,
    );
    rt.meta_burst_remaining = 3;
    rt.last_meta_burst = now;
}

fn reset_meeting_controls(ui: &AppWindow) {
    use_back_camera(false);
    ui.set_can_switch_camera(false);
    ui.set_camera_enabled(false);
    ui.set_screen_sharing(false);
    ui.set_screen_zoom(1.0);
    ui.set_share_picker_open(false);
    ui.set_security_modal_open(false);
    ui.set_e2ee_verified(false);
    ui.set_code_copied(false);
    ui.set_invite_open(false);
    ui.set_invite_state(0);
    ui.set_invite_text("".into());
    ui.set_invite_note("".into());
    ui.set_reply_note("".into());
    ui.set_far_state(0);
    ui.set_far_reply("".into());
}

fn reset_ui_to_lobby(ui: &AppWindow, banner: &str, is_error: bool) {
    ui.set_screen_mode(0);
    ui.set_stage_mode(false);
    ui.set_gallery_scrollable(false);
    ui.set_view_mode_label("Auto".into());
    reset_meeting_controls(ui);
    ui.set_security_code_line_1("".into());
    ui.set_security_code_line_2("".into());
    ui.set_local_speaking(false);
    screen::close(ui);
    ui.set_initial_pin("".into());
    ui.set_mutual_pin("".into());
    ui.set_join_pin_input("".into());
    sync_pin_boxes(ui, "");
    ui.set_status_is_error(is_error);
    ui.set_status_banner(banner.into());
}

fn new_call_encoders() -> Option<(
    OpusVoiceEncoder,
    VideoEncodeWorker,
    VideoProfile,
    VideoProfile,
)> {
    let initial_profile = VideoProfile::high_1to1();
    let initial_screen_profile = VideoProfile::screen_high();
    let opus_enc = OpusVoiceEncoder::new(32_000).ok()?;
    let cam_encode_worker = VideoEncodeWorker::start(initial_profile).ok()?;
    Some((
        opus_enc,
        cam_encode_worker,
        initial_profile,
        initial_screen_profile,
    ))
}

pub fn run() -> Result<(), slint::PlatformError> {
    let flags: Vec<String> = std::env::args().skip(1).collect();
    if flags
        .iter()
        .any(|value| value == "--version" || value == "-V")
    {
        emit(&[&format!("hush {APP_VERSION} protocol {PROTOCOL_VERSION}")]);
        return Ok(());
    }
    if flags.iter().any(|value| value == "--help" || value == "-h") {
        emit(&[
            &format!("hush {APP_VERSION}"),
            "usage: hush [profile-name]",
            "  --version   show version",
            "  --help      show this text",
            &format!("env HUSH_RELAY_ADDR   relay address, default {DEFAULT_RELAY_ADDR}"),
        ]);
        return Ok(());
    }
    let ui = AppWindow::new()?;
    #[cfg(not(target_os = "android"))]
    {
        let ui_weak = ui.as_weak();
        slint::Timer::single_shot(Duration::from_millis(120), move || {
            if let Some(ui) = ui_weak.upgrade() {
                ui.window().set_maximized(true);
            }
        });
    }
    #[cfg(windows)]
    detach_console();
    let profile_path = selected_profile_path();
    let profile = Rc::new(RefCell::new(load_profile(&profile_path)));
    let _ = save_profile(&profile_path, &profile.borrow());
    ui.set_local_name(profile.borrow().name.clone().into());
    ui.set_app_version(APP_VERSION.into());
    ui.set_sends_text(cfg!(target_os = "android"));
    ui.set_license_text(agreement_styled());
    ui.set_license_gate_open(!profile.borrow().license_accepted);
    sync_relay_ui(&ui, &profile.borrow());
    #[cfg(target_os = "macos")]
    if profile.borrow().license_accepted && !profile.borrow().zero_trace {
        let _ = bind_lan_discovery_udp();
    }
    {
        let ui_weak = ui.as_weak();
        let notice: PermissionNotice = Box::new(move |camera, microphone| {
            let ui_weak = ui_weak.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = ui_weak.upgrade() {
                    if camera && microphone {
                        ui.set_status_is_error(false);
                        ui.set_status_banner("Camera and microphone are ready".into());
                    } else {
                        ui.set_status_is_error(true);
                        ui.set_status_banner(
                            "Camera or microphone access is blocked. Allow it in system settings."
                                .into(),
                        );
                    }
                }
            });
        });
        if let Ok(mut current) = MEDIA_PERMISSION_NOTIFY.lock() {
            *current = Some(notice);
        }
    }
    ui.global::<Theme>().set_dark(profile.borrow().dark_mode);
    {
        #[cfg(not(target_os = "android"))]
        let ui_weak = ui.as_weak();
        ui.on_toggle_fullscreen(move || {
            #[cfg(not(target_os = "android"))]
            {
                let Some(ui) = ui_weak.upgrade() else { return };
                let window = ui.window();
                if window.is_fullscreen() {
                    window.set_fullscreen(false);
                    window.set_maximized(false);
                    window.set_maximized(true);
                } else {
                    window.set_fullscreen(true);
                    #[cfg(target_os = "windows")]
                    focus_window(window);
                }
            }
        });
    }
    share::install_sharer();
    protection::install_protector();
    #[cfg(not(debug_assertions))]
    {
        let _ = protection::enable_protection(ui.window());
        #[cfg(any(target_os = "windows", target_os = "macos"))]
        {
            let ui_weak = ui.as_weak();
            slint::Timer::single_shot(Duration::from_millis(800), move || {
                if let Some(ui) = ui_weak.upgrade() {
                    let _ = protection::enable_protection(ui.window());
                }
            });
        }
    }
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    setup_capture_watch(&ui);
    {
        let ui_weak = ui.as_weak();
        let profile_ref = Rc::clone(&profile);
        let path = profile_path.clone();
        ui.on_theme_toggled(move |is_dark| {
            let mut p = profile_ref.borrow_mut();
            p.dark_mode = is_dark;
            let failed = save_profile(&path, &p).is_err();
            drop(p);
            if failed && let Some(ui) = ui_weak.upgrade() {
                ui.set_status_is_error(true);
                ui.set_status_banner("Unable to save preferences".into());
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let profile_ref = Rc::clone(&profile);
        let path = profile_path.clone();
        ui.on_license_accepted(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let was_accepted = {
                let mut p = profile_ref.borrow_mut();
                let was = p.license_accepted;
                p.license_accepted = true;
                let _ = save_profile(&path, &p);
                was
            };
            if !was_accepted {
                spawn_update_check();
            }
            #[cfg(target_os = "macos")]
            if !profile_ref.borrow().zero_trace {
                let _ = bind_lan_discovery_udp();
            }
            ui.set_license_gate_open(false);
        });
    }

    if let Ok(mut window) = UPDATE_WINDOW.lock() {
        *window = Some(ui.as_weak());
    }
    update::install_platform();
    {
        let ui_weak = ui.as_weak();
        ui.on_update_requested(move || {
            if UPDATE_IN_PROGRESS.swap(true, Ordering::SeqCst) {
                return;
            }
            let ui_weak = ui_weak.clone();
            std::thread::spawn(move || {
                let Some((_, url, digest)) = update::pending() else {
                    UPDATE_IN_PROGRESS.store(false, Ordering::SeqCst);
                    return;
                };
                set_update_label(&ui_weak, "Downloading");
                let dest = update::download_path();
                if !update::download(&url, &dest) {
                    set_update_label(&ui_weak, "Update failed");
                    UPDATE_IN_PROGRESS.store(false, Ordering::SeqCst);
                    return;
                }
                if !update::verify(&dest, &digest) {
                    let _ = std::fs::remove_file(&dest);
                    set_update_label(&ui_weak, "Update failed");
                    UPDATE_IN_PROGRESS.store(false, Ordering::SeqCst);
                    return;
                }
                set_update_label(&ui_weak, "Installing");
                if update::install(&dest) {
                    #[cfg(target_os = "windows")]
                    let _ = slint::invoke_from_event_loop(move || std::process::exit(0));
                    #[cfg(target_os = "android")]
                    {
                        set_update_label(&ui_weak, "Installer opened");
                        UPDATE_IN_PROGRESS.store(false, Ordering::SeqCst);
                    }
                } else {
                    set_update_label(&ui_weak, "Update failed");
                    UPDATE_IN_PROGRESS.store(false, Ordering::SeqCst);
                }
            });
        });
    }
    if profile.borrow().license_accepted {
        spawn_update_check();
    }

    screen::attach(&ui);
    let flags = CallFlags::default();
    let profile_path = Arc::new(profile_path);

    {
        let ui_weak = ui.as_weak();
        let profile_ref = Rc::clone(&profile);
        let path = Arc::clone(&profile_path);
        ui.on_name_edited(move |val| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let cleaned: String = val.as_str().chars().take(32).collect();
            let name = cleaned.trim().to_string();
            let failed = {
                let mut p = profile_ref.borrow_mut();
                p.name.clone_from(&name);
                save_profile(&path, &p).is_err()
            };
            if failed {
                ui.set_status_is_error(true);
                ui.set_status_banner("Unable to save preferences".into());
            }
            tell_call(CallCommand::Rename(name));
        });
    }

    {
        let ui_weak = ui.as_weak();
        let profile_ref = Rc::clone(&profile);
        let path = Arc::clone(&profile_path);
        let flags = flags.clone();
        ui.on_create_meeting(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            if ui.get_license_gate_open() {
                return;
            }
            request_media_permissions();
            if let Some((camera, microphone)) = media_permission_state()
                && !(camera && microphone)
            {
                ui.set_status_is_error(true);
                ui.set_status_banner(
                    "Camera or microphone access is blocked. Allow it in system settings.".into(),
                );
            }
            let Some(network) = open_call_network(&ui, &profile_ref.borrow()) else {
                return;
            };
            let Ok(code) = PinCode::generate() else {
                return;
            };

            ui.set_mic_muted(false);
            reset_meeting_controls(&ui);
            ui.set_security_code_line_1("".into());
            ui.set_security_code_line_2("".into());
            ui.set_local_speaking(false);
            ui.set_status_banner("".into());
            ui.set_status_is_error(false);
            ui.set_initial_pin(code.as_str().into());
            ui.set_mutual_pin("".into());
            ui.set_view_mode_label("Auto".into());
            ui.set_screen_mode(1);
            start_call(
                &ui,
                &flags,
                &profile_ref.borrow(),
                &path,
                network,
                CallStart::Host(code),
            );
        });
    }

    {
        let ui_weak = ui.as_weak();
        let profile_ref = Rc::clone(&profile);
        let path = Arc::clone(&profile_path);
        let flags = flags.clone();
        ui.on_join_pin_edited(move |raw| {
            let Some(ui) = ui_weak.upgrade() else { return };
            if ui.get_license_gate_open() {
                return;
            }
            if raw.trim_start().starts_with("hush://relay?") {
                ui.set_join_pin_input("".into());
                sync_pin_boxes(&ui, "");
                apply_relay_uri_str(&ui, &profile_ref, &path, raw.as_str(), true);
                ui.set_relay_modal_open(true);
                return;
            }
            if raw.len() > PIN_LEN && take_invitation(&ui, raw.as_str()) {
                return;
            }
            let filtered: String = raw
                .as_str()
                .bytes()
                .filter(|b| PIN_ALPHABET.contains(b))
                .take(PIN_LEN)
                .map(|b| b as char)
                .collect();
            if filtered != raw.as_str() {
                ui.set_join_pin_input(filtered.clone().into());
            }
            sync_pin_boxes(&ui, &filtered);
            if filtered.len() != PIN_LEN {
                if !filtered.is_empty() {
                    ui.set_status_banner("".into());
                }
                return;
            }
            let Ok(code) = PinCode::parse(&filtered) else {
                return;
            };
            request_media_permissions();
            let Some(network) = open_call_network(&ui, &profile_ref.borrow()) else {
                return;
            };
            reset_meeting_controls(&ui);
            ui.set_view_mode_label("Auto".into());
            ui.set_status_is_error(false);
            ui.set_status_banner("Joining...".into());
            start_call(
                &ui,
                &flags,
                &profile_ref.borrow(),
                &path,
                network,
                CallStart::Guest(code),
            );
        });
    }

    {
        let ui_weak = ui.as_weak();
        let profile_ref = Rc::clone(&profile);
        let path = Arc::clone(&profile_path);
        let flags = flags.clone();
        ui.on_join_far(move |strangers| {
            let Some(ui) = ui_weak.upgrade() else { return };
            if profile_ref.borrow().zero_trace {
                tell_guest(&ui, true, "Disable Zero-Trace mode to use direct P2P links");
                return;
            }
            let Some(network) = open_call_network(&ui, &profile_ref.borrow()) else {
                return;
            };
            let Some(invitation) = INVITED.take() else {
                return;
            };
            reset_meeting_controls(&ui);
            ui.set_view_mode_label("Auto".into());
            ui.set_status_is_error(false);
            ui.set_status_banner("Connecting directly...".into());
            start_call(
                &ui,
                &flags,
                &profile_ref.borrow(),
                &path,
                network,
                CallStart::Far(Box::new(invitation), strangers),
            );
        });
    }

    {
        let ui_weak = ui.as_weak();
        ui.on_paste_invitation(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            if ui.get_license_gate_open() {
                return;
            }
            with_clipboard(&ui, |ui, text| {
                if ui.get_screen_mode() == 0 && !take_invitation(ui, text) {
                    tell_guest(ui, true, NO_INVITATION);
                }
            });
        });
    }

    {
        let ui_weak = ui.as_weak();
        ui.on_invite(move |strangers| {
            let Some(ui) = ui_weak.upgrade() else { return };
            ui.set_invite_state(1);
            ui.set_invite_note("".into());
            ui.set_reply_note("".into());
            tell_call(CallCommand::Invite { strangers });
        });
    }

    {
        let ui_weak = ui.as_weak();
        ui.on_hand_out_invitation(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            hand_out(&ui, &ui.get_invite_text(), AppWindow::set_invite_copied);
        });
    }

    {
        let ui_weak = ui.as_weak();
        ui.on_paste_reply(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            with_clipboard(&ui, |_, text| {
                tell_call(CallCommand::TakeReply(text.to_owned()));
            });
        });
    }

    {
        let ui_weak = ui.as_weak();
        ui.on_hand_out_reply(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            hand_out(&ui, &ui.get_far_reply(), AppWindow::set_far_reply_copied);
            tell_guest(&ui, false, WAITING_FOR_HOST);
            tell_call(CallCommand::ReplySent);
        });
    }

    {
        let ui_weak = ui.as_weak();
        ui.on_copy_active_code(move || {
            if let Some(ui) = ui_weak.upgrade() {
                let code = active_code(&ui);
                copy_text_to_clipboard(&code);
                remember_copied_code(&code);
                show_code_copied(&ui);
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        ui.on_share_active_code(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let code = active_code(&ui).to_string();
            if !cfg!(target_os = "android") {
                remember_copied_code(&code);
            }
            OPEN_CALL.with_borrow_mut(|call| {
                let Some(call) = call.as_mut() else { return };
                if call
                    .share_worker
                    .as_ref()
                    .is_some_and(|worker| !worker.is_finished())
                {
                    return;
                }
                let ui_weak = ui.as_weak();
                call.share_worker = Some(std::thread::spawn(move || {
                    let shared = share::share_code(&code);
                    if shared && !cfg!(target_os = "android") {
                        let _ = ui_weak.upgrade_in_event_loop(move |ui| {
                            if was_copied_here(&code) {
                                show_code_copied(&ui);
                            }
                        });
                    }
                    shared
                }));
            });
        });
    }

    {
        let ui_weak = ui.as_weak();
        ui.on_confirm_security_match(move || {
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_e2ee_verified(true);
                ui.set_security_modal_open(false);
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        ui.on_cycle_view_mode(move || {
            if let Some(ui) = ui_weak.upgrade() {
                screen::cycle_view_mode(&ui);
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        ui.on_pin_participant(move |peer_id| {
            if let Some(ui) = ui_weak.upgrade() {
                screen::toggle_pin(&ui, peer_id);
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let flags = flags.clone();
        ui.on_toggle_mic(move || {
            let muted = !flags.mic_muted.load(Ordering::Relaxed);
            flags.mic_muted.store(muted, Ordering::Relaxed);
            tell_call(CallCommand::Microphone { muted });
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_mic_muted(muted);
                if muted {
                    ui.set_local_speaking(false);
                }
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let flags = flags.clone();
        ui.on_toggle_camera(move || {
            let on = !flags.camera_on.load(Ordering::Relaxed);
            flags.camera_on.store(on, Ordering::Relaxed);
            tell_call(CallCommand::Camera { on });
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_camera_enabled(on);
                ui.set_can_switch_camera(on && can_switch_camera());
            }
        });
    }

    ui.on_switch_camera(|| {
        use_back_camera(!wants_back_camera());
        tell_call(CallCommand::SwitchCamera);
    });

    {
        let ui_weak = ui.as_weak();
        let flags = flags.clone();
        ui.on_toggle_screen(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            if flags.sharing.swap(false, Ordering::Relaxed) {
                ui.set_screen_sharing(false);
                tell_call(CallCommand::StopSharing);
            } else if let Some(ask) = SCREEN_ASKER.get() {
                ask();
            } else {
                populate_share_sources(&ui);
                ui.set_share_picker_tab(0);
                ui.set_share_picker_open(true);
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        ui.on_refresh_share_sources(move || {
            if let Some(ui) = ui_weak.upgrade() {
                populate_share_sources(&ui);
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        ui.on_close_share_picker(move || {
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_share_picker_open(false);
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let flags = flags.clone();
        ui.on_select_share_source(move |source_id, is_window, share_audio| {
            let Some(ui) = ui_weak.upgrade() else { return };
            ui.set_share_picker_open(false);
            let target = if is_window {
                CaptureTarget::Window(source_id as u32)
            } else {
                CaptureTarget::Monitor(source_id as u32)
            };
            flags.sharing.store(true, Ordering::Relaxed);
            ui.set_screen_sharing(true);
            ui.set_screen_zoom(1.0);
            tell_call(CallCommand::ShareScreen {
                target,
                sound: share_audio,
            });
        });
    }

    {
        let ui_weak = ui.as_weak();
        let path = Arc::clone(&profile_path);
        ui.on_end_call(move || {
            if let Some(ui) = ui_weak.upgrade() {
                leave_call(&ui, "You left the meeting", false);
                cleanup::cleanup_after_meeting(&path);
                cleanup::cleanup_temp_files();
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let profile_ref = Rc::clone(&profile);
        let path = Arc::clone(&profile_path);
        ui.on_toggle_zero_trace(move |enabled| {
            let Some(ui) = ui_weak.upgrade() else { return };
            {
                let mut p = profile_ref.borrow_mut();
                p.zero_trace = enabled;
                if let Some(ref uri) = p.relay_uri
                    && let Ok(mut cfg) = parse_relay_uri(uri)
                {
                    cfg.privacy = if enabled {
                        PrivacyMode::ZeroTraceRelay
                    } else {
                        PrivacyMode::Standard
                    };
                    p.relay_uri = Some(cfg.to_uri());
                }
                let _ = save_profile(&path, &p);
            }
            sync_relay_ui(&ui, &profile_ref.borrow());
        });
    }

    {
        let ui_weak = ui.as_weak();
        let profile_ref = Rc::clone(&profile);
        let path = Arc::clone(&profile_path);
        ui.on_toggle_cbr_shaping(move |enabled| {
            let Some(ui) = ui_weak.upgrade() else { return };
            {
                let mut p = profile_ref.borrow_mut();
                p.cbr_shaping = enabled;
                if let Some(ref uri) = p.relay_uri
                    && let Ok(mut cfg) = parse_relay_uri(uri)
                {
                    cfg.cbr_shaping = enabled;
                    p.relay_uri = Some(cfg.to_uri());
                }
                let _ = save_profile(&path, &p);
            }
            sync_relay_ui(&ui, &profile_ref.borrow());
        });
    }

    {
        let ui_weak = ui.as_weak();
        let profile_ref = Rc::clone(&profile);
        let path = Arc::clone(&profile_path);
        ui.on_apply_relay_uri(move |raw| {
            if let Some(ui) = ui_weak.upgrade() {
                apply_relay_uri_str(&ui, &profile_ref, &path, raw.as_str(), true);
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        ui.on_paste_relay_uri(move || {
            let ui_w = ui_weak.clone();
            std::thread::spawn(move || {
                let text = read_clipboard();
                if let Ok(mut slot) = PASTED_RELAY.lock() {
                    *slot = Some(text);
                }
                let _ = ui_w.upgrade_in_event_loop(|_| {});
            });
        });
    }

    {
        let ui_weak = ui.as_weak();
        let profile_ref = Rc::clone(&profile);
        ui.on_copy_relay_uri(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let uri = profile_ref.borrow().relay_uri.clone().unwrap_or_default();
            if !uri.is_empty() {
                hand_out(&ui, &uri, AppWindow::set_relay_copied);
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let profile_ref = Rc::clone(&profile);
        let path = Arc::clone(&profile_path);
        ui.on_clear_relay_config(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            {
                let mut p = profile_ref.borrow_mut();
                p.relay_uri = None;
                p.zero_trace = false;
                p.cbr_shaping = false;
                let _ = save_profile(&path, &p);
            }
            ui.set_relay_status("Cleared custom relay settings".into());
            sync_relay_ui(&ui, &profile_ref.borrow());
        });
    }

    for arg in std::env::args().skip(1) {
        if arg.starts_with("hush://") {
            push_deep_link(&arg);
        }
    }
    let window_size = Timer::default();
    let ui_weak = ui.as_weak();
    let profile_dl = Rc::clone(&profile);
    let path_dl = Arc::clone(&profile_path);
    window_size.start(TimerMode::Repeated, Duration::from_millis(100), move || {
        if let Some(ui) = ui_weak.upgrade() {
            screen::follow_window_size(&ui);
            drain_deep_links(&ui, &profile_dl, &path_dl);
        }
    });

    let outcome = ui.run();
    finish_call();
    cleanup::cleanup_after_meeting(&profile_path);
    cleanup::cleanup_temp_files();
    finish_clearing_codes();
    outcome
}

fn sync_relay_ui(ui: &AppWindow, profile: &LocalProfile) {
    ui.set_zero_trace_enabled(profile.zero_trace);
    ui.set_cbr_shaping(profile.cbr_shaping);
    let mode_label = if profile.zero_trace {
        "ZERO-TRACE"
    } else if profile.relay_uri.is_some() {
        "RELAYED"
    } else {
        "STANDARD"
    };
    ui.set_privacy_mode_label(mode_label.into());
    if let Some(ref uri) = profile.relay_uri {
        ui.set_relay_uri_input(uri.as_str().into());
        if let Some(qr) = QrMatrix::encode(uri.as_bytes()) {
            let (side, rgba) = qr.render_rgba(168);
            let buf =
                slint::SharedPixelBuffer::<slint::Rgba8Pixel>::clone_from_slice(&rgba, side, side);
            ui.set_relay_qr_image(slint::Image::from_rgba8(buf));
            ui.set_relay_qr_ready(true);
            return;
        }
    } else {
        ui.set_relay_uri_input("".into());
    }
    ui.set_relay_qr_ready(false);
}

fn apply_relay_uri_str(
    ui: &AppWindow,
    profile_ref: &Rc<RefCell<LocalProfile>>,
    path: &Path,
    raw: &str,
    show_status: bool,
) {
    match parse_relay_uri(raw) {
        Ok(cfg) => {
            {
                let mut p = profile_ref.borrow_mut();
                p.zero_trace = cfg.privacy == PrivacyMode::ZeroTraceRelay;
                p.cbr_shaping = cfg.cbr_shaping;
                p.relay_uri = Some(cfg.to_uri());
                let _ = save_profile(path, &p);
            }
            if show_status {
                ui.set_relay_status(format!("Relay configured: {}", cfg.addr).into());
            }
            sync_relay_ui(ui, &profile_ref.borrow());
        }
        Err(err) => {
            if show_status {
                ui.set_relay_status(err.to_string().into());
            }
        }
    }
}

fn drain_deep_links(ui: &AppWindow, profile_ref: &Rc<RefCell<LocalProfile>>, path: &Path) {
    if let Ok(mut slot) = PASTED_RELAY.lock()
        && let Some(raw) = slot.take()
    {
        apply_relay_uri_str(ui, profile_ref, path, &raw, true);
    }
    let uri = {
        let Ok(mut q) = DEEP_LINKS.lock() else { return };
        q.pop_front()
    };
    let Some(uri) = uri else { return };
    if uri.starts_with("hush://relay?") {
        apply_relay_uri_str(ui, profile_ref, path, &uri, true);
        if ui.get_screen_mode() == 0 {
            ui.set_relay_modal_open(true);
        }
    } else if ui.get_screen_mode() == 0 {
        let _ = take_invitation(ui, &uri);
    }
}

fn env_flag(name: &str) -> Option<bool> {
    std::env::var(name)
        .ok()
        .and_then(|v| match v.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "zero-trace" => Some(true),
            "0" | "false" | "no" | "standard" => Some(false),
            _ => None,
        })
}

fn resolve_call_network_cfg(
    profile: &LocalProfile,
) -> Result<
    (
        SocketAddr,
        Option<[u8; 32]>,
        Option<(SocketAddr, Option<[u8; 32]>)>,
        bool,
        bool,
    ),
    String,
> {
    let env_addr_raw = std::env::var("HUSH_RELAY_ADDR").ok();
    let has_env_addr = env_addr_raw
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    let mut cfg = if has_env_addr {
        RelayProfileConfig::new(resolve_relay_addr()?, read_relay_key()?)
    } else if let Some(ref uri) = profile.relay_uri {
        parse_relay_uri(uri).map_err(|e| e.to_string())?
    } else {
        RelayProfileConfig::new(resolve_relay_addr()?, read_relay_key()?)
    };
    if let Ok(hop2_raw) = std::env::var("HUSH_RELAY_HOP2")
        && !hop2_raw.trim().is_empty()
    {
        let hop2_addr: SocketAddr = hop2_raw
            .trim()
            .parse()
            .map_err(|_| "HUSH_RELAY_HOP2 address is not valid".to_string())?;
        let hop2_key = match std::env::var("HUSH_RELAY_HOP2_KEY") {
            Ok(v) if !v.trim().is_empty() => parse_relay_key(&v)?,
            _ => None,
        };
        cfg.hop2 = Some(hop2_addr);
        cfg.hop2_key = hop2_key;
    }
    let zero_trace = env_flag("HUSH_PRIVACY_MODE")
        .unwrap_or(profile.zero_trace || cfg.privacy == PrivacyMode::ZeroTraceRelay);
    let cbr_shaping =
        env_flag("HUSH_CBR_SHAPING").unwrap_or(profile.cbr_shaping || cfg.cbr_shaping);
    let has_custom_relay = has_env_addr || profile.relay_uri.is_some();
    if zero_trace && !has_custom_relay {
        return Err(
            "Zero-Trace mode requires a configured hush://relay link or HUSH_RELAY_ADDR"
                .to_string(),
        );
    }
    Ok((
        cfg.addr,
        cfg.key,
        cfg.hop2.map(|h| (h, cfg.hop2_key)),
        zero_trace,
        cbr_shaping,
    ))
}

fn open_call_network(ui: &AppWindow, profile: &LocalProfile) -> Option<CallNetwork> {
    let opened = resolve_call_network_cfg(profile).and_then(
        |(relay_addr, relay_key, hop2, zero_trace, cbr_shaping)| {
            let socket = bind_udp_for_target(relay_addr, 0)
                .map_err(|_| "Unable to open network socket".to_string())?;
            Ok(CallNetwork {
                socket,
                relay_addr,
                relay_key,
                hop2,
                zero_trace,
                cbr_shaping,
            })
        },
    );
    match opened {
        Ok(network) => Some(network),
        Err(message) => {
            ui.set_status_is_error(true);
            ui.set_status_banner(message.into());
            None
        }
    }
}

fn start_call(
    ui: &AppWindow,
    flags: &CallFlags,
    profile: &LocalProfile,
    profile_path: &Arc<PathBuf>,
    network: CallNetwork,
    start: CallStart,
) {
    flags.reset();
    let (commands, orders) = channel();
    let call_ui = CallUi::new(ui);
    screen::open(ui, &profile.name);
    let profile = Arc::new(CallProfile {
        name: profile.name.clone(),
        device_key: profile.device_key,
    });
    let _ = core_crypto::memlock::lock_bytes(&profile.device_key);
    let call_flags = flags.clone();
    let profile_path = Arc::clone(profile_path);
    let thread = std::thread::Builder::new()
        .name("hush call".into())
        .stack_size(CALL_STACK)
        .spawn(move || {
            let ended = run_call(network, start, profile, &call_flags, &orders, &call_ui);
            if let Some(message) = ended {
                call_ui.update(move |ui| leave_call(ui, &message, true));
                cleanup::cleanup_after_meeting(&profile_path);
                cleanup::cleanup_temp_files();
            }
        })
        .ok();
    let started = thread.is_some();
    OPEN_CALL.set(Some(OpenCall {
        commands: Some(commands),
        thread,
        flags: flags.clone(),
        share_worker: None,
        copied_codes: Vec::new(),
    }));
    if !started {
        leave_call(ui, "Unable to start the call", true);
    }
}

fn leave_call(ui: &AppWindow, message: &str, is_error: bool) {
    if let Some(call) = OPEN_CALL.take() {
        call.flags.reset();
    }
    reset_ui_to_lobby(ui, message, is_error);
}

fn finish_call() {
    let Some(mut call) = OPEN_CALL.take() else {
        return;
    };
    call.commands = None;
    let asked = Instant::now();
    while call
        .thread
        .as_ref()
        .is_some_and(|thread| !thread.is_finished())
        && asked.elapsed() < ENDING_LIMIT
    {
        std::thread::sleep(CALL_STEP);
    }
}

fn open_sound(muted: &Arc<AtomicBool>) -> Option<LockFreeAudioEngine> {
    (!cfg!(test)).then(|| LockFreeAudioEngine::start(Arc::clone(muted)))
}

fn build_call_relay_link(network: &CallNetwork, sender_id: u16) -> RefCell<RelayLink> {
    let mut link = match network.relay_key {
        Some(key) => RelayLink::new_with_key(network.relay_addr, sender_id, key),
        None => RelayLink::new(network.relay_addr, sender_id),
    };
    if network.cbr_shaping {
        link.set_shaping(TrafficShapingConfig::zero_trace_default());
    }
    if let Some((hop2, hop2_key)) = network.hop2 {
        link.set_hop2(hop2, hop2_key);
    }
    RefCell::new(link)
}

fn start_hosting(
    network: CallNetwork,
    code: PinCode,
    profile: Arc<CallProfile>,
    flags: &CallFlags,
    now: Instant,
) -> Option<Box<ActiveRuntime>> {
    let (opus_enc, cam_encode_worker, video_profile, screen_profile) = new_call_encoders()?;
    let (org_slot, org_secret) = derive_organizer_rejoin(&profile.device_key, &code);
    let shown = code.as_str().to_owned();
    let sender_id = random_u16();
    let mut session = MeetingSession::new_waiting_with_pin(random_u32(), sender_id, code, now);
    session.set_organizer_rejoin(org_slot, org_secret);
    let relay_link = build_call_relay_link(&network, sender_id);
    let mut v3 = HushMeeting::new(sender_id).ok()?;
    v3.create_group().ok()?;
    let lan_socket = if network.zero_trace {
        None
    } else {
        bind_lan_discovery_udp().ok().map(Wire::from)
    };
    let mut rt = Box::new(ActiveRuntime::new(
        network.socket.into(),
        lan_socket,
        network.relay_addr,
        relay_link,
        network.relay_key,
        network.zero_trace,
        network.cbr_shaping,
        session,
        v3,
        true,
        open_sound(&flags.mic_muted),
        opus_enc,
        cam_encode_worker,
        video_profile,
        screen_profile,
        profile,
        now,
    ));
    rt.note_code(&shown);
    register_active_slots(&rt);
    Some(rt)
}

fn start_joining(
    network: CallNetwork,
    code: &PinCode,
    profile: Arc<CallProfile>,
    now: Instant,
) -> Option<Box<ActiveRuntime>> {
    let mut rt = match far_call::route_back(code) {
        Some((invitation, strangers, way_back)) => {
            let mut rt = far_call::start_joining(
                network,
                invitation,
                strangers,
                Some(way_back),
                profile.clone(),
                now,
            )?;
            let mut routes = vec![JoinRoute {
                slot_id: compute_slot_id(code),
                secret: Zeroizing::new(code.as_str().as_bytes().to_vec()),
            }];
            if let Some(plan) = rt.join_plan.take() {
                routes.extend(plan.routes);
            }
            for other in join_routes(code, &profile.device_key) {
                if !routes.iter().any(|known| known.slot_id == other.slot_id) {
                    routes.push(other);
                }
            }
            if !start_join_step(&mut rt, routes, 0, now) {
                return None;
            }
            rt
        }
        None => {
            let routes = join_routes(code, &profile.device_key);
            start_guest(network, routes, profile, now)?
        }
    };
    rt.note_code(code.as_str());
    Some(rt)
}

fn start_guest(
    network: CallNetwork,
    routes: Vec<JoinRoute>,
    profile: Arc<CallProfile>,
    now: Instant,
) -> Option<Box<ActiveRuntime>> {
    let (opus_enc, cam_encode_worker, video_profile, screen_profile) = new_call_encoders()?;
    let sender_id = random_u16();
    let session = MeetingSession::new_waiting(0, sender_id, now).ok()?;
    let relay_link = build_call_relay_link(&network, sender_id);
    let v3 = HushMeeting::new(sender_id).ok()?;
    let mut rt = Box::new(ActiveRuntime::new(
        network.socket.into(),
        None,
        network.relay_addr,
        relay_link,
        network.relay_key,
        network.zero_trace,
        network.cbr_shaping,
        session,
        v3,
        false,
        None,
        opus_enc,
        cam_encode_worker,
        video_profile,
        screen_profile,
        profile,
        now,
    ));
    start_join_step(&mut rt, routes, 0, now).then_some(rt)
}

fn run_call(
    network: CallNetwork,
    start: CallStart,
    profile: Arc<CallProfile>,
    flags: &CallFlags,
    orders: &Receiver<CallCommand>,
    ui: &CallUi,
) -> Option<String> {
    let now = Instant::now();
    let started = match start {
        CallStart::Host(code) => start_hosting(network, code, profile, flags, now),
        CallStart::Guest(code) => start_joining(network, &code, profile, now),
        CallStart::Far(invitation, strangers) => {
            far_call::start_joining(network, *invitation, strangers, None, profile, now)
        }
    };
    let Some(mut rt) = started else {
        return Some("Unable to start the call".to_string());
    };
    let mut buffers = CallBuffers {
        received: vec![0u8; core_net::chunk::MAX_MESSAGE_BYTES],
        incoming: Vec::new(),
        voices: Vec::new(),
    };
    loop {
        loop {
            match orders.try_recv() {
                Ok(command) => obey(&mut rt, command, ui, flags, Instant::now()),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => return None,
            }
        }
        let ended = advance_call(&mut rt, &mut buffers, ui, flags, Instant::now());
        if ended.is_some() {
            return ended;
        }
        std::thread::sleep(CALL_STEP);
    }
}

struct CallBuffers {
    received: Vec<u8>,
    incoming: Vec<(Vec<u8>, SocketAddr)>,
    voices: Vec<((u16, u8), [f32; VOICE_FRAME_SAMPLES])>,
}

fn obey(
    rt: &mut ActiveRuntime,
    command: CallCommand,
    ui: &CallUi,
    flags: &CallFlags,
    now: Instant,
) {
    let muted = flags.mic_muted.load(Ordering::Relaxed);
    let cam_on = flags.camera_on.load(Ordering::Relaxed);
    let sharing = flags.sharing.load(Ordering::Relaxed);
    match command {
        CallCommand::Rename(name) => {
            rt.profile = Arc::new(CallProfile {
                name,
                device_key: rt.profile.device_key,
            });
            send_local_meta(rt, cam_on, sharing, muted);
        }
        CallCommand::Microphone { muted } => {
            if muted {
                rt.local_speaking_until = now;
            }
            send_local_meta(rt, cam_on, sharing, muted);
            rt.meta_burst_remaining = 2;
            rt.last_meta_burst = now;
        }
        CallCommand::SwitchCamera => rt.cam_encode_worker.request_keyframe(),
        CallCommand::Camera { on } => {
            rt.cam_encode_worker.invalidate();
            if on {
                let prof = if sharing {
                    VideoProfile::low_restricted()
                } else {
                    rt.active_profile
                };
                rt.session.tx_queue.clear_video();
                rt.camera = Some(CameraCapture::start(prof.width, prof.height, prof.fps));
                rt.cam_encode_worker.request_keyframe();
            } else {
                rt.camera = None;
            }
            let profile = Arc::clone(&rt.profile);
            send_peer_meta_now(rt, on, sharing, muted, &profile.device_key, &profile.name);
            rt.meta_burst_remaining = 3;
            rt.last_meta_burst = now;
        }
        CallCommand::ShareScreen { target, sound } => {
            start_screen_share(rt, target, sound, cam_on, muted, now);
        }
        CallCommand::StopSharing => stop_screen_share(rt, ui, flags, now),
        CallCommand::Invite { strangers } => far_call::invite(rt, strangers, now),
        CallCommand::TakeReply(text) => far_call::take_reply(rt, ui, &text, now),
        CallCommand::ReplySent => far_call::reply_was_sent(rt),
    }
}

fn start_screen_share(
    rt: &mut ActiveRuntime,
    target: CaptureTarget,
    sound: bool,
    cam_on: bool,
    muted: bool,
    now: Instant,
) {
    rt.local_screen_audio_until = now;
    if cam_on && let Some(ref cam) = rt.camera {
        let thumb = VideoProfile::low_restricted();
        cam.set_target(thumb.width, thumb.height, thumb.fps);
    }
    rt.screen_encode_worker = VideoEncodeWorker::start(rt.active_screen_profile).ok();
    if let Some(ref enc) = rt.screen_encode_worker {
        enc.request_keyframe();
    }
    rt.screen = Some(ScreenCapture::start(
        target,
        rt.active_screen_profile.width,
        rt.active_screen_profile.height,
        rt.active_screen_profile.fps,
    ));
    rt.screen_audio = None;
    rt.screen_audio_enc = None;
    let can_record_screen_sound = cfg!(target_os = "windows");
    if sound && can_record_screen_sound {
        let cap = SystemAudioCapture::start();
        if cap.is_active()
            && let Ok(enc) = OpusMediaEncoder::new(48_000)
        {
            rt.screen_audio = Some(cap);
            rt.screen_audio_enc = Some(enc);
        }
    }
    let profile = Arc::clone(&rt.profile);
    send_peer_meta_now(rt, cam_on, true, muted, &profile.device_key, &profile.name);
    rt.meta_burst_remaining = 3;
    rt.last_meta_burst = now;
}

fn call_view(
    rt: &mut ActiveRuntime,
    muted: bool,
    cam_on: bool,
    sharing: bool,
    now: Instant,
) -> CallView {
    let live = |until: Option<&Instant>| until.is_some_and(|&until| now < until);
    let on = |flags: &HashMap<u16, bool>, id: u16| flags.get(&id).copied().unwrap_or(false);
    let people = rt
        .remote_order
        .iter()
        .map(|&id| {
            let muted = on(&rt.remote_muted, id);
            PersonView {
                id,
                name: rt.remote_names.get(&id).cloned().unwrap_or_default(),
                cam_on: on(&rt.remote_cam_on, id),
                screen_on: on(&rt.remote_screen_on, id),
                muted,
                speaking: !muted && live(rt.remote_speaking_until.get(&id)),
                screen_audio: live(rt.remote_screen_audio_until.get(&id)),
            }
        })
        .collect();
    let speaking = !muted && now < rt.local_speaking_until;

    if let Some((&latest_speaker, _)) = rt
        .remote_order
        .iter()
        .filter_map(|id| rt.remote_last_spoke.get(id).map(|t| (id, *t)))
        .max_by_key(|&(_, t)| t)
    {
        rt.sticky_speaker = Some(latest_speaker);
    }
    let speaker = rt.sticky_speaker.filter(|id| rt.remote_order.contains(id));
    let spoke_at = speaker.and_then(|id| rt.remote_last_spoke.get(&id).copied());
    let i_spoke_last = speaking
        || now.duration_since(rt.local_last_spoke) < Duration::from_millis(1800)
            && spoke_at.is_none_or(|at| rt.local_last_spoke > at);
    let on_stage = if i_spoke_last {
        0
    } else {
        speaker
            .or_else(|| rt.remote_order.first().copied())
            .unwrap_or(0)
    };
    CallView {
        hosting: rt.is_group_host,
        people,
        me: PersonView {
            id: 0,
            name: rt.profile.name.clone(),
            cam_on,
            screen_on: sharing,
            muted,
            speaking,
            screen_audio: now < rt.local_screen_audio_until,
        },
        on_stage,
    }
}

fn advance_call(
    rt: &mut ActiveRuntime,
    buffers: &mut CallBuffers,
    ui: &CallUi,
    flags: &CallFlags,
    now: Instant,
) -> Option<String> {
    let CallFlags {
        mic_muted: mic_flag,
        camera_on: cam_flag,
        sharing: scr_flag,
    } = flags;
    let CallBuffers {
        received: recv_buf,
        incoming,
        voices: decoded_audio_frames,
    } = buffers;
    let mut abort_message: Option<String> = None;
    incoming.clear();
    decoded_audio_frames.clear();

    if rt.pending_guest_pake.is_some() {
        abort_message = drive_join(rt, now);
    }

    if abort_message.is_none()
        && rt.pending_guest_pake.is_none()
        && now.duration_since(rt.last_register_ping) >= Duration::from_secs(3)
    {
        for slot_id in rt.session.take_expired_return_slots(now) {
            burn_slot(rt, slot_id);
        }
        burn_retired_slots(rt, now);
        rt.sent_welcomes
            .retain(|_, sent| now.duration_since(sent.first_sent) < WELCOME_KEPT_FOR);
        register_active_slots(rt);
        rt.last_register_ping = now;
    }

    if let Some(ref mut sim) = rt.net_sim {
        for (dst, pkt) in sim.pop_ready(now) {
            let _ = rt.socket.send_to(&pkt, dst);
        }
    }

    maybe_initiate_relay_session(rt, now);

    drain_udp_packets(&rt.socket, recv_buf, incoming);
    if let Some(ref lan) = rt.lan_socket {
        drain_udp_packets(lan, recv_buf, incoming);
    }

    if !rt.zero_trace {
        far_call::speak(rt, ui, now);
    }
    rt.control_reassembler.expire(now);
    for (pkt, src) in incoming.drain(..) {
        if src == rt.configured_relay && rt.relay_link.borrow_mut().on_session_ack(src, &pkt) {
            continue;
        }
        let pkt = if src == rt.configured_relay {
            let Some(opened) = rt.relay_link.borrow().open_inbound(&pkt) else {
                continue;
            };
            opened
        } else {
            pkt
        };
        if abort_message.is_some() {
            break;
        }
        let len = pkt.len();
        if len >= 11 && pkt[..4] == CONTROL_MAGIC_V3 {
            if rt.is_group_host
                && let Some(probe) = decode_v3_probe(&pkt)
            {
                let reply =
                    encode_v3_update_needed(&probe.slot_id, probe.sender_id, PROTOCOL_VERSION);
                if src == rt.configured_relay {
                    let wrapped = rt.relay_link.borrow().wrap_outbound(&reply);
                    let _ = rt.socket.send_to(&wrapped, src);
                } else {
                    let _ = rt.socket.send_to(&reply, src);
                }
            }
            continue;
        }
        if !rt.zero_trace && far_call::hear(rt, &pkt, src, now) {
            continue;
        }
        if len >= 5 && pkt[0..4] == CONTROL_MAGIC {
            if pkt[4] == COOKIE_CHALLENGE_TYPE {
                let resend = rt.relay_link.borrow_mut().on_challenge(src, &pkt, now);
                for datagram in resend {
                    let _ = rt.socket.send_to(&datagram, rt.configured_relay);
                }
            } else {
                let sig = if pkt[4] == CHUNK_FRAME_TYPE {
                    Chunk::decode(&pkt)
                        .ok()
                        .and_then(|chunk| rt.control_reassembler.accept(src, chunk, now))
                        .and_then(|frame| ControlSignal::decode(&frame).ok())
                } else {
                    ControlSignal::decode(&pkt).ok()
                };
                if let Some(sig) = sig {
                    let (cam_live, scr_live) = local_media_flags(
                        rt,
                        cam_flag.load(Ordering::Relaxed),
                        scr_flag.load(Ordering::Relaxed),
                    );
                    let p = Arc::clone(&rt.profile);
                    if let Some(err_msg) = handle_incoming_control(
                        rt,
                        sig,
                        src,
                        now,
                        ui,
                        mic_flag,
                        cam_flag,
                        cam_live,
                        scr_live,
                        &p.device_key,
                        &p.name,
                    ) {
                        abort_message = Some(err_msg);
                        break;
                    }
                }
            }
            continue;
        }
        repeat_missed_commits(rt, &pkt, src, now);
        if let Ok((hdr, plain)) = rt.v3.open_media_for_room(rt.session.room_id, &pkt) {
            if hdr.media_kind == MEDIA_KIND_COVER {
                continue;
            }
            if hdr.sender_id == rt.session.local_sender_id {
                continue;
            }
            if rt.said_goodbye.contains(&hdr.sender_id) {
                if !rt.zero_trace {
                    forward_lan_media(rt, hdr.sender_id, src, &pkt);
                }
                continue;
            }
            if !rt.zero_trace && src != rt.relay_addr {
                far_call::note_path(rt, hdr.sender_id, src, now);
            }
            pass_on(rt, hdr, src, &pkt, &plain, now);
            if matches!(hdr.media_kind, 2 | 3 | 4 | 5 | 8 | 11 | 12) {
                let last = rt
                    .media_seen
                    .entry((hdr.sender_id, hdr.media_kind))
                    .or_default();
                if hdr.seq_num <= *last {
                    continue;
                }
                *last = hdr.seq_num;
            }

            rt.rx_bytes_window = rt.rx_bytes_window.saturating_add(len as u64);
            rt.rx_monitor
                .on_packet(hdr.sender_id, hdr.media_kind, hdr.seq_num, len, now);
            rt.remote_last_seen.insert(hdr.sender_id, now);

            if hdr.media_kind == 3 {
                if hdr.sender_id == rt.group_host
                    && let Some(letter) = plain.strip_prefix(b"BYE")
                {
                    far_call::note_introduction(rt, letter);
                }
                remove_remote_peer(rt, hdr.sender_id, Departure::Goodbye);
                continue;
            }

            if insert_remote_peer_sorted(rt, hdr.sender_id) {
                rt.last_governor_tick = now - GOVERNOR_EVERY;
                rt.session.sync_participant_count(1 + rt.remote_order.len());
                maybe_force_keyframe(rt, now);
                announce_soon(rt);
            }

            if hdr.media_kind == 0 {
                let source = (hdr.sender_id, hdr.media_kind);
                let frames = hear_voice(rt, hdr.sender_id, hdr.stream_tier, &plain, now);
                decoded_audio_frames.extend(frames.into_iter().map(|pcm| (source, pcm)));
            } else if hdr.media_kind == 6 {
                if let std::collections::hash_map::Entry::Vacant(v) =
                    rt.opus_screen_decs.entry(hdr.sender_id)
                    && let Ok(dec) = OpusVoiceDecoder::new()
                {
                    v.insert((dec, hdr.seq_num.wrapping_sub(1)));
                }
                if let Some((dec, last_seq)) = rt.opus_screen_decs.get_mut(&hdr.sender_id)
                    && hdr.seq_num.wrapping_sub(*last_seq) as i32 > 0
                    && let Ok(pcm) = dec.decode_20ms(&plain)
                {
                    *last_seq = hdr.seq_num;
                    if frame_rms_f32(&pcm) > 0.004 {
                        rt.remote_screen_audio_until
                            .insert(hdr.sender_id, now + SCREEN_AUDIO_HOLD);
                    }
                    decoded_audio_frames.push(((hdr.sender_id, hdr.media_kind), pcm));
                }
            } else if hdr.media_kind == 1 {
                if !*rt.remote_cam_on.get(&hdr.sender_id).unwrap_or(&false)
                    && rt
                        .remote_cam_off_at
                        .get(&hdr.sender_id)
                        .is_none_or(|&t| now.duration_since(t) > Duration::from_millis(600))
                {
                    rt.remote_cam_on.insert(hdr.sender_id, true);
                }
                rt.picture_tiers.insert((hdr.sender_id, 1), hdr.stream_tier);
                let line = rt.cam_reassemblers.entry(hdr.sender_id).or_default();
                let _ = line.hear_piece(&plain, now);
            } else if hdr.media_kind == 7 {
                if !*rt.remote_screen_on.get(&hdr.sender_id).unwrap_or(&false)
                    && rt
                        .remote_screen_off_at
                        .get(&hdr.sender_id)
                        .is_none_or(|&t| now.duration_since(t) > Duration::from_millis(600))
                {
                    rt.remote_screen_on.insert(hdr.sender_id, true);
                }
                rt.picture_tiers.insert((hdr.sender_id, 7), hdr.stream_tier);
                let line = rt.screen_reassemblers.entry(hdr.sender_id).or_default();
                let _ = line.hear_piece(&plain, now);
            } else if matches!(hdr.media_kind, 9 | 10) {
                let lines = if hdr.media_kind == 9 {
                    &mut rt.cam_reassemblers
                } else {
                    &mut rt.screen_reassemblers
                };
                lines
                    .entry(hdr.sender_id)
                    .or_default()
                    .hear_spare(&plain, now);
            } else if hdr.media_kind == 11 {
                hear_echo(rt, hdr.sender_id, &plain, now);
            } else if hdr.media_kind == 12 {
                send_again(rt, hdr.sender_id, &plain);
            } else if hdr.media_kind == 8 {
                match plain.first().copied() {
                    Some(1) => rt.cam_encode_worker.request_keyframe(),
                    Some(7) => request_screen_keyframes(rt),
                    _ => {
                        rt.cam_encode_worker.request_keyframe();
                        if let Some(ref scr_enc) = rt.screen_encode_worker {
                            scr_enc.request_keyframe();
                        }
                    }
                }
            } else if hdr.media_kind == 2
                && let Ok(report) = ReceiverTelemetry::decode(&plain)
            {
                let (loss, received) = (report.packet_loss_bps, report.estimated_goodput_kbps);
                rt.host_line.hear(hdr.sender_id, loss, received, now);
                let sent: u32 = rt.media_packets_sent.iter().sum();
                let rate = &mut rt.session.rate_controller;
                if sent >= LEAST_PACKETS_TO_JUDGE_LOSS {
                    rate.on_telemetry_with_tx(now, report, rt.last_tx_kbps);
                } else {
                    rate.on_quiet_telemetry(now, report);
                }
            } else if hdr.media_kind == 4
                && let Some((
                    peer_cam_on,
                    peer_screen_on,
                    peer_muted,
                    peer_epoch,
                    peer_tag,
                    peer_name,
                )) = decode_peer_meta(&plain)
            {
                rt.remote_tags.insert(hdr.sender_id, peer_tag);

                let now_epoch = rt.session.epoch();
                if hdr.sender_id == rt.group_host
                    && peer_epoch <= now_epoch.saturating_add(1_024)
                    && let Ok(Some(old_slot)) = rt.session.sync_epoch(peer_epoch, now)
                {
                    if rt.is_group_host {
                        burn_slot(rt, old_slot);
                    }
                    register_active_slots(rt);
                }

                let prev_cam = *rt.remote_cam_on.get(&hdr.sender_id).unwrap_or(&false);
                let prev_scr = *rt.remote_screen_on.get(&hdr.sender_id).unwrap_or(&false);

                if !peer_cam_on && prev_cam {
                    rt.cam_reassemblers.remove(&hdr.sender_id);
                    rt.cam_decode_worker.remove_peer(hdr.sender_id);
                    rt.remote_cam_off_at.insert(hdr.sender_id, now);
                } else if peer_cam_on {
                    rt.remote_cam_off_at.remove(&hdr.sender_id);
                }
                if !peer_screen_on && prev_scr {
                    rt.screen_reassemblers.remove(&hdr.sender_id);
                    rt.screen_decode_worker.remove_peer(hdr.sender_id);
                    rt.opus_screen_decs.remove(&hdr.sender_id);
                    rt.remote_screen_audio_until.remove(&hdr.sender_id);
                    rt.remote_screen_off_at.insert(hdr.sender_id, now);
                } else if peer_screen_on {
                    rt.remote_screen_off_at.remove(&hdr.sender_id);
                }

                rt.remote_names.insert(hdr.sender_id, peer_name);
                rt.remote_cam_on.insert(hdr.sender_id, peer_cam_on);
                let flags = plain[0];
                rt.remote_cam_rests
                    .insert(hdr.sender_id, flags & CAMERA_RESTS != 0);
                if hdr.sender_id == rt.group_host {
                    let code = flags >> CAMERA_LIMIT_SHIFT & CAMERA_LIMIT_MASK;
                    (rt.cameras_allowed, rt.host_line_is_full) = read_camera_limit(code);
                }
                rt.remote_screen_on.insert(hdr.sender_id, peer_screen_on);
                rt.remote_muted.insert(hdr.sender_id, peer_muted);
            } else if hdr.media_kind == 5
                && hdr.sender_id == rt.group_host
                && let Some((org_slot, org_secret)) = decode_org_rejoin_meta(&plain)
                && rt.session.organizer_rejoin_slot_id() != Some(org_slot)
            {
                rt.session.set_organizer_rejoin(org_slot, org_secret);
                register_active_slots(rt);
            }
        }
    }

    rt.pending_host_pakes
        .retain(|_, p| now.duration_since(p.created_at) < Duration::from_secs(15));
    while rt.pending_host_pakes.len() > MOST_WAITING {
        let oldest = rt
            .pending_host_pakes
            .iter()
            .min_by_key(|(_, p)| p.created_at);
        let Some(oldest) = oldest.map(|(&id, _)| id) else {
            break;
        };
        rt.pending_host_pakes.remove(&oldest);
    }

    if abort_message.is_none() && rt.pending_guest_pake.is_none() {
        for (source, pcm) in decoded_audio_frames.drain(..) {
            if source.1 != 6 || rt.screen_audio.is_none() {
                rt.playout.push(source, &pcm);
            }
        }

        let is_muted = mic_flag.load(Ordering::Relaxed);
        let mut sharing = scr_flag.load(Ordering::Relaxed);
        let cam_on = cam_flag.load(Ordering::Relaxed);

        pass_on_pictures(rt, now);
        let cam_frames = rt.cam_decode_worker.drain_decoded();
        let screen_frames = rt.screen_decode_worker.drain_decoded();
        if !cam_frames.is_empty() || !screen_frames.is_empty() {
            ui.show(call_view(rt, is_muted, cam_on, sharing, now));
        }
        for (peer_id, _, frame) in cam_frames {
            if *rt.remote_cam_on.get(&peer_id).unwrap_or(&false) {
                ui.show_picture(Picture::Camera(peer_id), &frame);
                rt.remote_cam_last_frame.insert(peer_id, now);
            }
        }

        for (peer_id, _, frame) in screen_frames {
            if *rt.remote_screen_on.get(&peer_id).unwrap_or(&false) {
                ui.show_picture(Picture::Screen(peer_id), &frame);
                rt.remote_screen_last_frame.insert(peer_id, now);
            }
        }

        if rt.session.second_pin().is_some() {
            for index in 0..rt.remote_order.len() {
                let peer_id = rt.remote_order[index];
                if *rt.remote_cam_on.get(&peer_id).unwrap_or(&false) {
                    let missing_or_stale = rt
                        .remote_cam_last_frame
                        .get(&peer_id)
                        .is_none_or(|&t| now.duration_since(t) > Duration::from_millis(900));
                    if missing_or_stale {
                        request_peer_keyframe(rt, peer_id, 1, CAM_KEYFRAME_REQUEST_INTERVAL, now);
                    }
                }
                if *rt.remote_screen_on.get(&peer_id).unwrap_or(&false) {
                    let missing_or_stale = rt
                        .remote_screen_last_frame
                        .get(&peer_id)
                        .is_none_or(|&t| now.duration_since(t) > Duration::from_millis(3_000));
                    if missing_or_stale {
                        request_peer_keyframe(
                            rt,
                            peer_id,
                            7,
                            SCREEN_KEYFRAME_REQUEST_INTERVAL,
                            now,
                        );
                    }
                }
            }
        }

        for (&peer_id, tracker) in &mut rt.session.speakers {
            let silent_for = rt
                .remote_audio_last_rx
                .get(&peer_id)
                .map_or(Duration::from_secs(1), |&t| now.duration_since(t));
            if silent_for > Duration::from_millis(120) {
                let _ = tracker.update_20ms(0.0, 0.012);
            }
        }

        let timed_out: Vec<u16> = rt
            .remote_last_seen
            .iter()
            .filter_map(|(&id, &seen)| {
                if now.duration_since(seen) > Duration::from_secs(10) {
                    Some(id)
                } else {
                    None
                }
            })
            .collect();
        for peer_id in timed_out {
            remove_remote_peer(rt, peer_id, Departure::Silence);
        }

        let leader_now = is_slot_leader(rt);
        if let Ok(Some(old_slot)) = rt.session.tick(now, leader_now) {
            burn_slot(rt, old_slot);
            register_active_slots(rt);
            send_local_meta(rt, cam_on, sharing, is_muted);
        }

        if now.duration_since(rt.last_governor_tick) >= GOVERNOR_EVERY {
            rt.last_governor_tick = now;
            steer_cameras(rt, now);
            let cam_ema = rt.cam_encode_worker.ema_encode_ms();
            let scr_ema = rt
                .screen_encode_worker
                .as_ref()
                .map_or(0.0, VideoEncodeWorker::ema_encode_ms);
            let ema_ms = cam_ema.max(scr_ema);

            let next_thermal = if ema_ms > 46.0 {
                ThermalTier::CriticalThermal
            } else if ema_ms > 30.0 {
                ThermalTier::WarmOrLowBattery
            } else {
                ThermalTier::Nominal
            };
            if next_thermal != rt.active_thermal {
                rt.active_thermal = next_thermal;
                rt.opus_enc.set_thermal_tier(next_thermal);
            }

            let avail_kbps = rt.session.rate_controller.target_video_kbps();
            let jitter_ms = rt
                .session
                .rate_controller
                .last_jitter_ms()
                .max(rt.rx_monitor.jitter_ms());
            let line_loss_bps = loss_to_repair(rt);
            let mut next_audio_prof = AudioCodecProfile::select(avail_kbps, line_loss_bps);
            let people = 1 + rt.remote_order.len();
            if people >= QUIET_GROUP {
                let most = if people > BIG_GROUP { 2 } else { 3 };
                next_audio_prof.dtx = true;
                next_audio_prof.red_frames = next_audio_prof.red_frames.min(most);
            }
            if rt.host_line_is_full {
                next_audio_prof = next_audio_prof.lean();
            }
            if next_audio_prof != rt.active_audio_profile {
                rt.active_audio_profile = next_audio_prof;
                rt.opus_enc.apply_profile(next_audio_prof);
                rt.voice_bundler.set_profile(next_audio_prof);
            }
            if let Some(ref audio) = rt.audio {
                audio.set_network_jitter_ms(jitter_ms);
            }
            for (peer_id, wait_ms) in rt.rx_monitor.voice_wait_ms() {
                rt.playout.expect_wait(peer_id, wait_ms);
            }
            let count = rt.session.participant_count();
            let spares = spares_needed(4, line_loss_bps, false, is_near(rt)) as u32;
            let avail_kbps = avail_kbps * 4 / (4 + spares);
            let next_profile =
                VideoProfile::select_with_hysteresis(rt.active_profile, count, avail_kbps, cam_ema);
            let growing = next_profile.tier > rt.active_profile.tier;
            let settled = now >= rt.quality_hold_until;
            if next_profile != rt.active_profile && (!growing || settled) {
                if !growing {
                    rt.quality_hold_until = now + QUALITY_HOLD;
                }
                rt.active_profile = next_profile;
                if !sharing && let Some(ref cam) = rt.camera {
                    cam.set_target(next_profile.width, next_profile.height, next_profile.fps);
                }
            }

            let next_scr = VideoProfile::select_screen_with_hysteresis(
                rt.active_screen_profile,
                count,
                avail_kbps,
                scr_ema,
            );
            if next_scr != rt.active_screen_profile {
                rt.active_screen_profile = next_scr;
                if let Some(ref scr) = rt.screen {
                    scr.set_target(next_scr.width, next_scr.height, next_scr.fps);
                }
            }
        }

        let tier = QualityTier::from_available_kbps(rt.session.rate_controller.target_video_kbps());
        let audio_only = tier.preset().is_none();

        if rt.session.second_pin().is_some() {
            let telem_interval = if audio_only {
                Duration::from_secs(1)
            } else {
                TELEMETRY_INTERVAL * crowd_factor(rt)
            };
            if now.duration_since(rt.last_telemetry_send) >= telem_interval {
                let dt_secs = now
                    .duration_since(rt.last_telemetry_send)
                    .as_secs_f64()
                    .max(0.05);
                rt.last_tx_kbps = ((rt.tx_bytes_window as f64 * 8.0) / (dt_secs * 1000.0)) as u32;
                rt.tx_bytes_window = 0;
                rt.rx_bytes_window = 0;
                rt.media_packets_sent = [0, rt.media_packets_sent[0]];
                rt.last_telemetry_send = now;
                rt.telemetry_seq = rt.telemetry_seq.wrapping_add(1);
                let report = rt.rx_monitor.snapshot_and_reset(now).encode();
                let _ = rt.enqueue_sealed_media(2, 0, rt.telemetry_seq, &report);
            }

            if rt.meta_burst_remaining > 0
                && now.duration_since(rt.last_meta_burst) >= Duration::from_millis(24)
            {
                rt.meta_burst_remaining -= 1;
                rt.last_meta_burst = now;
                send_local_meta(rt, cam_on, sharing, is_muted);
                if std::mem::take(&mut rt.org_sync_wanted) {
                    rt.last_org_sync_send = now;
                    send_org_rejoin_now(rt);
                }
            } else if now.duration_since(rt.last_meta_send)
                >= if audio_only {
                    Duration::from_secs(3)
                } else {
                    Duration::from_secs(1)
                } * crowd_factor(rt)
            {
                rt.last_meta_send = now;
                send_local_meta(rt, cam_on, sharing, is_muted);
            }

            if now.duration_since(rt.last_org_sync_send)
                >= if audio_only {
                    Duration::from_secs(8)
                } else {
                    Duration::from_secs(3)
                } * crowd_factor(rt)
            {
                rt.last_org_sync_send = now;
                send_org_rejoin_now(rt);
            }
        }

        feed_speaker(rt, now);
        if let Some(ref mut audio) = rt.audio {
            while let Some(pcm) = audio.pop_20ms_capture() {
                if let Ok((encoded, rms, speaking)) = rt.opus_enc.process_and_encode(&pcm) {
                    if !is_muted && rms > HEARD_RMS {
                        rt.others_heard_me = now;
                    }
                    let active_voice = !is_muted && speaking;
                    if active_voice {
                        rt.local_speaking_until = now + LOCAL_SPEAK_HOLD;
                        rt.local_last_spoke = now;
                    }
                    if let Some(bundle) = rt.voice_bundler.push_encoded_20ms(encoded, active_voice)
                    {
                        rt.audio_seq = rt.audio_seq.wrapping_add(1);
                        let _ = enqueue_meeting_media(
                            &rt.v3,
                            &mut rt.session,
                            0,
                            VOICE_BUNDLE_TIER,
                            rt.audio_seq,
                            &bundle,
                        );
                    }
                }
            }
        }
        let local_speaking = !is_muted && now < rt.local_speaking_until;
        if local_speaking != rt.shown_speaking {
            rt.shown_speaking = local_speaking;
            ui.update(move |ui| ui.set_local_speaking(local_speaking));
        }

        if sharing
            && let (Some(ref mut cap), Some(ref mut enc)) =
                (rt.screen_audio.as_mut(), rt.screen_audio_enc.as_mut())
        {
            while let Some(pcm) = cap.pop_20ms() {
                if frame_rms_f32(&pcm) > 0.004 {
                    rt.local_screen_audio_until = now + SCREEN_AUDIO_HOLD;
                }
                if rt.session.second_pin().is_some()
                    && let Ok(encoded) = enc.encode_20ms(&pcm)
                {
                    rt.screen_audio_seq = rt.screen_audio_seq.wrapping_add(1);
                    let _ = enqueue_meeting_media(
                        &rt.v3,
                        &mut rt.session,
                        6,
                        3,
                        rt.screen_audio_seq,
                        &encoded,
                    );
                }
            }
        }

        if sharing && rt.screen.as_ref().is_some_and(ScreenCapture::is_ended) {
            stop_screen_share(rt, ui, flags, now);
            sharing = false;
        }

        if cam_on {
            let cam_prof = if sharing {
                VideoProfile::low_restricted()
            } else {
                rt.active_profile
            };
            if let Some(frame) = rt.camera.as_ref().and_then(CameraCapture::take_latest) {
                let shown = take_camera_turn(rt, now);
                let should_encode = rt.session.second_pin().is_some() && !audio_only && shown;
                rt.cam_encode_worker.submit(
                    frame,
                    cam_prof,
                    rt.active_thermal,
                    true,
                    should_encode,
                );
            }
            if let Some(preview) = rt.cam_encode_worker.take_local_preview() {
                ui.show_picture(Picture::MyCamera, &preview);
            }
        }

        if sharing && let Some(ref scr_enc) = rt.screen_encode_worker {
            if let Some(frame) = rt.screen.as_ref().and_then(ScreenCapture::take_latest) {
                let should_encode = rt.session.second_pin().is_some() && !audio_only;
                scr_enc.submit(
                    frame,
                    rt.active_screen_profile,
                    rt.active_thermal,
                    false,
                    should_encode,
                );
            }
            if let Some(preview) = scr_enc.take_local_preview() {
                ui.show_picture(Picture::MyScreen, &preview);
            }
        }

        for encoded in rt.cam_encode_worker.drain_encoded() {
            if cam_on && !audio_only && rt.session.second_pin().is_some() {
                send_picture(rt, 1, &encoded, now);
            }
        }

        if let Some(ref scr_enc) = rt.screen_encode_worker {
            for encoded in scr_enc.drain_encoded() {
                if sharing && !audio_only && rt.session.second_pin().is_some() {
                    send_picture(rt, 7, &encoded, now);
                }
            }
        }

        measure_distance(rt, now);
        maybe_send_sfu_sub(rt, now);
        let usual_kbps = rt.session.rate_controller.target_video_kbps();
        while let Some(pkt) = rt.session.tx_queue.pop_due(usual_kbps, now) {
            if matches!(pkt.get(7), Some(0 | 1 | 6 | 7)) {
                rt.media_packets_sent[0] = rt.media_packets_sent[0].saturating_add(1);
            }
            send_media_packet(rt, &pkt, now);
        }
        maybe_send_cover_packet(rt, now);

        if rt.session.live_key().is_some() {
            rt.session
                .sync_participant_count((1 + rt.remote_order.len()).max(2));
        }

        if let Some(code) = rt.session.second_pin()
            && rt.shown_code != code
        {
            let code = code.to_owned();
            rt.note_code(&code);
            rt.shown_code.clone_from(&code);
            ui.update(move |ui| ui.set_mutual_pin(code.into()));
        }

        if rt.group_sas_dirty || !rt.security_code_shown {
            publish_group_sas(rt, ui);
            if rt.group_sas_dirty {
                ui.update(|ui| ui.set_e2ee_verified(false));
            }
            rt.group_sas_dirty = false;
        }

        if now.duration_since(rt.last_view) >= VIEW_STEP {
            rt.last_view = now;
            ui.show(call_view(rt, is_muted, cam_on, sharing, now));
        }
    }
    abort_message
}

fn maybe_initiate_relay_session(rt: &mut ActiveRuntime, now: Instant) {
    let uses_relay = rt.relay_key.is_some() || rt.zero_trace || rt.configured_relay.port() == 3478;
    if !uses_relay || rt.relay_link.borrow().session_key().is_some() {
        return;
    }
    if rt
        .relay_session_sent
        .is_some_and(|t| now.duration_since(t) < Duration::from_secs(2))
    {
        return;
    }
    let slot = rt
        .session
        .initial_slot_id()
        .or_else(|| rt.session.second_slot_id())
        .unwrap_or(rt.member_slot);
    if let Ok(pkt) = rt.relay_link.borrow_mut().initiate_session(slot) {
        let _ = rt.socket.send_to(&pkt, rt.configured_relay);
        rt.relay_session_sent = Some(now);
    }
}

fn maybe_send_sfu_sub(rt: &mut ActiveRuntime, now: Instant) {
    if rt.session.live_key().is_none()
        || (!rt.has_relay_peers && !rt.zero_trace)
        || now.duration_since(rt.last_sfu_sub) < Duration::from_secs(1)
    {
        return;
    }
    rt.last_sfu_sub = now;
    let mut focus = [0u16; 9];
    let mut count = 0usize;
    let mut ranked: Vec<(u16, Option<Instant>)> = rt
        .remote_order
        .iter()
        .map(|&id| (id, rt.remote_last_spoke.get(&id).copied()))
        .collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1));
    if let Some(sticky) = rt.sticky_speaker
        && rt.remote_order.contains(&sticky)
    {
        focus[count] = sticky;
        count += 1;
    }
    for (id, _) in ranked {
        if count >= 9 {
            break;
        }
        if !focus[..count].contains(&id) {
            focus[count] = id;
            count += 1;
        }
    }
    let kbps = rt.session.rate_controller.target_video_kbps();
    let max_tier = if kbps >= 500 {
        2
    } else if kbps >= 150 {
        1
    } else {
        0
    };
    let sub = ControlSignal::SfuSubscribe {
        room_id: rt.session.room_id,
        sender_id: rt.session.local_sender_id,
        flags: u8::from(rt.remote_order.len() >= BIG_GROUP),
        max_tier,
        focus_peers: focus,
    };
    send_through_relay(&rt.socket, &rt.relay_link, &sub);
}

fn maybe_send_cover_packet(rt: &mut ActiveRuntime, now: Instant) {
    if !rt.cbr_shaping
        || rt.session.live_key().is_none()
        || now.duration_since(rt.last_tx_any) < Duration::from_millis(40)
    {
        return;
    }
    rt.cover_seq = rt.cover_seq.wrapping_add(1);
    if let Ok(cover) = rt.v3.seal_media_checked(
        rt.session.room_id,
        0,
        MEDIA_KIND_COVER,
        rt.cover_seq,
        &[0u8; 32],
    ) {
        send_media_packet(rt, &cover, now);
    }
}

fn remove_remote_peer(rt: &mut ActiveRuntime, peer_id: u16, how: Departure) {
    rt.remote_order.retain(|&id| id != peer_id);
    rt.direct_peers.remove(&peer_id);
    rt.remote_cam_on.remove(&peer_id);
    rt.remote_screen_on.remove(&peer_id);
    rt.remote_cam_off_at.remove(&peer_id);
    rt.remote_screen_off_at.remove(&peer_id);
    rt.remote_cam_last_frame.remove(&peer_id);
    rt.remote_screen_last_frame.remove(&peer_id);
    rt.remote_last_pli.retain(|&(id, _), _| id != peer_id);
    rt.remote_muted.remove(&peer_id);
    rt.remote_names.remove(&peer_id);
    rt.remote_tags.remove(&peer_id);
    rt.cam_reassemblers.remove(&peer_id);
    rt.screen_reassemblers.remove(&peer_id);
    rt.round_trips.remove(&peer_id);
    rt.remote_cam_rests.remove(&peer_id);
    far_call::forget_path(rt, peer_id);
    rt.opus_decs.remove(&peer_id);
    rt.voice_unpackers.remove(&peer_id);
    rt.playout.remove_peer(peer_id);
    rt.rx_monitor.remove_peer(peer_id);
    rt.opus_screen_decs.remove(&peer_id);
    rt.cam_decode_worker.remove_peer(peer_id);
    rt.screen_decode_worker.remove_peer(peer_id);
    rt.remote_last_seen.remove(&peer_id);
    rt.remote_audio_last_rx.remove(&peer_id);
    rt.remote_speaking_until.remove(&peer_id);
    rt.remote_screen_audio_until.remove(&peer_id);
    rt.remote_last_spoke.remove(&peer_id);
    rt.commits_repeated.remove(&peer_id);
    if rt.sticky_speaker == Some(peer_id) {
        rt.sticky_speaker = None;
    }
    let now = Instant::now();
    let was_member = rt
        .v3
        .member_sender_ids()
        .is_ok_and(|members| members.contains(&peer_id));
    if was_member {
        keep_code_for_return(rt, now);
    }
    let was_host = rt.is_group_host;
    hand_over_hosting(rt, peer_id, how, now);
    match how {
        Departure::Goodbye => {
            rt.said_goodbye.insert(peer_id);
        }
        Departure::Silence => rt.last_silence = Some(now),
    }
    if rt.is_group_host {
        remove_absent_members(rt, was_host, now);
    }
    rt.session.on_participant_left(peer_id);
    rt.session.sync_participant_count(1 + rt.remote_order.len());
    register_active_slots(rt);
}

#[allow(clippy::too_many_arguments)]
fn handle_incoming_control(
    rt: &mut ActiveRuntime,
    sig: ControlSignal,
    src: SocketAddr,
    now: Instant,
    ui: &CallUi,
    mic_flag: &Arc<AtomicBool>,
    cam_flag: &Arc<AtomicBool>,
    local_cam_on: bool,
    local_screen_on: bool,
    device_key: &[u8; 32],
    local_name: &str,
) -> Option<String> {
    let local_muted = mic_flag.load(Ordering::Relaxed);
    let punch_probe = matches!(&sig, ControlSignal::PunchProbe { .. });
    match sig {
        ControlSignal::JoinSlot {
            slot_id,
            sender_id,
            version,
            ..
        } => {
            if version != PROTOCOL_VERSION {
                let update = ControlSignal::UpdateNeeded {
                    slot_id,
                    sender_id,
                    version: PROTOCOL_VERSION,
                };
                send_control(&rt.socket, &rt.relay_link, &update, src);
            }
        }
        ControlSignal::Spake2Reply { .. }
        | ControlSignal::KeyConfirm { .. }
        | ControlSignal::HostConfirm { .. } => {}
        ControlSignal::PakeInit {
            slot_id,
            sender_id,
            payload,
            ..
        } => {
            if !rt.is_group_host
                || rt.session.sender_id_in_use(sender_id)
                || rt.v3.member_count() >= MOST_PEOPLE
                || rt.pending_guest_pake.is_some()
                || !far_call::may_use_code(rt, &slot_id, src)
                    && far_call::secret_for(rt, &slot_id).is_none()
            {
                return None;
            }
            if let Some(existing) = rt.pending_host_pakes.get(&sender_id)
                && existing.slot_id == slot_id
                && existing.msg1 == payload
            {
                let reply = ControlSignal::PakeResp {
                    slot_id,
                    room_id: rt.session.room_id,
                    sender_id: rt.session.local_sender_id,
                    target_sender_id: sender_id,
                    payload: existing.reply.clone(),
                };
                send_control(&rt.socket, &rt.relay_link, &reply, src);
                return None;
            }

            let prs = if let Some(secret) = far_call::secret_for(rt, &slot_id) {
                Some(secret)
            } else if rt.session.initial_slot_id() == Some(slot_id) {
                rt.session
                    .initial_pin()
                    .map(|pin| Zeroizing::new(pin.as_bytes().to_vec()))
            } else if rt.session.second_slot_id() == Some(slot_id) {
                rt.session
                    .second_pin()
                    .map(|pin| Zeroizing::new(pin.as_bytes().to_vec()))
            } else if let Some(pin) = rt.session.return_pin(&slot_id) {
                Some(Zeroizing::new(pin.as_bytes().to_vec()))
            } else if let Some((org_slot, org_secret)) = rt.session.organizer_rejoin()
                && org_slot == slot_id
            {
                Some(Zeroizing::new(org_secret.to_vec()))
            } else {
                None
            };
            let prs = prs?;
            let public_context =
                bind_public_context(PROTOCOL_VERSION, &slot_id, sender_id, HUSH_BROADCAST);
            let mut rng = OsEntropy;
            let Ok((responder, msg2)) = cpace_oquake_answer(
                &DST_CPACEOQUAKE_P384_1024,
                prs.as_slice(),
                &public_context,
                &[],
                &payload,
                &mut rng,
            ) else {
                return None;
            };
            let reply = ControlSignal::PakeResp {
                slot_id,
                room_id: rt.session.room_id,
                sender_id: rt.session.local_sender_id,
                target_sender_id: sender_id,
                payload: msg2.clone(),
            };
            send_control(&rt.socket, &rt.relay_link, &reply, src);
            rt.pending_host_pakes.insert(
                sender_id,
                PendingHostPake {
                    responder: Some(responder),
                    pake_key: None,
                    slot_id,
                    msg1: payload,
                    reply: msg2,
                    early_package: None,
                    created_at: now,
                },
            );
        }
        ControlSignal::PakeResp {
            slot_id,
            room_id,
            sender_id,
            target_sender_id,
            payload,
        } => {
            if target_sender_id != rt.session.local_sender_id || rt.joiner_awaiting_host_confirm {
                return None;
            }
            let mut pending = rt.pending_guest_pake.take()?;
            if pending.slot_id != slot_id {
                rt.pending_guest_pake = Some(pending);
                return None;
            }
            let Some(initiator) = pending.initiator.take() else {
                rt.pending_guest_pake = Some(pending);
                return None;
            };
            let public_context = bind_public_context(
                PROTOCOL_VERSION,
                &slot_id,
                rt.session.local_sender_id,
                HUSH_BROADCAST,
            );
            let mut rng = OsEntropy;
            let Ok((raw_pake_key, msg3, _)) = cpace_oquake_seal(
                &DST_CPACEOQUAKE_P384_1024,
                pending.prs.as_slice(),
                &public_context,
                &initiator,
                &payload,
                &mut rng,
            ) else {
                pending.initiator = Some(initiator);
                rt.pending_guest_pake = Some(pending);
                return None;
            };
            let pake_key = SessionKey::from_bytes(*raw_pake_key.as_bytes());
            let Ok(key_package) = rt.v3.key_package() else {
                return Some("Meeting ended".to_string());
            };
            let Ok(sealed_package) = seal_key_package(
                &pake_key,
                &slot_id,
                rt.session.local_sender_id,
                &key_package,
            ) else {
                return Some("Meeting ended".to_string());
            };
            pending.room_id = room_id;
            pending.host_sender_id = sender_id;
            pending.pake_key = Some(pake_key.clone());
            pending.prs.zeroize();
            rt.v3.set_pake_key(pake_key);
            rt.joiner_awaiting_host_confirm = true;
            rt.relay_expired_at = None;
            if src == rt.configured_relay {
                rt.relay_addr = src;
                rt.has_relay_peers = true;
            } else {
                rt.direct_peers.insert(sender_id, src);
            }
            let finish = ControlSignal::PakeFin {
                slot_id,
                room_id,
                sender_id: rt.session.local_sender_id,
                target_sender_id: sender_id,
                payload: msg3,
            };
            let package = ControlSignal::KeyPackage {
                slot_id,
                room_id,
                sender_id: rt.session.local_sender_id,
                target_sender_id: sender_id,
                payload: sealed_package,
            };
            let signals = [finish, package];
            for signal in &signals {
                send_control(&rt.socket, &rt.relay_link, signal, src);
            }
            let round_trip = rt.join_plan.take().map_or(Duration::ZERO, |plan| {
                now.duration_since(plan.last_offer_sent)
            });
            let gap = (round_trip * 2).max(FASTEST_CONFIRM_RETRY);
            rt.join_finish = Some(JoinFinish {
                signals,
                host: src,
                answered_at: now,
                next_send: now + gap,
                gap,
            });
            rt.pending_guest_pake = Some(pending);
        }
        ControlSignal::PakeFin {
            slot_id,
            sender_id,
            target_sender_id,
            payload,
            ..
        } => {
            if target_sender_id != rt.session.local_sender_id {
                return None;
            }
            let pending = rt.pending_host_pakes.get_mut(&sender_id)?;
            if pending.slot_id != slot_id {
                return None;
            }
            let responder = pending.responder.take()?;
            let mut rng = OsEntropy;
            let Ok((key, _)) =
                cpace_oquake_confirm(&DST_CPACEOQUAKE_P384_1024, &responder, &payload, &mut rng)
            else {
                pending.responder = Some(responder);
                return None;
            };
            pending.pake_key = Some(SessionKey::from_bytes(*key.as_bytes()));
            let early = pending.early_package.take();
            if early.is_some() && pending.pake_key.is_some() {
                let pending = rt.pending_host_pakes.remove(&sender_id)?;
                admit_group_member(
                    rt,
                    ui,
                    &pending,
                    early.as_deref().unwrap_or_default(),
                    sender_id,
                    src,
                    now,
                    device_key,
                    local_cam_on,
                    local_screen_on,
                    local_muted,
                    local_name,
                );
            }
        }
        ControlSignal::KeyPackage {
            slot_id,
            sender_id,
            target_sender_id,
            payload,
            ..
        } => {
            if target_sender_id != rt.session.local_sender_id {
                return None;
            }
            if let Some(sent) = rt.sent_welcomes.get_mut(&sender_id)
                && sent.slot_id == slot_id
            {
                if now.duration_since(sent.last_sent) >= WELCOME_REPEAT_AFTER {
                    sent.last_sent = now;
                    send_control(&rt.socket, &rt.relay_link, &sent.signal, src);
                }
                return None;
            }
            let pending = rt.pending_host_pakes.get_mut(&sender_id)?;
            if pending.slot_id != slot_id {
                return None;
            }
            if pending.pake_key.is_none() {
                pending.early_package = Some(payload);
                return None;
            }
            let pending = rt.pending_host_pakes.remove(&sender_id)?;
            admit_group_member(
                rt,
                ui,
                &pending,
                &payload,
                sender_id,
                src,
                now,
                device_key,
                local_cam_on,
                local_screen_on,
                local_muted,
                local_name,
            );
        }
        ControlSignal::Welcome {
            slot_id,
            room_id,
            sender_id,
            target_sender_id,
            payload,
        } => {
            if target_sender_id != rt.session.local_sender_id {
                return None;
            }
            let pending = rt.pending_guest_pake.take_if(|pending| {
                pending.slot_id == slot_id
                    && pending.host_sender_id == sender_id
                    && pending.room_id == room_id
            })?;
            let Some(pake_key) = pending.pake_key else {
                return Some("Meeting ended".to_string());
            };
            let Ok(welcome) = open_welcome(&pake_key, &slot_id, sender_id, &payload) else {
                return Some("Meeting ended".to_string());
            };
            if rt.v3.join_group(&welcome).is_err() {
                return Some("Meeting ended".to_string());
            }
            rt.v3.clear_pake_key();
            if !catch_up(rt) {
                return Some("You were removed from the meeting".to_string());
            }
            let Ok(code_key) = rt.v3.meeting_code_key() else {
                return Some("Meeting ended".to_string());
            };
            let participant_count = rt.v3.member_count();
            if rt
                .session
                .join_live_session(room_id, code_key, 0, participant_count, now)
                .is_err()
            {
                return Some("Meeting ended".to_string());
            }
            rt.relay_expired_at = None;
            rt.joiner_awaiting_host_confirm = false;
            rt.join_plan = None;
            rt.join_finish = None;
            far_call::arrived(rt, now);
            ui.update(|ui| ui.set_far_reply("".into()));
            rt.group_host = sender_id;
            if src == rt.configured_relay || rt.zero_trace {
                rt.relay_addr = rt.configured_relay;
                rt.has_relay_peers = true;
            }
            if !rt.zero_trace && rt.lan_socket.is_none() {
                rt.lan_socket = bind_lan_discovery_udp().ok().map(Wire::from);
            }
            rt.audio = open_sound(mic_flag);
            cam_flag.store(false, Ordering::Relaxed);
            rt.camera = None;
            rt.remote_last_seen.insert(sender_id, now);
            align_group_roster(rt, &[]);
            publish_group_sas(rt, ui);
            maybe_force_keyframe(rt, now);
            register_active_slots(rt);
            send_peer_meta_now(rt, false, false, local_muted, device_key, local_name);
            send_org_rejoin_now(rt);

            rt.shown_code = rt.session.second_pin().unwrap_or_default().to_owned();
            let code = rt.shown_code.clone();
            rt.note_code(&code);
            ui.update(move |ui| {
                ui.set_mic_muted(false);
                reset_meeting_controls(ui);
                ui.set_join_pin_input("".into());
                sync_pin_boxes(ui, "");
                ui.set_initial_pin("".into());
                ui.set_status_banner("".into());
                ui.set_status_is_error(false);
                ui.set_mutual_pin(code.into());
                ui.set_screen_mode(1);
            });

            let ack = ControlSignal::PunchAck {
                room_id,
                sender_id: rt.session.local_sender_id,
            };
            send_control(&rt.socket, &rt.relay_link, &ack, src);
        }
        ControlSignal::Commit {
            room_id,
            sender_id,
            payload,
            ..
        } => {
            if keep_early_commit(rt, room_id, sender_id, src, &payload)
                || room_id != rt.session.room_id
                || sender_id == rt.session.local_sender_id
                || rt.session.live_key().is_none()
            {
                return None;
            }
            let before = rt.v3.member_sender_ids().unwrap_or_default();
            let Ok(still_member) = rt.v3.process_commit_from(&payload, Some(sender_id)) else {
                return None;
            };
            if !still_member || !catch_up(rt) {
                return Some("You were removed from the meeting".to_string());
            }
            let Ok(members) = rt.v3.member_sender_ids() else {
                return None;
            };
            if !members.contains(&sender_id) {
                return None;
            }
            rt.group_host = sender_id;
            rt.is_group_host = false;
            if rt.remote_order.iter().any(|id| !members.contains(id)) {
                keep_code_for_return(rt, now);
            }
            adopt_group_code_key(rt, false, now);
            align_group_roster(rt, &before);
            publish_group_sas(rt, ui);
            ui.update(|ui| ui.set_e2ee_verified(false));
        }
        ControlSignal::PunchProbe { room_id, sender_id }
        | ControlSignal::PunchAck { room_id, sender_id } => {
            if sender_id == rt.session.local_sender_id
                || room_id != rt.session.room_id
                || rt.session.live_key().is_none()
                || rt.said_goodbye.contains(&sender_id)
            {
                return None;
            }
            insert_remote_peer_sorted(rt, sender_id);
            rt.remote_last_seen.insert(sender_id, now);
            request_keyframes(rt);
            rt.last_keyframe_force = now;
            rt.session.on_direct_punch_confirmed();
            announce_soon(rt);
            if punch_probe {
                let ack = ControlSignal::PunchAck {
                    room_id: rt.session.room_id,
                    sender_id: rt.session.local_sender_id,
                };
                send_control(&rt.socket, &rt.relay_link, &ack, src);
            }
        }
        ControlSignal::SlotExpired { slot_id } => {
            if src == rt.configured_relay
                && let Some(pending) = rt.pending_guest_pake.as_ref()
                && slot_id == pending.slot_id
                && !rt.joiner_awaiting_host_confirm
                && rt.relay_expired_at.is_none()
            {
                rt.relay_expired_at = Some(now);
            }
        }
        ControlSignal::SlotLocked { slot_id } => {
            if src == rt.configured_relay
                && let Some(pending) = rt.pending_guest_pake.as_ref()
                && slot_id == pending.slot_id
                && !rt.joiner_awaiting_host_confirm
                && rt.relay_expired_at.is_none()
            {
                rt.relay_expired_at = Some(now);
            }
        }
        ControlSignal::AuthFailed { .. } => {}
        ControlSignal::SlotTaken { slot_id } => {
            if src != rt.configured_relay {
                return None;
            }
            if rt.session.initial_slot_id() == Some(slot_id) {
                replace_initial_code(rt, ui, device_key);
            } else if rt.session.second_slot_id() == Some(slot_id)
                && rt.is_group_host
                && let Ok(Some(_)) = rt.session.replace_second_code(now)
            {
                register_active_slots(rt);
                send_peer_meta_now(
                    rt,
                    local_cam_on,
                    local_screen_on,
                    local_muted,
                    device_key,
                    local_name,
                );
            }
        }
        ControlSignal::UpdateNeeded {
            slot_id,
            sender_id,
            version,
        } => {
            if version != PROTOCOL_VERSION
                && sender_id == rt.session.local_sender_id
                && !rt.joiner_awaiting_host_confirm
                && let Some(pending) = rt.pending_guest_pake.as_ref()
                && slot_id == pending.slot_id
            {
                let message = if version > PROTOCOL_VERSION {
                    "Update hush to join this meeting"
                } else {
                    "The host needs to update hush"
                };
                return Some(message.to_string());
            }
        }
        _ => {}
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_group::v3::{HushGuest, HushHost};
    use core_net::relay_link::relay_open;

    const SLOT: [u8; 8] = [0x44; 8];
    const PRS: &[u8] = b"123456";

    fn context_for(guest_id: u16) -> Vec<u8> {
        bind_public_context(PROTOCOL_VERSION, &SLOT, guest_id, HUSH_BROADCAST)
    }

    pub(super) static ONE_CALL_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());
    const CODE: &str = "Ab3$kP";

    pub(super) struct Side {
        pub(super) rt: Box<ActiveRuntime>,
        buffers: CallBuffers,
        flags: CallFlags,
        ui: CallUi,
        ended: Option<String>,
    }

    impl Side {
        fn network(relay_addr: SocketAddr) -> CallNetwork {
            CallNetwork {
                socket: bind_udp_for_target(relay_addr, 0).unwrap(),
                relay_addr,
                relay_key: None,
                hop2: None,
                zero_trace: false,
                cbr_shaping: false,
            }
        }

        fn new(rt: Option<Box<ActiveRuntime>>, flags: CallFlags) -> Self {
            Self {
                rt: rt.expect("the call starts"),
                buffers: CallBuffers {
                    received: vec![0u8; core_net::chunk::MAX_MESSAGE_BYTES],
                    incoming: Vec::new(),
                    voices: Vec::new(),
                },
                flags,
                ui: CallUi::without_window(),
                ended: None,
            }
        }

        fn profile(device: u8) -> Arc<CallProfile> {
            Arc::new(CallProfile {
                name: format!("Device {device}"),
                device_key: [device; 32],
            })
        }

        pub(super) fn host(device: u8) -> Self {
            Self::host_through(device, SocketAddr::from(([127, 0, 0, 1], 9)))
        }

        fn host_through(device: u8, relay_addr: SocketAddr) -> Self {
            *LAST_MEETING.lock().unwrap() = None;
            let flags = CallFlags::default();
            let code = PinCode::parse(CODE).unwrap();
            let rt = start_hosting(
                Self::network(relay_addr),
                code,
                Self::profile(device),
                &flags,
                Instant::now(),
            );
            Self::new(rt, flags)
        }

        fn joining(device: u8, code: &str, other: &Side) -> Self {
            let port = other.rt.socket.local_addr().unwrap().port();
            Self::joining_through(device, code, SocketAddr::from(([127, 0, 0, 1], port)))
        }

        fn joining_through(device: u8, code: &str, relay_addr: SocketAddr) -> Self {
            let code = PinCode::parse(code).unwrap();
            let rt = start_joining(
                Self::network(relay_addr),
                &code,
                Self::profile(device),
                Instant::now(),
            );
            Self::new(rt, CallFlags::default())
        }

        fn step(&mut self) {
            if self.ended.is_none() {
                self.ended = advance_call(
                    &mut self.rt,
                    &mut self.buffers,
                    &self.ui,
                    &self.flags,
                    Instant::now(),
                );
            }
        }

        fn code(&self) -> String {
            self.rt.session.second_pin().unwrap_or_default().to_owned()
        }

        fn talks_to(&self, other: &Side) -> bool {
            self.rt.pending_guest_pake.is_none()
                && self
                    .rt
                    .remote_order
                    .contains(&other.rt.session.local_sender_id)
                && self.rt.session.organizer_rejoin().is_some()
                && self.code() == other.code()
        }
    }

    fn until(
        sides: &mut [&mut Side],
        limit: Duration,
        done: impl Fn(&[&mut Side]) -> bool,
    ) -> Duration {
        let started = Instant::now();
        while !done(sides) {
            let ended: Vec<_> = sides.iter().filter_map(|side| side.ended.clone()).collect();
            let waited = started.elapsed();
            assert!(waited < limit && ended.is_empty(), "{waited:?} {ended:?}");
            for side in sides.iter_mut() {
                side.step();
            }
            std::thread::sleep(CALL_STEP);
        }
        started.elapsed()
    }

    fn connect(sides: &mut [&mut Side]) -> Duration {
        until(sides, Duration::from_secs(15), |sides| {
            sides.iter().enumerate().all(|(i, one)| {
                one.rt.remote_order.len() + 1 == sides.len()
                    && sides
                        .iter()
                        .enumerate()
                        .all(|(j, other)| i == j || one.talks_to(other))
            })
        })
    }

    fn until_alone(side: &mut Side) -> Duration {
        let started = Instant::now();
        while !side.rt.remote_order.is_empty() {
            assert!(started.elapsed() < Duration::from_secs(15));
            side.step();
            std::thread::sleep(CALL_STEP);
        }
        started.elapsed()
    }

    #[test]
    fn someone_who_left_comes_back_with_any_code_they_saw() {
        let _alone = ONE_CALL_AT_A_TIME.lock();
        let mut host = Side::host(1);
        let mut guest = Side::joining(2, CODE, &host);
        println!("first join: {:?}", connect(&mut [&mut host, &mut guest]));
        let shown = guest.code();
        assert_ne!(shown, CODE);

        for code in [CODE, shown.as_str()] {
            drop(guest);
            println!("goodbye heard after {:?}", until_alone(&mut host));
            assert_ne!(host.code(), shown);
            guest = Side::joining(2, code, &host);
            println!("back again: {:?}", connect(&mut [&mut host, &mut guest]));
        }

        let old_org = guest
            .rt
            .session
            .organizer_rejoin()
            .expect("rejoin credential");
        drop(guest);
        until_alone(&mut host);
        let new_org = host
            .rt
            .session
            .organizer_rejoin()
            .expect("rejoin credential");
        assert_ne!(
            old_org.0, new_org.0,
            "removal must rotate the rejoin credential"
        );
        assert!(!host.rt.session.accepts_code_attempt(&old_org.0));
        let window_over = Instant::now() + core_net::RETURN_WINDOW;
        host.rt.session.take_expired_return_slots(window_over);
        assert!(host.rt.session.return_slot_ids().is_empty());
        guest = Side::joining(2, CODE, &host);
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(2) {
            host.step();
            guest.step();
            std::thread::sleep(CALL_STEP);
        }
        assert!(
            !host
                .rt
                .remote_order
                .contains(&guest.rt.session.local_sender_id),
            "an expired return code must not get back in"
        );
        assert!(!host.rt.session.accepts_code_attempt(&old_org.0));
    }

    #[test]
    fn only_the_host_can_broadcast_or_replace_the_organizer_rejoin_code() {
        let _alone = ONE_CALL_AT_A_TIME.lock();
        let mut host = Side::host(1);
        let mut guest = Side::joining(2, CODE, &host);
        connect(&mut [&mut host, &mut guest]);

        let original = host.rt.session.organizer_rejoin().expect("host credential");
        let seq = guest.rt.org_sync_seq;
        guest.rt.org_sync_seq = 0;
        send_org_rejoin_now(&mut guest.rt);
        assert_eq!(
            guest.rt.org_sync_seq, 0,
            "guests must not broadcast the credential"
        );
        guest.rt.org_sync_seq = seq;

        let forged = encode_org_rejoin_meta([9; 8], [7; ORG_REJOIN_SECRET_LEN]);
        let _ = guest.rt.enqueue_sealed_media(5, 0, 4242, &forged);
        for _ in 0..20 {
            host.step();
            guest.step();
            std::thread::sleep(CALL_STEP);
        }
        assert_eq!(host.rt.session.organizer_rejoin(), Some(original));
        assert_eq!(guest.rt.session.organizer_rejoin(), Some(original));
    }

    fn arrive(mut guest: Side, host: &Side) -> Side {
        let port = host.rt.socket.local_addr().unwrap().port();
        let far = guest.rt.far.guest.as_mut().unwrap();
        let there = SocketAddr::from(([127, 0, 0, 1], port));
        far.note_door(there, [0; 4], Instant::now());
        guest.rt.far.next_offer = None;
        guest
    }

    fn invited(device: u8, invitation: &Invitation, host: &Side) -> Side {
        invited_with(device, invitation, host, false)
    }

    fn invited_with(device: u8, invitation: &Invitation, host: &Side, strangers: bool) -> Side {
        let rt = far_call::start_joining(
            Side::network(SocketAddr::from(([127, 0, 0, 1], 9))),
            invitation.clone(),
            strangers,
            None,
            Side::profile(device),
            Instant::now(),
        );
        arrive(Side::new(rt, CallFlags::default()), host)
    }

    #[test]
    fn far_guests_join_with_one_invitation_and_come_back_with_the_code() {
        let _alone = ONE_CALL_AT_A_TIME.lock();
        let mut host = Side::host(1);
        far_call::invite(&mut host.rt, false, Instant::now());
        let invitation = host.rt.far.hosts[0].invitation().clone();
        let mut bob = invited(2, &invitation, &host);
        println!("first guest: {:?}", connect(&mut [&mut host, &mut bob]));
        let mut carol = invited(3, &invitation, &host);
        let took = connect(&mut [&mut host, &mut bob, &mut carol]);
        println!("second guest: {took:?}");

        let shown = bob.code();
        drop(bob);
        until(
            &mut [&mut host, &mut carol],
            Duration::from_secs(5),
            |sides| sides.iter().all(|side| side.rt.remote_order.len() == 1),
        );
        let relay = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        relay.set_nonblocking(true).unwrap();
        let back = Side::joining_through(2, &shown, relay.local_addr().unwrap());
        let mut bob = arrive(back, &host);
        let took = connect(&mut [&mut host, &mut bob, &mut carol]);
        assert!(
            relay.recv_from(&mut [0; 2_048]).is_ok(),
            "the relay is asked too"
        );
        println!("back with the code: {took:?}");
    }

    #[test]
    fn group_changes_that_arrive_in_the_wrong_order_are_all_taken() {
        let _alone = ONE_CALL_AT_A_TIME.lock();
        let mut host = Side::host(1);
        let mut guest = Side::joining(2, CODE, &host);
        connect(&mut [&mut host, &mut guest]);
        let mut commits: Vec<Vec<u8>> = (60_001..60_006)
            .map(|id| {
                let newcomer = HushMeeting::new(id).unwrap();
                let package = newcomer.key_package().unwrap();
                host.rt.v3.add_member(&package).unwrap().0
            })
            .collect();
        commits.rotate_left(1);
        commits.swap(1, 2);
        let (room_id, sender_id) = (host.rt.session.room_id, host.rt.session.local_sender_id);
        let src = guest.rt.configured_relay;
        for payload in commits {
            assert_ne!(guest.rt.v3.epoch(), host.rt.v3.epoch());
            let commit = ControlSignal::Commit {
                slot_id: [0; 8],
                room_id,
                sender_id,
                target_sender_id: HUSH_BROADCAST,
                payload,
            };
            let ended = handle_incoming_control(
                &mut guest.rt,
                commit,
                src,
                Instant::now(),
                &guest.ui,
                &guest.flags.mic_muted,
                &guest.flags.camera_on,
                false,
                false,
                &[2; 32],
                "guest",
            );
            assert!(ended.is_none());
        }
        assert_eq!(guest.rt.v3.epoch(), host.rt.v3.epoch());
        assert_eq!(guest.rt.v3.member_count(), 7);
        assert!(guest.rt.early_commits.is_empty());
    }

    #[test]
    fn a_full_group_can_still_let_its_last_member_in() {
        let mut host = HushMeeting::new(1).unwrap();
        host.create_group().unwrap();
        let mut newcomer = |id: u16| {
            let guest = HushMeeting::new(id).unwrap();
            let package = guest.key_package().unwrap();
            (host.add_member(&package).unwrap().1, guest)
        };
        for id in 2..MOST_PEOPLE as u16 {
            newcomer(id);
        }
        let (welcome, mut last) = newcomer(MOST_PEOPLE as u16);
        println!("the last welcome has {} bytes", welcome.len());
        let most_with_every_key = welcome.len() + (MOST_PEOPLE - 1) * 1_800;
        assert!(most_with_every_key < core_net::hushv3::HUSH_FRAME_MAX_PAYLOAD);
        let frame = core_net::hushv3::encode(21, &[7; 8], 1, 1, 32, &welcome);
        let route = Route {
            slot_id: [7; 8],
            sender_id: 1,
            kind: 21,
        };
        let mut together = Reassembler::default();
        let source = SocketAddr::from(([127, 0, 0, 1], 9));
        let whole = split_message(route, 5, None, &frame)
            .unwrap()
            .iter()
            .filter_map(|part| Chunk::decode(part).ok())
            .find_map(|chunk| together.accept(source, chunk, Instant::now()))
            .unwrap();
        let read = core_net::hushv3::decode(&whole).unwrap();
        last.join_group(read.payload).unwrap();
        assert_eq!(last.member_count(), MOST_PEOPLE);
    }

    #[test]
    fn the_others_stay_together_when_the_one_passing_everything_on_leaves() {
        let _alone = ONE_CALL_AT_A_TIME.lock();
        for agreed in [true, false] {
            let mut host = Side::host(1);
            far_call::invite(&mut host.rt, false, Instant::now());
            let mut invitation = host.rt.far.hosts[0].invitation().clone();
            invitation.drawers = vec!["192.0.2.1:6881".parse().unwrap()];
            let open = core_net::far::FarHost::new(invitation.clone(), Vec::new(), 40_000);
            let mut newer = Invitation::new(minutes_now());
            newer.drawers = invitation.drawers.clone();
            let newer = core_net::far::FarHost::new(newer, Vec::new(), 40_000);
            host.rt.far.hosts = vec![open, newer];
            let mut bob = invited_with(2, &invitation, &host, agreed);
            connect(&mut [&mut host, &mut bob]);
            let mut carol = invited_with(3, &invitation, &host, agreed);
            connect(&mut [&mut host, &mut bob, &mut carol]);
            let seen = host.code();
            drop(host);
            until(
                &mut [&mut bob, &mut carol],
                Duration::from_secs(5),
                |sides| sides.iter().all(|side| side.rt.remote_order.len() == 1),
            );
            let alone = Instant::now();
            until(
                &mut [&mut bob, &mut carol],
                Duration::from_secs(5),
                |sides| {
                    sides.iter().all(|side| {
                        let heard = side.rt.remote_last_seen.values().max();
                        heard.is_some_and(|&at| at > alone + Duration::from_secs(1))
                    })
                },
            );
            assert_ne!(bob.rt.is_group_host, carol.rt.is_group_host);
            let next = if bob.rt.is_group_host { &bob } else { &carol };
            assert_eq!(next.rt.far.hosts.len(), 2 * usize::from(agreed));
            if agreed {
                let mut dan = invited_with(4, &invitation, next, true);
                let took = connect(&mut [&mut bob, &mut carol, &mut dan]);
                println!("someone new with the old invitation: {took:?}");
                let next = if bob.rt.is_group_host { &bob } else { &carol };
                let nowhere = SocketAddr::from(([127, 0, 0, 1], 9));
                let back = Side::joining_through(1, &seen, nowhere);
                let mut back = arrive(back, next);
                let took = connect(&mut [&mut bob, &mut carol, &mut dan, &mut back]);
                println!("the first host is back with the code: {took:?}");
            }
        }
    }

    #[test]
    fn the_host_lowers_the_number_of_cameras_for_everyone() {
        let _alone = ONE_CALL_AT_A_TIME.lock();
        let mut host = Side::host(1);
        far_call::invite(&mut host.rt, false, Instant::now());
        let invitation = host.rt.far.hosts[0].invitation().clone();
        let mut bob = invited(2, &invitation, &host);
        connect(&mut [&mut host, &mut bob]);
        let mut carol = invited(3, &invitation, &host);
        connect(&mut [&mut host, &mut bob, &mut carol]);
        until(
            &mut [&mut host, &mut bob, &mut carol],
            Duration::from_secs(5),
            |sides| sides.iter().all(|side| side.rt.cameras_allowed == Some(3)),
        );
        for loss in [6_000, 4_000] {
            for peer in host.rt.remote_order.clone() {
                host.rt.host_line.hear(peer, loss, 870, Instant::now());
            }
            host.rt.remote_cam_on = host.rt.remote_order.iter().map(|&id| (id, true)).collect();
        }
        let now = Instant::now();
        let load = Load {
            video_kbps: 2_700.0,
            other_kbps: 200.0,
        };
        let later = now + Duration::from_secs(3);
        for peer in host.rt.remote_order.clone() {
            host.rt.host_line.hear(peer, 4_000, 870, later);
        }
        host.rt.host_line.steer(3, 3, load, false, later);
        assert!(host.rt.host_line.steer(3, 3, load, false, later));
        host.rt.cameras_allowed = host.rt.host_line.allowed();
        host.rt.host_line_is_full = true;
        host.rt.meta_burst_remaining = 3;
        assert_eq!(host.rt.cameras_allowed, Some(1));
        until(
            &mut [&mut host, &mut bob, &mut carol],
            Duration::from_secs(5),
            |sides| {
                sides
                    .iter()
                    .all(|side| side.rt.cameras_allowed == Some(1) && side.rt.host_line_is_full)
            },
        );
        let ids = [&bob, &carol].map(|side| side.rt.session.local_sender_id);
        bob.rt.remote_cam_rests.insert(ids[1], true);
        carol.rt.remote_cam_rests.insert(ids[0], true);
        let turns = [&mut bob, &mut carol].map(|side| take_camera_turn(&mut side.rt, now));
        assert_eq!(turns, [ids[0] < ids[1], ids[1] < ids[0]]);
        for limit in 0..=9 {
            let read = |full| read_camera_limit(camera_limit_code(Some(limit), full));
            assert_eq!(read(false), (Some(limit), false));
            assert_eq!(read(true), (Some(limit), limit <= 4));
        }
        assert_eq!(
            read_camera_limit(camera_limit_code(None, true)),
            (None, false)
        );
    }

    #[test]
    fn a_leaving_host_introduces_the_next_two_to_everyone() {
        let _alone = ONE_CALL_AT_A_TIME.lock();
        let mut host = Side::host(1);
        far_call::invite(&mut host.rt, false, Instant::now());
        let v4 = |last: u8| SocketAddr::from(([45, 18, 0, last], 4_000));
        let v6 = |last: u16| SocketAddr::from(([0x2a00, 5, 0, 0, 0, 0, 0, last], 4_000));
        let now = Instant::now();
        host.rt.remote_order = vec![40, 10, 30, 20];
        for (id, first, second) in [
            (10, v4(10), Some(v6(10))),
            (20, v6(20), None),
            (30, v4(30), None),
            (40, SocketAddr::from(([192, 168, 7, 40], 4_040)), None),
        ] {
            far_call::note_path(&mut host.rt, id, first, now);
            if let Some(second) = second {
                far_call::note_path(&mut host.rt, id, second, now);
            }
        }
        assert_eq!(host.rt.direct_peers[&10], v4(10));
        let letters = far_call::introductions(&host.rt);
        let told = |side: &mut Side, to: SocketAddr| {
            let (_, letter) = letters.iter().find(|(there, _)| *there == to).unwrap();
            far_call::note_introduction(&mut side.rt, letter);
            side.rt.far.introduced.clone()
        };
        let mut reader = Side::host(2);
        assert_eq!(told(&mut reader, v4(10)).len(), 3);
        assert!(told(&mut reader, v4(10)).contains(&(20, v6(20))));
        assert!(told(&mut reader, v6(20)).contains(&(10, v6(10))));
        let of_30 = told(&mut reader, v4(30));
        assert_eq!(
            of_30.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
            [10, 20]
        );
        assert!(of_30.contains(&(10, v4(10))));
        let code = compute_slot_id(&PinCode::parse(CODE).unwrap());
        assert!(!far_call::may_use_code(&host.rt, &code, v4(10)));
        assert!(!far_call::may_use_code(&host.rt, &code, v6(20)));
        let near = SocketAddr::from(([192, 168, 7, 40], 4_040));
        assert!(far_call::may_use_code(&host.rt, &code, near));
        host.rt.far.hosts.clear();
        assert!(far_call::may_use_code(&host.rt, &code, v4(10)));
    }

    #[test]
    fn a_new_invitation_never_ends_an_open_one() {
        let _alone = ONE_CALL_AT_A_TIME.lock();
        let mut host = Side::host(1);
        let slots = |host: &Side| -> Vec<[u8; 8]> {
            let hosts = host.rt.far.hosts.iter();
            hosts.map(|host| host.invitation().slot_id()).collect()
        };
        for _ in 0..5 {
            far_call::invite(&mut host.rt, false, Instant::now());
        }
        let open = slots(&host);
        far_call::invite(&mut host.rt, false, Instant::now());
        assert_eq!((open.len(), slots(&host)), (5, open.clone()));
        let ended = Invitation::new(minutes_now());
        host.rt.far.hosts[2] = core_net::far::FarHost::new(ended, Vec::new(), 40_000);
        far_call::invite(&mut host.rt, false, Instant::now());
        let now_open = slots(&host);
        assert_eq!(now_open.len(), 5);
        assert!([0, 1, 3, 4].iter().all(|&i| now_open.contains(&open[i])));
    }

    #[test]
    fn an_invitation_that_is_over_lets_nobody_in() {
        let _alone = ONE_CALL_AT_A_TIME.lock();
        let mut host = Side::host(1);
        let invitation = Invitation::new(minutes_now());
        let over = core_net::far::FarHost::new(invitation.clone(), Vec::new(), 40_000);
        host.rt.far.hosts.push(over);
        let mut guest = invited(2, &invitation, &host);
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(2) {
            host.step();
            guest.step();
            std::thread::sleep(CALL_STEP);
        }
        assert!(host.rt.pending_host_pakes.is_empty());
        assert_eq!(host.rt.v3.member_count(), 1);
    }

    #[test]
    fn another_device_can_use_the_code_that_was_showing() {
        let _alone = ONE_CALL_AT_A_TIME.lock();
        let mut host = Side::host(1);
        let mut guest = Side::joining(2, CODE, &host);
        connect(&mut [&mut host, &mut guest]);
        let shown = guest.code();
        drop(guest);
        until_alone(&mut host);
        *LAST_MEETING.lock().unwrap() = None;

        let mut other = Side::joining(3, &shown, &host);
        println!("other device: {:?}", connect(&mut [&mut host, &mut other]));
    }

    #[test]
    fn the_person_who_started_the_call_can_leave_and_come_back() {
        let _alone = ONE_CALL_AT_A_TIME.lock();
        for app_was_restarted in [false, true] {
            let mut host = Side::host(1);
            let mut guest = Side::joining(2, CODE, &host);
            connect(&mut [&mut host, &mut guest]);
            assert!(!guest.rt.is_group_host);
            drop(host);
            until_alone(&mut guest);
            assert!(guest.rt.is_group_host);
            if app_was_restarted {
                *LAST_MEETING.lock().unwrap() = None;
            }
            let mut back = Side::joining(1, CODE, &guest);
            println!("host is back: {:?}", connect(&mut [&mut guest, &mut back]));
            assert!(!back.rt.is_group_host);
        }
    }

    #[test]
    fn the_last_one_left_can_let_everyone_back_in() {
        let _alone = ONE_CALL_AT_A_TIME.lock();
        let mut host = Side::host(1);
        let mut bob = Side::joining(2, CODE, &host);
        connect(&mut [&mut host, &mut bob]);
        let code = host.code();
        let mut cyd = Side::joining(3, &code, &host);
        println!("third: {:?}", connect(&mut [&mut host, &mut bob, &mut cyd]));

        let shown = bob.code();
        drop(bob);
        until(
            &mut [&mut host, &mut cyd],
            Duration::from_secs(15),
            |sides| sides.iter().all(|side| side.rt.remote_order.len() == 1),
        );
        drop(host);
        until_alone(&mut cyd);
        assert!(cyd.rt.is_group_host);
        assert_eq!(cyd.rt.v3.member_count(), 1);

        *LAST_MEETING.lock().unwrap() = None;
        let mut other = Side::joining(4, &shown, &cyd);
        connect(&mut [&mut cyd, &mut other]);
        let mut back = Side::joining(1, &shown, &cyd);
        connect(&mut [&mut cyd, &mut other, &mut back]);
    }

    fn fall_silent(side: &mut Side, peer_ids: &[u16]) {
        let long_ago = Instant::now() - Duration::from_secs(11);
        for peer_id in peer_ids {
            if let Some(seen) = side.rt.remote_last_seen.get_mut(peer_id) {
                *seen = long_ago;
            }
        }
    }

    fn miss_everything(side: &mut Side) {
        let mut buffer = vec![0u8; core_net::chunk::MAX_MESSAGE_BYTES];
        let mut missed = Vec::new();
        drain_udp_packets(&side.rt.socket, &mut buffer, &mut missed);
        if let Some(lan) = &side.rt.lan_socket {
            drain_udp_packets(lan, &mut buffer, &mut missed);
        }
    }

    struct MeetingPoint {
        addr: SocketAddr,
        closed: Arc<AtomicBool>,
    }

    impl MeetingPoint {
        fn open() -> Self {
            let socket = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
            let wait = Some(Duration::from_millis(20));
            socket.set_read_timeout(wait).unwrap();
            let addr = socket.local_addr().unwrap();
            let closed = Arc::new(AtomicBool::new(false));
            let done = Arc::clone(&closed);
            std::thread::spawn(move || {
                let mut known: Vec<SocketAddr> = Vec::new();
                let mut packet = vec![0u8; core_net::chunk::MAX_MESSAGE_BYTES];
                while !done.load(Ordering::Relaxed) {
                    let Ok((len, src)) = socket.recv_from(&mut packet) else {
                        continue;
                    };
                    if !known.contains(&src) {
                        known.push(src);
                    }
                    for &dst in known.iter().filter(|&&dst| dst != src) {
                        let _ = socket.send_to(&packet[..len], dst);
                    }
                }
            });
            Self { addr, closed }
        }

        fn four_people(&self) -> [Side; 4] {
            let mut host = Side::host_through(1, self.addr);
            let mut bob = Side::joining_through(2, CODE, self.addr);
            connect(&mut [&mut host, &mut bob]);
            let mut cyd = Side::joining_through(3, &host.code(), self.addr);
            connect(&mut [&mut host, &mut bob, &mut cyd]);
            let mut dan = Side::joining_through(4, &host.code(), self.addr);
            connect(&mut [&mut host, &mut bob, &mut cyd, &mut dan]);
            [host, bob, cyd, dan]
        }
    }

    impl Drop for MeetingPoint {
        fn drop(&mut self) {
            self.closed.store(true, Ordering::Relaxed);
        }
    }

    #[test]
    fn two_people_dropping_out_at_once_leave_a_working_meeting() {
        let _alone = ONE_CALL_AT_A_TIME.lock();
        for goodbye in [true, false] {
            let place = MeetingPoint::open();
            let [host, bob, mut cyd, mut dan] = place.four_people();
            let gone = [&host, &bob].map(|side| side.rt.session.local_sender_id);
            let shown = host.code();
            if goodbye {
                drop((bob, host));
            } else {
                std::mem::forget((bob, host));
                std::thread::sleep(Duration::from_millis(60));
                for side in [&mut cyd, &mut dan] {
                    miss_everything(side);
                    fall_silent(side, &gone);
                }
            }
            let settled = until(
                &mut [&mut cyd, &mut dan],
                Duration::from_secs(15),
                |sides| {
                    sides.iter().all(|side| {
                        side.rt.remote_order.len() == 1 && side.rt.v3.member_count() == 2
                    })
                },
            );
            println!("two left (goodbye: {goodbye}): {settled:?}");
            assert_ne!(cyd.rt.is_group_host, dan.rt.is_group_host);
            assert_eq!(cyd.rt.group_host, dan.rt.group_host);

            *LAST_MEETING.lock().unwrap() = None;
            let mut back = Side::joining_through(5, &shown, place.addr);
            connect(&mut [&mut cyd, &mut dan, &mut back]);
        }
    }

    #[test]
    fn someone_who_left_does_not_flicker_back() {
        let _alone = ONE_CALL_AT_A_TIME.lock();
        let place = MeetingPoint::open();
        let [mut host, bob, mut cyd, mut dan] = place.four_people();
        let gone = bob.rt.session.local_sender_id;
        let room_id = bob.rt.session.room_id;
        let late = bob.rt.v3.seal_media(room_id, 0, 4, 9_999, b"late").unwrap();
        let port = cyd.rt.socket.local_addr().unwrap().port();
        drop(bob);
        let started = Instant::now();
        let mut left = false;
        while !left || started.elapsed() < Duration::from_millis(700) {
            assert!(started.elapsed() < Duration::from_secs(15));
            for side in [&mut host, &mut cyd, &mut dan] {
                side.step();
            }
            let shown = cyd.rt.remote_order.contains(&gone);
            assert!(!(left && shown), "back after {:?}", started.elapsed());
            left |= !shown;
            let there = SocketAddr::from(([127, 0, 0, 1], port));
            dan.rt.socket.send_to(&late, there).unwrap();
            std::thread::sleep(CALL_STEP);
        }
        assert_eq!(cyd.rt.v3.member_count(), 3);
    }

    #[test]
    fn everything_is_sent_once_to_the_one_who_passes_it_along() {
        let _alone = ONE_CALL_AT_A_TIME.lock();
        let rt = &mut Side::host(1).rt;
        let first = SocketAddr::from(([192, 0, 2, 1], 4_000));
        let second = SocketAddr::from(([192, 0, 2, 2], 4_000));
        assert_eq!(media_targets(rt), [rt.relay_addr]);
        rt.direct_peers = HashMap::from([(1, first), (2, first), (3, first)]);
        assert_eq!(media_targets(rt), [first]);
        rt.direct_peers.insert(4, second);
        rt.has_relay_peers = true;
        let targets = media_targets(rt);
        assert_eq!(targets.len(), 3);
        assert!(
            [first, second, rt.relay_addr]
                .iter()
                .all(|dst| targets.contains(dst))
        );
    }

    #[test]
    fn losing_my_own_connection_does_not_make_me_the_host() {
        let _alone = ONE_CALL_AT_A_TIME.lock();
        let mut host = Side::host(1);
        let mut bob = Side::joining(2, CODE, &host);
        connect(&mut [&mut host, &mut bob]);
        let code = host.code();
        let mut cyd = Side::joining(3, &code, &host);
        connect(&mut [&mut host, &mut bob, &mut cyd]);

        let long_ago = Instant::now() - Duration::from_secs(11);
        for seen in bob.rt.remote_last_seen.values_mut() {
            *seen = long_ago;
        }
        bob.rt.socket = bind_udp_for_target(bob.rt.configured_relay, 0)
            .unwrap()
            .into();
        until_alone(&mut bob);
        assert!(!bob.rt.is_group_host);
        assert_eq!(bob.rt.v3.member_count(), 3);
    }

    struct Talker {
        encoder: OpusMediaEncoder,
        next: u32,
        phase: f32,
    }

    impl Talker {
        fn new() -> Self {
            Self {
                encoder: OpusMediaEncoder::new(32_000).unwrap(),
                next: 1,
                phase: 0.0,
            }
        }

        fn packet(&mut self, frames: u32) -> Vec<u8> {
            let mut packet = vec![frames as u8];
            packet.extend(self.next.to_be_bytes());
            for _ in 0..frames {
                let mut pcm = [0.0f32; VOICE_FRAME_SAMPLES];
                for sample in &mut pcm {
                    *sample = 0.3 * self.phase.sin();
                    self.phase += std::f32::consts::TAU * 220.0 / 48_000.0;
                }
                let coded = self.encoder.encode_20ms(&pcm).unwrap();
                packet.push(coded.len() as u8);
                packet.extend(coded);
                self.next += 1;
            }
            packet
        }

        fn sign_of_life(&mut self) -> Vec<u8> {
            let mut packet = vec![0u8];
            packet.extend(self.next.to_be_bytes());
            self.next += 1;
            packet
        }
    }

    fn hear(rt: &mut ActiveRuntime, peer_id: u16, packet: Option<Vec<u8>>) -> bool {
        if let Some(packet) = packet {
            let tier = core_media::VOICE_BUNDLE_TIER;
            for pcm in hear_voice(rt, peer_id, tier, &packet, Instant::now()) {
                rt.playout.push((peer_id, 0), &pcm);
            }
        }
        bridge_voice_gaps(rt);
        frame_rms_f32(&rt.playout.next_frame()) > 0.05
    }

    #[test]
    fn speech_after_a_pause_is_heard_at_once() {
        let _alone = ONE_CALL_AT_A_TIME.lock();
        let rt = &mut Side::host(1).rt;
        for pause in [0, 1, 3, 8, 9, 14, 40] {
            let peer_id = 300 + pause as u16;
            let mut talker = Talker::new();
            for step in 0..20 {
                let packet = (step % 2 == 0).then(|| talker.packet(2));
                hear(rt, peer_id, packet);
            }
            for _ in 0..20 {
                hear(rt, peer_id, None);
            }
            hear(rt, peer_id, Some(talker.sign_of_life()));
            talker.next += pause;
            let waited = (0..30)
                .position(|step| {
                    let packet = (step % 2 == 0).then(|| talker.packet(2));
                    hear(rt, peer_id, packet)
                })
                .unwrap();
            assert!(waited <= 2, "{pause} frames of silence, {waited} late");
            rt.playout.remove_peer(peer_id);
        }
    }

    struct Line {
        dice: u64,
        lose_per_mille: u64,
        bursts: bool,
        losing: bool,
    }

    impl Line {
        fn new(lose_per_mille: u64, bursts: bool) -> Self {
            Self {
                dice: 0x2545_f491_4f6c_dd1d,
                lose_per_mille,
                bursts,
                losing: false,
            }
        }

        fn roll(&mut self) -> u64 {
            self.dice ^= self.dice << 13;
            self.dice ^= self.dice >> 7;
            self.dice ^= self.dice << 17;
            self.dice % 1_000_000
        }

        fn loses(&mut self) -> bool {
            let roll = self.roll();
            if !self.bursts {
                return roll < self.lose_per_mille * 1_000;
            }
            let lost = self.lose_per_mille as f64 / 1_000.0;
            let ends = 1.0 / 3.0;
            let starts = ends * lost / (1.0 - lost);
            let chance = if self.losing { 1.0 - ends } else { starts };
            self.losing = (roll as f64) < chance * 1_000_000.0;
            self.losing
        }
    }

    fn speech_missing(line: &mut Line, seconds: usize) -> (f64, f64) {
        let rt = &mut Side::host(1).rt;
        let peer_id = 777;
        let source = (peer_id, 0);
        let mut encoder = OpusMediaEncoder::new(32_000).unwrap();
        let mut bundler = VoicePacketBundler::new();
        let mut on_the_way: VecDeque<(usize, u32, Vec<u8>)> = VecDeque::new();
        let mut now = Instant::now();
        let mut quality = core_net::GccRateController::new(1_500);
        let mut told: VecDeque<core_net::ReceiverTelemetry> = VecDeque::new();
        let (mut phase, mut sent, mut waited, mut silent) = (0.0f32, 0, 0, 0);
        let steps = seconds * 50;
        for step in 0..steps {
            now += Duration::from_millis(20);
            let mut pcm = [0.0f32; VOICE_FRAME_SAMPLES];
            for sample in &mut pcm {
                *sample = 0.3 * phase.sin();
                phase += std::f32::consts::TAU * 220.0 / 48_000.0;
            }
            bundler.set_profile(AudioCodecProfile::select(1_500, quality.line_loss_bps()));
            let coded = encoder.encode_20ms(&pcm).unwrap();
            if let Some(packet) = bundler.push_encoded_20ms(coded, true) {
                sent += 1;
                let shake = usize::from(line.roll() < 100_000);
                if !line.loses() {
                    on_the_way.push_back((step + 6 + shake, sent, packet));
                }
            }
            let mut arrived = Vec::new();
            on_the_way.retain(|(at, seq_num, packet)| {
                if *at <= step {
                    arrived.push((*seq_num, packet.clone()));
                }
                *at > step
            });
            for (seq_num, packet) in arrived {
                rt.rx_monitor
                    .on_packet(peer_id, 0, seq_num, packet.len(), now);
                let tier = core_media::VOICE_BUNDLE_TIER;
                for pcm in hear_voice(rt, peer_id, tier, &packet, now) {
                    rt.playout.push(source, &pcm);
                }
            }
            if step % 12 == 11 {
                told.push_back(rt.rx_monitor.snapshot_and_reset(now));
                for (peer_id, wait_ms) in rt.rx_monitor.voice_wait_ms() {
                    rt.playout.expect_wait(peer_id, wait_ms);
                }
                if told.len() > 1 {
                    quality.on_telemetry(now, told.pop_front().unwrap());
                }
            }
            bridge_voice_gaps(rt);
            let heard = frame_rms_f32(&rt.playout.next_frame());
            silent += u64::from(step > 20 && heard < 0.05);
            waited += rt.playout.delay_ms(source);
        }
        let replaced = rt.voice_unpackers[&peer_id].stats.plc_frames;
        let missing = rt.playout.concealed_total() + replaced + silent;
        (
            missing as f64 * 100.0 / steps as f64,
            f64::from(waited) / steps as f64,
        )
    }

    #[test]
    fn speech_stays_whole_on_a_bad_line() {
        let _alone = ONE_CALL_AT_A_TIME.lock();
        for (lose, bursts, most) in [
            (0, false, 0.01),
            (10, false, 0.8),
            (50, false, 0.9),
            (150, false, 1.2),
            (10, true, 1.2),
            (50, true, 2.0),
            (150, true, 3.5),
        ] {
            let (missing, waited) = speech_missing(&mut Line::new(lose, bursts), 20);
            println!(
                "speech, {}% lost{}: {missing:.2}% missing, {waited:.0} ms waiting",
                lose / 10,
                if bursts { " in bursts" } else { "" }
            );
            assert!(missing <= most, "{lose} per mille, {bursts}: {missing}");
        }
    }

    #[test]
    fn lost_voice_packets_leave_no_lasting_delay() {
        let _alone = ONE_CALL_AT_A_TIME.lock();
        let rt = &mut Side::host(1).rt;
        for lost in 1..=9 {
            let peer_id = 400 + lost as u16;
            let mut talker = Talker::new();
            for _ in 0..30 {
                let packet = talker.packet(1);
                hear(rt, peer_id, Some(packet));
            }
            let mut silent = 0;
            for _ in 0..lost {
                let _ = talker.packet(1);
                silent += u32::from(!hear(rt, peer_id, None));
            }
            let mut back = None;
            for step in 0..12 {
                let packet = talker.packet(1);
                if hear(rt, peer_id, Some(packet)) {
                    back.get_or_insert(step);
                } else {
                    silent += 1;
                }
            }
            println!("{lost} lost: {silent} silent, back after {back:?}");
            assert!(back.unwrap() <= 2, "{lost} lost: back after {back:?}");
            assert!(lost > 3 || silent == 0, "{lost} lost: {silent} silent");
            let delay = rt.playout.delay_ms((peer_id, 0));
            assert!(delay <= 40, "{lost} lost: {delay} ms late");
            rt.playout.remove_peer(peer_id);
        }
    }

    #[test]
    fn video_gets_through_after_a_long_silence() {
        let _alone = ONE_CALL_AT_A_TIME.lock();
        let mut host = Side::host(1);
        let mut guest = Side::joining(2, CODE, &host);
        connect(&mut [&mut host, &mut guest]);
        let quiet_since = Instant::now();
        until(
            &mut [&mut host, &mut guest],
            Duration::from_secs(20),
            |_| quiet_since.elapsed() > Duration::from_millis(4_500),
        );

        guest.flags.camera_on.store(true, Ordering::Relaxed);
        let mut profile = VideoProfile::low_restricted();
        (profile.width, profile.height) = (96, 64);
        let camera = Picture::Camera(guest.rt.session.local_sender_id);
        let turned_on = Instant::now();
        let mut shown = Vec::new();
        let mut filmed = 0u8;
        while turned_on.elapsed() < Duration::from_secs(2) {
            if turned_on.elapsed() >= Duration::from_millis(40) * u32::from(filmed) {
                filmed += 1;
                let picture = core_dsp::YuvI420Frame {
                    width: 96,
                    height: 64,
                    y: vec![40 + filmed * 3; 96 * 64],
                    u: vec![120; 48 * 32],
                    v: vec![130; 48 * 32],
                };
                guest.rt.cam_encode_worker.submit(
                    picture,
                    profile,
                    ThermalTier::Nominal,
                    false,
                    true,
                );
            }
            host.step();
            guest.step();
            if host.ui.take_waiting_pictures().contains(&camera) {
                shown.push(turned_on.elapsed());
            }
            std::thread::sleep(CALL_STEP);
        }
        println!(
            "first picture after {:?}, {} in two seconds",
            shown[0],
            shown.len()
        );
        assert!(shown[0] < Duration::from_millis(400), "{shown:?}");
        assert!(shown.len() > 20, "{shown:?}");
    }

    #[test]
    fn the_lowest_remaining_person_takes_over_as_host() {
        assert_eq!(next_group_host(&[40, 7, 22], 22, &[7]), Some(7));
        assert_eq!(next_group_host(&[40, 7, 22], 22, &[]), Some(22));
        assert_eq!(next_group_host(&[40, 7, 22], 22, &[40]), Some(22));
        assert_eq!(next_group_host(&[], 22, &[]), None);
    }

    #[test]
    fn a_code_from_the_last_meeting_leads_back_to_it_first() {
        let device = [3u8; 32];
        let _alone = ONE_CALL_AT_A_TIME.lock();
        let shown = PinCode::parse("Ab3$kP").unwrap();
        let other = PinCode::parse("Zz9$kP").unwrap();
        *LAST_MEETING.lock().unwrap() = Some(LastMeeting {
            codes: vec![Zeroizing::new("Ab3$kP".to_owned())],
            slot_id: [8; 8],
            secret: Zeroizing::new([5; ORG_REJOIN_SECRET_LEN]),
            invitation: None,
        });
        let back = join_routes(&shown, &device);
        let elsewhere = join_routes(&other, &device);
        *LAST_MEETING.lock().unwrap() = None;

        assert_eq!(back.len(), 3);
        assert_eq!(back[0].slot_id, [8; 8]);
        assert_eq!(back[0].secret.as_slice(), [5; ORG_REJOIN_SECRET_LEN]);
        assert_eq!(back[1].slot_id, compute_slot_id(&shown));
        assert_eq!(back[1].secret.as_slice(), b"Ab3$kP");
        assert_eq!(elsewhere.len(), 2);
        assert_eq!(elsewhere[0].slot_id, compute_slot_id(&other));
        assert_eq!(
            elsewhere[1].slot_id,
            derive_organizer_rejoin(&device, &other).0
        );
    }

    #[test]
    fn the_two_sides_derive_the_same_public_context() {
        assert_eq!(context_for(22), context_for(22));
        assert_ne!(context_for(22), context_for(23));
    }

    #[test]
    fn a_package_sealed_before_the_key_lands_cannot_be_opened_early() {
        let mut rng = OsEntropy;
        let mut host = HushHost::new(11).expect("host meeting");
        let mut guest = HushGuest::new(22).expect("guest meeting");
        let context = context_for(22);

        let offer = guest.initiate(PRS, &context, b"", &mut rng).expect("offer");
        let answer = host
            .respond(PRS, &context, b"", &offer, &mut rng)
            .expect("answer");
        let (guest_key, seal) = guest
            .finish(PRS, &context, &answer, &mut rng)
            .expect("seal");

        let key_package = guest.session().key_package().expect("key package");
        let sealed = seal_key_package(&guest_key, &SLOT, 22, &key_package).expect("seal package");
        assert!(open_key_package(&guest_key, &SLOT, 22, &sealed).is_ok());
        assert!(open_key_package(&SessionKey::from_bytes([0u8; 32]), &SLOT, 22, &sealed).is_err());

        let host_key = host.finish(&seal, &mut rng).expect("confirm");
        assert!(guest_key.constant_time_eq(&host_key));
        assert!(open_key_package(&host_key, &SLOT, 22, &sealed).is_ok());
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn leaving_does_not_wait_for_a_stuck_share() {
        let (release, stuck) = std::sync::mpsc::channel::<()>();
        let worker = std::thread::spawn(move || {
            let _ = stuck.recv_timeout(CLIPBOARD_CLEAR_LIMIT * 5);
            true
        });
        let started = Instant::now();
        clear_copied_codes(Some(worker), &["As}tuW".to_string()]);
        let waited = started.elapsed();
        assert!(waited < CLIPBOARD_CLEAR_LIMIT / 4, "waited {waited:?}");
        finish_clearing_codes();
        let waited = started.elapsed();
        drop(release);
        assert!(waited < CLIPBOARD_CLEAR_LIMIT * 3, "waited {waited:?}");
    }

    fn scratch_profile() -> PathBuf {
        let mut key = [0u8; 8];
        getrandom::fill(&mut key).expect("os csprng failure");
        let mut text = String::with_capacity(16);
        for byte in key {
            text.push_str(&format!("{byte:02x}"));
        }
        let directory = std::env::temp_dir().join(format!("hush-profile-{text}"));
        fs::create_dir_all(&directory).expect("scratch profile directory");
        directory.join("profile.txt")
    }

    #[test]
    fn the_device_identity_survives_a_restart() {
        let path = scratch_profile();
        let first = load_profile(&path);
        save_profile(&path, &first).expect("save");
        let second = load_profile(&path);
        assert_eq!(first.device_key, second.device_key);
        assert_ne!(first.device_key, [0u8; 32]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(path.parent().unwrap())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn the_preference_record_keeps_the_license_state() {
        let path = scratch_profile();
        let mut profile = load_profile(&path);
        profile.name = "hush tester".into();
        profile.dark_mode = true;
        profile.license_accepted = true;
        save_profile(&path, &profile).expect("save");
        let restored = load_profile(&path);
        assert_eq!(restored.name, "hush tester");
        assert!(restored.dark_mode);
        assert!(restored.license_accepted);
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn a_malformed_identity_is_replaced_rather_than_kept() {
        let path = scratch_profile();
        let stored = format!("name=someone\ndevice=not-hex\nlicense={LICENSE_VERSION}\n");
        fs::write(&path, stored).expect("write");
        let profile = load_profile(&path);
        assert_ne!(profile.device_key, [0u8; 32]);
        assert!(profile.license_accepted);
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn a_profile_name_cannot_escape_the_profile_folder() {
        let escaped = profile_file_path(Some("../../etc/passwd"));
        assert!(escaped.starts_with(profile_root()));
        assert!(!escaped.to_string_lossy().contains(".."));
        assert!(profile_file_path(None).ends_with("profile.txt"));
        assert!(profile_file_path(Some("team")).ends_with("profile_team.txt"));
    }

    #[test]
    fn the_identity_text_round_trips() {
        let key = [0x5au8; 32];
        assert_eq!(unhex_key(&hex_key(&key)), Some(key));
        assert_eq!(unhex_key("zz"), None);
        assert_eq!(unhex_key("5a"), None);
    }

    #[test]
    fn the_license_text_is_embedded_for_the_acceptance_gate() {
        assert!(LICENSE_TEXT.contains("Personal-Use Proprietary License"));
        assert!(LICENSE_TEXT.contains("Individual User"));
    }

    #[test]
    fn the_agreement_text_carries_no_hash_markers() {
        let text = agreement_text();
        assert!(text.contains("Hush Personal-Use Proprietary License (EULA)"));
        assert!(!text.lines().any(|line| line.trim_start().starts_with('#')));
        assert!(slint::StyledText::from_markdown(&text).is_ok());
    }

    #[test]
    fn a_mistyped_relay_address_is_reported_instead_of_ignored() {
        assert!(resolve_relay_addr().is_ok());
        unsafe { std::env::set_var("HUSH_RELAY_ADDR", "not-an-address") };
        let outcome = resolve_relay_addr();
        unsafe { std::env::remove_var("HUSH_RELAY_ADDR") };
        assert!(outcome.is_err());
    }

    #[test]
    fn the_relay_key_parser_only_accepts_64_hex_digits() {
        let key = [0x5au8; 32];
        let hex = hex_key(&key);
        assert_eq!(parse_relay_key(&hex), Ok(Some(key)));
        assert_eq!(parse_relay_key(&hex.to_uppercase()), Ok(Some(key)));
        assert_eq!(parse_relay_key(&format!("  {hex}\n")), Ok(Some(key)));
        assert_eq!(parse_relay_key(""), Ok(None));
        assert_eq!(parse_relay_key("   "), Ok(None));
        for invalid in [
            "abc".to_string(),
            hex[..63].to_string(),
            format!("{hex}00"),
            hex.replacen('5', "g", 1),
        ] {
            assert!(parse_relay_key(&invalid).is_err(), "{invalid:?}");
        }
    }

    #[test]
    fn relay_bound_media_is_sealed_and_direct_media_is_raw() {
        let key = [0x42u8; 32];
        let plaintext = b"media";
        let sealed = seal_relay_packet(Some(key), plaintext);
        assert!(matches!(&sealed, Cow::Owned(_)));
        assert_ne!(&*sealed, &plaintext[..]);
        assert_eq!(relay_open(&key, &sealed).as_deref(), Some(&plaintext[..]));
        let raw = seal_relay_packet(None, plaintext);
        assert!(matches!(&raw, Cow::Borrowed(_)));
        assert_eq!(&*raw, &plaintext[..]);
    }

    #[test]
    fn only_relay_packets_are_opened_when_keyed() {
        let key = [0x42u8; 32];
        let relay: SocketAddr = "127.0.0.1:3478".parse().unwrap();
        let direct: SocketAddr = "192.0.2.10:4000".parse().unwrap();
        let plaintext = b"media";
        let sealed = relay_seal(&key, plaintext);
        assert_eq!(
            open_relay_packet(Some(key), relay, relay, sealed).as_deref(),
            Some(&plaintext[..])
        );
        assert_eq!(
            open_relay_packet(Some(key), relay, direct, plaintext.to_vec()).as_deref(),
            Some(&plaintext[..])
        );
        assert!(open_relay_packet(Some(key), relay, relay, plaintext.to_vec()).is_none());
        assert_eq!(
            open_relay_packet(None, relay, relay, plaintext.to_vec()).as_deref(),
            Some(&plaintext[..])
        );
    }

    #[test]
    fn zero_trace_fails_closed_without_relay_and_uri_configures_hop2_and_shaping() {
        let _guard = ONE_CALL_AT_A_TIME.lock().unwrap();
        unsafe {
            std::env::remove_var("HUSH_RELAY_ADDR");
            std::env::remove_var("HUSH_RELAY_KEY");
            std::env::remove_var("HUSH_RELAY_HOP2");
            std::env::remove_var("HUSH_PRIVACY_MODE");
            std::env::remove_var("HUSH_CBR_SHAPING");
        }
        let mut profile = LocalProfile {
            name: "Tester".into(),
            device_key: [0x11; 32],
            dark_mode: false,
            license_accepted: true,
            zero_trace: true,
            cbr_shaping: false,
            relay_uri: None,
        };
        assert!(resolve_call_network_cfg(&profile).is_err());

        let mut cfg =
            RelayProfileConfig::new("203.0.113.10:3478".parse().unwrap(), Some([0x33; 32]));
        cfg.hop2 = Some("198.51.100.4:3478".parse().unwrap());
        cfg.hop2_key = Some([0x44; 32]);
        cfg.privacy = PrivacyMode::ZeroTraceRelay;
        cfg.cbr_shaping = true;
        profile.relay_uri = Some(cfg.to_uri());

        let (addr, key, hop2, zt, cbr) =
            resolve_call_network_cfg(&profile).expect("valid hush://relay config");
        assert_eq!(addr, cfg.addr);
        assert_eq!(key, Some([0x33; 32]));
        assert_eq!(
            hop2,
            Some(("198.51.100.4:3478".parse().unwrap(), Some([0x44; 32])))
        );
        assert!(zt && cbr);
    }

    #[test]
    fn deep_link_queue_bounds_backlog_and_skips_oversized() {
        if let Ok(mut q) = DEEP_LINKS.lock() {
            q.clear();
        }
        push_deep_link(&"x".repeat(3000));
        assert!(DEEP_LINKS.lock().unwrap().is_empty());
        for i in 0..20 {
            push_deep_link(&format!("hush://relay?n={i}"));
        }
        let q = DEEP_LINKS.lock().unwrap();
        assert_eq!(q.len(), 16);
        assert_eq!(q.front().unwrap(), "hush://relay?n=4");
    }
}
