slint::include_modules!();

mod cleanup;
pub mod protection;
pub mod share;
mod update;

use core_crypto::cpace_oquake::{
    CpaceOquakeAnswer, CpaceOquakeOffer, cpace_oquake_answer, cpace_oquake_confirm,
    cpace_oquake_offer, cpace_oquake_seal,
};
use core_crypto::oquake::DST_CPACEOQUAKE_P384_1024;
use core_crypto::pq_mlkem1024::OsEntropy;
use core_crypto::{
    ORG_REJOIN_SECRET_LEN, PIN_ALPHABET, PIN_LEN, PinCode, SessionKey, compute_slot_id,
    derive_organizer_rejoin, derive_room_peer_tag,
};
use core_dsp::{AudioCodecProfile, ThermalTier};
use core_group::v3::{
    HushMeeting, bind_public_context, open_key_package, open_welcome, seal_key_package,
    seal_welcome,
};
use core_media::{
    CameraCapture, CaptureTarget, DecodedRgbaFrame, FrameReassembler, LockFreeAudioEngine,
    OpusMediaEncoder, OpusVoiceDecoder, OpusVoiceEncoder, ScreenCapture, ScreenSourceKind,
    SystemAudioCapture, VOICE_BUNDLE_TIER, VOICE_FRAME_SAMPLES, VideoDecodeWorker,
    VideoEncodeWorker, VideoProfile, VoicePacketBundler, VoicePacketUnpacker, frame_rms_f32,
    list_screen_sources,
};
use core_net::chunk::{CHUNK_FRAME_TYPE, Chunk, Reassembler, Route, split_message};
use core_net::cookie::COOKIE_CHALLENGE_TYPE;
use core_net::hushv3::HUSH_BROADCAST;
use core_net::relay_link::{RelayLink, relay_open, route_slot};
use core_net::{
    CONTROL_MAGIC, ControlSignal, LAN_DISCOVERY_PORT, LAN_MULTICAST_ADDR, MeetingSession,
    NetProfile, NetworkImpairment, PROTOCOL_VERSION, QualityTier, ReceiverTelemetry, RxLinkMonitor,
    TELEMETRY_INTERVAL, WrongCode, bind_lan_discovery_udp, bind_udp_for_target,
};
use slint::{Image, Model, ModelRc, Rgba8Pixel, SharedPixelBuffer, Timer, TimerMode, VecModel};
use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

const LOCAL_SPEAK_HOLD: Duration = Duration::from_millis(260);
const REMOTE_SPEAK_HOLD: Duration = Duration::from_millis(280);
const SCREEN_AUDIO_HOLD: Duration = Duration::from_millis(320);
#[allow(dead_code)]
const JOIN_RETRY_AFTER: Duration = Duration::from_millis(1_500);
const JOIN_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_CALLBACK_ATTEMPTS: u32 = 3;
const CALLBACK_RETRY_AFTER: Duration = Duration::from_secs(5);
const RELAY_EXPIRED_LAN_GRACE: Duration = Duration::from_millis(450);
const SCREEN_TILE_PEER_ID: i32 = -1;
const DEFAULT_RELAY_ADDR: &str = "127.0.0.1:3478";
const LICENSE_VERSION: &str = "2026-12-14";
const LICENSE_TEXT: &str = include_str!("../../../LICENSE");
const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
static DIRECT_CONTROL_MESSAGE_ID: AtomicU32 = AtomicU32::new(1);
static MEDIA_PERMISSIONS: AtomicU32 = AtomicU32::new(0);
static MEDIA_PERMISSION_NOTIFY: OnceLock<Box<dyn Fn(bool, bool) + Send + Sync>> = OnceLock::new();
static MEDIA_PERMISSION_REQUEST: OnceLock<fn()> = OnceLock::new();
static CLIPBOARD_WRITER: OnceLock<fn(&str)> = OnceLock::new();
static CLIPBOARD_CLEARER: OnceLock<fn(&[String])> = OnceLock::new();
static PROFILE_ROOT_OVERRIDE: OnceLock<PathBuf> = OnceLock::new();

pub fn set_media_permission_state(camera: bool, microphone: bool) {
    let state = u32::from(camera) | (u32::from(microphone) << 1);
    MEDIA_PERMISSIONS.store(state, Ordering::Release);
    if let Some(notify) = MEDIA_PERMISSION_NOTIFY.get() {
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

pub fn set_clipboard_writer(writer: fn(&str)) {
    let _ = CLIPBOARD_WRITER.set(writer);
}

pub fn set_clipboard_clearer(clearer: fn(&[String])) {
    let _ = CLIPBOARD_CLEARER.set(clearer);
}

pub fn set_profile_root(path: PathBuf) {
    let _ = PROFILE_ROOT_OVERRIDE.set(path);
}

fn agreement_text() -> String {
    LICENSE_TEXT
        .lines()
        .map(|line| {
            let stripped = line.trim_start_matches('#');
            if stripped.len() == line.len() {
                line
            } else {
                stripped.strip_prefix(' ').unwrap_or(stripped)
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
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

fn read_relay_key() -> Option<[u8; 32]> {
    match std::env::var("HUSH_RELAY_KEY") {
        Ok(value) => {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                return None;
            }
            if trimmed.len() % 2 != 0 {
                return None;
            }
            let mut key = [0u8; 32];
            let mut written = 0usize;
            for chunk in trimmed.as_bytes().chunks(2) {
                if written >= 32 {
                    break;
                }
                let high = hex_nibble(chunk[0])?;
                let low = hex_nibble(chunk[1])?;
                key[written] = (high << 4) | low;
                written += 1;
            }
            (written == 32).then_some(key)
        }
        Err(_) => None,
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

#[derive(Clone)]
struct LocalProfile {
    name: String,
    device_key: [u8; 32],
    dark_mode: bool,
    license_accepted: bool,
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
    let selection = std::env::args()
        .skip(1)
        .find(|value| !value.starts_with('-') && !value.trim().is_empty());
    profile_file_path(selection.as_deref())
}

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
    format!(
        "name={}\ntheme={}\ndevice={}\nlicense={}\n",
        profile.name.replace(['\r', '\n'], " "),
        if profile.dark_mode { "dark" } else { "light" },
        hex_key(&profile.device_key),
        if profile.license_accepted {
            LICENSE_VERSION
        } else {
            ""
        },
    )
}

fn save_profile(path: &Path, profile: &LocalProfile) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let temporary = path.with_extension(format!("tmp{}", random_u32()));
    let result =
        fs::write(&temporary, profile_body(profile)).and_then(|()| fs::rename(&temporary, path));
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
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
    if lower.is_empty() || lower == "user" || lower == "your name" || lower == "participant" {
        return true;
    }
    if let Some(rest) = lower.strip_prefix("user") {
        let trimmed = rest.trim();
        if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()) {
            return true;
        }
    }
    false
}

fn load_profile(path: &Path) -> LocalProfile {
    let raw = fs::read_to_string(path).unwrap_or_default();
    let mut profile = LocalProfile {
        name: String::new(),
        device_key: [0u8; 32],
        dark_mode: false,
        license_accepted: false,
    };
    let mut device = None;
    for line in raw.lines() {
        if let Some(value) = line.strip_prefix("name=") {
            let value = value.trim();
            if !is_default_placeholder_name(value) {
                profile.name = value.chars().take(32).collect();
            }
        } else if let Some(value) = line.strip_prefix("theme=") {
            profile.dark_mode = value.trim().eq_ignore_ascii_case("dark");
        } else if let Some(value) = line.strip_prefix("device=") {
            device = unhex_key(value.trim());
        } else if let Some(value) = line.strip_prefix("license=") {
            profile.license_accepted = value.trim() == LICENSE_VERSION;
        }
    }
    profile.device_key = device.unwrap_or_else(fresh_device_key);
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
    let sources = list_screen_sources();
    let mut screens = Vec::new();
    let mut windows = Vec::new();
    for src in sources {
        match src.kind {
            ScreenSourceKind::Monitor => {
                let idx = screens.len() as i32;
                screens.push(ShareSourceItem {
                    id: src.id as i32,
                    is_window: false,
                    label: src.label.into(),
                    detail: src.detail.into(),
                    card_col: idx % 2,
                    card_row: idx / 2,
                });
            }
            ScreenSourceKind::Window => {
                let idx = windows.len() as i32;
                windows.push(ShareSourceItem {
                    id: src.id as i32,
                    is_window: true,
                    label: src.label.into(),
                    detail: src.detail.into(),
                    card_col: idx % 2,
                    card_row: idx / 2,
                });
            }
        }
    }
    let scr_rows = screens.len().div_ceil(2) as i32;
    let win_rows = windows.len().div_ceil(2) as i32;
    if let Some(first) = screens.first() {
        ui.set_share_selected_id(first.id);
        ui.set_share_selected_is_window(false);
    } else if let Some(first) = windows.first() {
        ui.set_share_selected_id(first.id);
        ui.set_share_selected_is_window(true);
    } else {
        ui.set_share_selected_id(-1);
        ui.set_share_selected_is_window(false);
    }
    ui.set_share_screens_rows(scr_rows);
    ui.set_share_windows_rows(win_rows);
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

impl Drop for PendingGuestPake {
    fn drop(&mut self) {
        self.prs.zeroize();
    }
}

struct ActiveRuntime {
    socket: UdpSocket,
    lan_socket: Option<UdpSocket>,
    configured_relay: SocketAddr,
    relay_link: RefCell<RelayLink>,
    relay_addr: SocketAddr,
    has_relay_peers: bool,
    direct_peers: HashMap<u16, SocketAddr>,
    session: MeetingSession,
    v3: HushMeeting,
    is_group_host: bool,
    group_sas_dirty: bool,
    control_reassembler: Reassembler,
    pending_host_pakes: HashMap<u16, PendingHostPake>,
    pending_guest_pake: Option<PendingGuestPake>,
    joiner_awaiting_host_confirm: bool,
    pending_join_raw: Option<Vec<u8>>,
    pending_org_fallback: Option<([u8; 8], [u8; ORG_REJOIN_SECRET_LEN])>,
    used_org_rejoin: Option<([u8; 8], [u8; ORG_REJOIN_SECRET_LEN])>,
    join_started_at: Option<Instant>,
    relay_expired_at: Option<Instant>,
    join_retried: bool,
    relay_key: Option<[u8; 32]>,
    callback_attempts: u32,
    last_callback_at: Option<Instant>,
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
    opus_screen_decs: HashMap<u16, OpusVoiceDecoder>,
    camera: Option<CameraCapture>,
    screen: Option<ScreenCapture>,
    local_cam_frame: Option<Image>,
    local_screen_frame: Option<Image>,
    cam_encode_worker: VideoEncodeWorker,
    screen_encode_worker: Option<VideoEncodeWorker>,
    cam_decode_worker: VideoDecodeWorker,
    screen_decode_worker: VideoDecodeWorker,
    active_profile: VideoProfile,
    active_screen_profile: VideoProfile,
    active_thermal: ThermalTier,
    cam_reassemblers: HashMap<u16, FrameReassembler>,
    screen_reassemblers: HashMap<u16, FrameReassembler>,
    remote_order: Vec<u16>,
    remote_cam_images: HashMap<u16, Image>,
    remote_screen_images: HashMap<u16, Image>,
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
    pinned_peer: Option<i32>,
    view_mode: u8,
    cam_pkt_seq: u32,
    screen_pkt_seq: u32,
    audio_seq: u32,
    screen_audio_seq: u32,
    telemetry_seq: u32,
    meta_seq: u32,
    org_sync_seq: u32,
    meta_burst_remaining: u8,
    last_meta_burst: Instant,
    rx_bytes_window: u64,
    rx_highest_seq: u32,
    local_speaking_until: Instant,
    last_keyframe_force: Instant,
    last_governor_tick: Instant,
    last_register_ping: Instant,
    last_telemetry_send: Instant,
    last_meta_send: Instant,
    last_org_sync_send: Instant,
    code_copied_until: Option<Instant>,
    last_ui_sync: Instant,
    ui_dirty: bool,
    copied_codes: Vec<String>,
    playout_queue: VecDeque<[f32; VOICE_FRAME_SAMPLES]>,
    playout_next: Instant,
}

fn enqueue_meeting_media(
    v3: &HushMeeting,
    session: &mut MeetingSession,
    media_kind: u8,
    stream_tier: u8,
    seq_num: u32,
    plaintext: &[u8],
) -> Result<(), core_group::v3::HushMeetingError> {
    let sealed = v3.seal_media(session.room_id, stream_tier, media_kind, seq_num, plaintext)?;
    if media_kind != 1 && media_kind != 7 {
        session.tx_queue.push_audio(sealed);
    } else {
        session.tx_queue.push_video(sealed);
    }
    Ok(())
}

impl ActiveRuntime {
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
}

impl Drop for ActiveRuntime {
    fn drop(&mut self) {
        clear_copied_codes(&self.copied_codes);
    }
}

fn random_u32() -> u32 {
    let mut b = [0u8; 4];
    getrandom::fill(&mut b).expect("os csprng failure");
    u32::from_be_bytes(b)
}

static UPDATE_WINDOW: OnceLock<slint::Weak<AppWindow>> = OnceLock::new();
static UPDATE_IN_PROGRESS: AtomicBool = AtomicBool::new(false);

pub fn publish_update(version: String, url: String) {
    update::set_pending(version.clone(), url);
    let Some(weak) = UPDATE_WINDOW.get() else {
        return;
    };
    let weak = weak.clone();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(ui) = weak.upgrade() {
            ui.set_update_available(true);
            ui.set_update_label(format!("Update to {version}").into());
        }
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

fn decoded_to_slint_image(frame: DecodedRgbaFrame) -> Image {
    let mut buffer = SharedPixelBuffer::<Rgba8Pixel>::new(frame.width as u32, frame.height as u32);
    buffer.make_mut_bytes().copy_from_slice(&frame.rgba);
    Image::from_rgba8(buffer)
}

fn copy_text_to_clipboard(text: &str) {
    #[cfg(not(target_os = "android"))]
    {
        if let Ok(mut cb) = arboard::Clipboard::new() {
            let _ = set_private_clipboard_text(&mut cb, text);
        }
    }
    #[cfg(target_os = "android")]
    if let Some(writer) = CLIPBOARD_WRITER.get() {
        writer(text);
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

fn clear_copied_codes(codes: &[String]) {
    if codes.is_empty() {
        return;
    }
    #[cfg(not(target_os = "android"))]
    {
        if let Ok(mut cb) = arboard::Clipboard::new()
            && let Ok(current) = cb.get_text()
            && codes.contains(&current)
        {
            let _ = cb.clear();
        }
    }
    #[cfg(target_os = "android")]
    if let Some(clearer) = CLIPBOARD_CLEARER.get() {
        clearer(codes);
    }
}

fn send_through_relay(socket: &UdpSocket, relay_link: &RefCell<RelayLink>, signal: &ControlSignal) {
    let mut link = relay_link.borrow_mut();
    let relay = link.relay();
    if let Ok(datagrams) = link.datagrams(signal, Instant::now()) {
        for datagram in datagrams {
            let _ = socket.send_to(&datagram, relay);
        }
    }
}

fn send_control(
    socket: &UdpSocket,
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
        let message_id = DIRECT_CONTROL_MESSAGE_ID.fetch_add(1, Ordering::Relaxed);
        if let Ok(datagrams) = split_message(route, message_id, None, &message) {
            for datagram in datagrams {
                let _ = socket.send_to(&datagram, dst);
            }
        }
    }
}

fn send_join_everywhere(socket: &UdpSocket, relay_link: &RefCell<RelayLink>, raw: &[u8]) {
    if let Ok(join) = ControlSignal::decode(raw) {
        send_through_relay(socket, relay_link, &join);
    }
    let mcast = SocketAddr::from((LAN_MULTICAST_ADDR, LAN_DISCOVERY_PORT));
    let bcast = SocketAddr::from((Ipv4Addr::BROADCAST, LAN_DISCOVERY_PORT));
    let _ = socket.send_to(raw, mcast);
    let _ = socket.send_to(raw, bcast);
}

fn drain_udp_packets(socket: &UdpSocket, out: &mut Vec<(Vec<u8>, SocketAddr)>) {
    let mut buf = [0u8; core_net::chunk::MAX_MESSAGE_BYTES];
    for _ in 0..160 {
        match socket.recv_from(&mut buf) {
            Ok((len, src)) => out.push((buf[..len].to_vec(), src)),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => break,
            Err(_) => continue,
        }
    }
}

fn send_udp_tracked(rt: &mut ActiveRuntime, pkt: &[u8], dst: SocketAddr, now: Instant) {
    if let Some(ref mut sim) = rt.net_sim {
        let _ = sim.enqueue(pkt.to_vec(), dst, now);
    } else {
        let _ = rt.socket.send_to(pkt, dst);
    }
}

fn send_media_packet(rt: &mut ActiveRuntime, pkt: &[u8], now: Instant) {
    rt.tx_bytes_window = rt.tx_bytes_window.saturating_add((pkt.len() + 28) as u64);
    let relay = rt.relay_addr;
    let send_relay = rt.direct_peers.is_empty() || rt.has_relay_peers;
    let has_relay = rt.has_relay_peers;
    let peers: Vec<SocketAddr> = rt.direct_peers.values().copied().collect();
    if send_relay {
        send_udp_tracked(rt, pkt, relay, now);
    }
    for dst in peers {
        if dst != relay || !has_relay {
            send_udp_tracked(rt, pkt, dst, now);
        }
    }
}

fn forward_lan_media(rt: &ActiveRuntime, sender_id: u16, src: SocketAddr, pkt: &[u8]) {
    if rt.direct_peers.is_empty() {
        return;
    }
    for (&peer_id, &dst) in &rt.direct_peers {
        if peer_id != sender_id && dst != src {
            let _ = rt.socket.send_to(pkt, dst);
        }
    }
    if rt.has_relay_peers && src != rt.relay_addr {
        let _ = rt.socket.send_to(pkt, rt.relay_addr);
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
    let mut flags = 0u8;
    if cam_on {
        flags |= 0x01;
    }
    if screen_on {
        flags |= 0x02;
    }
    if mic_muted {
        flags |= 0x04;
    }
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
    let epoch = u64::from_be_bytes([
        payload[1], payload[2], payload[3], payload[4], payload[5], payload[6], payload[7],
        payload[8],
    ]);
    let mut peer_tag = [0u8; 8];
    peer_tag.copy_from_slice(&payload[9..17]);
    let name = String::from_utf8_lossy(&payload[17..]).trim().to_string();
    let clean = if is_default_placeholder_name(&name) {
        String::new()
    } else {
        name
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
    let mut slot = [0u8; 8];
    let mut secret = [0u8; ORG_REJOIN_SECRET_LEN];
    slot.copy_from_slice(&payload[0..8]);
    secret.copy_from_slice(&payload[8..8 + ORG_REJOIN_SECRET_LEN]);
    Some((slot, secret))
}

fn is_slot_leader(rt: &ActiveRuntime) -> bool {
    if rt.pending_guest_pake.is_some() {
        return false;
    }
    !rt.remote_order
        .iter()
        .any(|&id| id < rt.session.local_sender_id)
}

fn maybe_force_keyframe(rt: &mut ActiveRuntime, now: Instant) {
    if now.duration_since(rt.last_keyframe_force) >= Duration::from_millis(1200) {
        rt.cam_encode_worker.request_keyframe();
        if let Some(ref scr_enc) = rt.screen_encode_worker {
            scr_enc.request_keyframe();
        }
        if let Some(ref scr) = rt.screen {
            scr.request_refresh();
        }
        rt.last_keyframe_force = now;
    }
}

fn local_media_flags(rt: &ActiveRuntime, cam_enabled: bool, scr_enabled: bool) -> (bool, bool) {
    let cam_live = cam_enabled && rt.camera.is_some();
    let scr_live = scr_enabled && rt.screen.is_some();
    (cam_live, scr_live)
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
    let payload = encode_peer_meta(
        cam_on,
        screen_on,
        mic_muted,
        rt.session.epoch(),
        peer_tag,
        name,
    );
    let _ = rt.enqueue_sealed_media(4, 0, rt.meta_seq, &payload);
}

fn send_org_rejoin_now(rt: &mut ActiveRuntime) {
    if rt.session.live_key().is_none() {
        return;
    }
    let Some((org_slot, org_secret)) = rt.session.organizer_rejoin() else {
        return;
    };
    rt.org_sync_seq = rt.org_sync_seq.wrapping_add(1);
    let payload = encode_org_rejoin_meta(org_slot, org_secret);
    let _ = rt.enqueue_sealed_media(5, 0, rt.org_sync_seq, &payload);
}

fn register_active_slots(rt: &ActiveRuntime) {
    if let Some(slot_id) = rt.session.code_slot_to_register() {
        let reg = ControlSignal::RegisterSlot {
            slot_id,
            room_id: rt.session.room_id,
            sender_id: rt.session.local_sender_id,
            version: PROTOCOL_VERSION,
        };
        send_through_relay(&rt.socket, &rt.relay_link, &reg);
    }

    if let Some(org_slot) = rt.session.organizer_rejoin_slot_id() {
        let reg = ControlSignal::RegisterSlot {
            slot_id: org_slot,
            room_id: rt.session.room_id,
            sender_id: rt.session.local_sender_id,
            version: PROTOCOL_VERSION,
        };
        send_through_relay(&rt.socket, &rt.relay_link, &reg);
    }
}

fn publish_group_sas(rt: &ActiveRuntime, ui: &AppWindow) {
    if let Ok((line_1, line_2)) = rt.v3.security_code() {
        ui.set_security_code_line_1(line_1.into());
        ui.set_security_code_line_2(line_2.into());
    }
}

fn align_group_roster(rt: &mut ActiveRuntime) {
    let Ok(members) = rt.v3.member_sender_ids() else {
        return;
    };
    let local = rt.session.local_sender_id;
    let stale: Vec<u16> = rt
        .remote_order
        .iter()
        .copied()
        .filter(|id| !members.contains(id))
        .collect();
    for peer_id in stale {
        remove_remote_peer(rt, peer_id);
    }
    for peer_id in members {
        if peer_id != local {
            rt.session.note_sender_id(peer_id);
            insert_remote_peer_sorted(rt, peer_id);
        }
    }
    rt.session.sync_participant_count(rt.v3.member_count());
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
    if let Ok(Some(old_slot)) = changed {
        let burn = ControlSignal::BurnSlot { slot_id: old_slot };
        send_through_relay(&rt.socket, &rt.relay_link, &burn);
    }
    register_active_slots(rt);
}

fn spread_group_commit(
    rt: &ActiveRuntime,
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
}

#[allow(clippy::too_many_arguments)]
fn admit_group_member(
    rt: &mut ActiveRuntime,
    ui: &AppWindow,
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
    let Ok(key_package) = open_key_package(pake_key, &slot_id, sender_id, payload) else {
        refuse_meeting_attempt(rt, ui, device_key, slot_id, sender_id, src);
        return;
    };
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

    rt.session.note_sender_id(sender_id);
    rt.remote_last_seen.insert(sender_id, now);
    if src == rt.configured_relay {
        rt.has_relay_peers = true;
    } else {
        rt.direct_peers.insert(sender_id, src);
    }
    let first_member = rt.session.live_key().is_none();
    adopt_group_code_key(rt, first_member, now);
    align_group_roster(rt);
    publish_group_sas(rt, ui);
    ui.set_e2ee_verified(false);
    maybe_force_keyframe(rt, now);
    send_peer_meta_now(
        rt,
        local_cam_on,
        local_screen_on,
        local_muted,
        device_key,
        local_name,
    );
    send_org_rejoin_now(rt);
    rt.ui_dirty = true;
    let probe = ControlSignal::PunchProbe {
        room_id: rt.session.room_id,
        sender_id: rt.session.local_sender_id,
    };
    send_control(&rt.socket, &rt.relay_link, &probe, src);
}

fn refuse_meeting_attempt(
    rt: &mut ActiveRuntime,
    ui: &AppWindow,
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
        _ => {}
    }
}

fn retire_initial_code(rt: &ActiveRuntime, ui: &AppWindow, slot_id: [u8; 8]) {
    let burn = ControlSignal::BurnSlot { slot_id };
    send_through_relay(&rt.socket, &rt.relay_link, &burn);
    ui.set_initial_pin("".into());
}

fn replace_initial_code(rt: &mut ActiveRuntime, ui: &AppWindow, device_key: &[u8; 32]) {
    let old_org_slot = rt.session.organizer_rejoin_slot_id();
    let current_slot = rt.session.initial_slot_id();
    let Ok(Some(old_slot)) = rt.session.replace_initial_code() else {
        if let Some(slot_id) = current_slot {
            retire_initial_code(rt, ui, slot_id);
        }
        return;
    };
    let burn = ControlSignal::BurnSlot { slot_id: old_slot };
    send_through_relay(&rt.socket, &rt.relay_link, &burn);
    if let Some(pin) = rt
        .session
        .initial_pin()
        .and_then(|s| PinCode::parse(s).ok())
    {
        let (org_slot, org_secret) = derive_organizer_rejoin(device_key, &pin);
        if let Some(old_org) = old_org_slot
            && old_org != org_slot
        {
            let burn_org = ControlSignal::BurnSlot { slot_id: old_org };
            send_through_relay(&rt.socket, &rt.relay_link, &burn_org);
        }
        rt.session.set_organizer_rejoin(org_slot, org_secret);
        ui.set_initial_pin(pin.as_str().into());
    }
    register_active_slots(rt);
}

fn insert_remote_peer_sorted(rt: &mut ActiveRuntime, sender_id: u16) -> bool {
    if rt.remote_order.contains(&sender_id) {
        return false;
    }
    rt.remote_order.push(sender_id);
    rt.remote_order.sort_unstable();
    rt.ui_dirty = true;
    true
}

fn choose_equal_grid_forced(n: usize, stage_w: f32, stage_h: f32) -> (usize, usize, bool) {
    if n <= 1 {
        return (1, 1, false);
    }
    if stage_w < 540.0 && n >= 3 {
        let cols = 2usize;
        let rows = n.div_ceil(cols);
        return (cols, rows, rows >= 3);
    }
    let gap = 8.0f32;
    let mut best = (1usize, n, 0.0f32);
    for cols in 1..=n.min(4) {
        let rows = n.div_ceil(cols);
        let cw = (stage_w - gap * (cols.saturating_sub(1) as f32)) / cols as f32;
        let ch = (stage_h - gap * (rows.saturating_sub(1) as f32)) / rows as f32;
        if cw <= 0.0 || ch <= 0.0 {
            continue;
        }
        let fit_w = cw.min(ch * (16.0 / 9.0));
        let fit_h = fit_w * (9.0 / 16.0);
        let area = fit_w * fit_h;
        if area > best.2 {
            best = (cols, rows, area);
        }
    }
    let (cols, rows, _) = best;
    let ch = (stage_h - gap * (rows.saturating_sub(1) as f32)) / rows as f32;
    let scrollable = n > 9 || ch < 120.0;
    (cols, rows, scrollable)
}

fn choose_equal_grid(n: usize, stage_w: f32, stage_h: f32) -> Option<(usize, usize)> {
    if n <= 1 {
        return Some((1, 1));
    }
    let gap = 8.0f32;
    let mut best: Option<(usize, usize, f32)> = None;
    for cols in 1..=n {
        let rows = n.div_ceil(cols);
        let cw = (stage_w - gap * (cols.saturating_sub(1) as f32)) / cols as f32;
        let ch = (stage_h - gap * (rows.saturating_sub(1) as f32)) / rows as f32;
        if cw <= 0.0 || ch <= 0.0 {
            continue;
        }
        let fit_w = cw.min(ch * (16.0 / 9.0));
        let fit_h = fit_w * (9.0 / 16.0);
        let area = fit_w * fit_h;
        if best.map(|b| area > b.2).unwrap_or(true) {
            best = Some((cols, rows, area));
        }
    }
    let (cols, rows, _) = best?;
    let cw = (stage_w - gap * (cols.saturating_sub(1) as f32)) / cols as f32;
    let ch = (stage_h - gap * (rows.saturating_sub(1) as f32)) / rows as f32;

    if n > 6 || (n >= 5 && (cw < 230.0 || ch < 145.0)) || n >= 3 && (cw < 175.0 || ch < 115.0) {
        None
    } else {
        Some((cols, rows))
    }
}

fn sync_vec_model(model: &Rc<VecModel<ParticipantTile>>, items: &[ParticipantTile]) {
    let cur_len = model.row_count();
    let new_len = items.len();
    let common = cur_len.min(new_len);
    for (i, item) in items.iter().enumerate().take(common) {
        model.set_row_data(i, item.clone());
    }
    if new_len > cur_len {
        for item in &items[cur_len..] {
            model.push(item.clone());
        }
    } else if cur_len > new_len {
        for _ in new_len..cur_len {
            model.remove(model.row_count() - 1);
        }
    }
}

fn make_remote_person_tile(rt: &ActiveRuntime, peer_id: u16, now: Instant) -> ParticipantTile {
    let name = rt.remote_names.get(&peer_id).cloned().unwrap_or_default();
    let cam_flag = *rt.remote_cam_on.get(&peer_id).unwrap_or(&false);
    let is_muted = *rt.remote_muted.get(&peer_id).unwrap_or(&false);
    let speaking = !is_muted
        && rt
            .remote_speaking_until
            .get(&peer_id)
            .map(|&until| now < until)
            .unwrap_or(false);
    let img = if cam_flag {
        rt.remote_cam_images.get(&peer_id).cloned()
    } else {
        None
    };
    let show_video = cam_flag && img.is_some();
    let initial = name_initial(&name, false);
    ParticipantTile {
        peer_id: peer_id as i32,
        frame: img.unwrap_or_default(),
        cam_on: show_video,
        is_screen: false,
        is_speaking: speaking,
        audio_playing: false,
        is_muted,
        is_pinned: false,
        is_active_stage: false,
        is_local: false,
        display_name: name.into(),
        initial: initial.into(),
        avatar_tone: (peer_id as i32) % 4,
        grid_col: 0,
        grid_row: 0,
        row_items: 1,
    }
}

fn make_local_person_tile(
    rt: &ActiveRuntime,
    local_name: &str,
    local_speaking: bool,
    local_muted: bool,
    cam_on: bool,
) -> ParticipantTile {
    let show_video = cam_on && rt.local_cam_frame.is_some();
    let initial = name_initial(local_name, true);
    ParticipantTile {
        peer_id: 0,
        frame: if show_video {
            rt.local_cam_frame.clone().unwrap_or_default()
        } else {
            Image::default()
        },
        cam_on: show_video,
        is_screen: false,
        is_speaking: local_speaking,
        audio_playing: false,
        is_muted: local_muted,
        is_pinned: false,
        is_active_stage: false,
        is_local: true,
        display_name: local_name.into(),
        initial: initial.into(),
        avatar_tone: 0,
        grid_col: 0,
        grid_row: 0,
        row_items: 1,
    }
}

fn make_local_screen_tile(rt: &ActiveRuntime, local_name: &str, now: Instant) -> ParticipantTile {
    let img = rt.local_screen_frame.clone();
    let show_video = img.is_some();
    let audio_playing = now < rt.local_screen_audio_until;
    ParticipantTile {
        peer_id: SCREEN_TILE_PEER_ID,
        frame: img.unwrap_or_default(),
        cam_on: show_video,
        is_screen: true,
        is_speaking: false,
        audio_playing,
        is_muted: false,
        is_pinned: false,
        is_active_stage: false,
        is_local: true,
        display_name: local_name.into(),
        initial: "S".into(),
        avatar_tone: 0,
        grid_col: 0,
        grid_row: 0,
        row_items: 1,
    }
}

fn make_remote_screen_tile(rt: &ActiveRuntime, peer_id: u16, now: Instant) -> ParticipantTile {
    let name = rt.remote_names.get(&peer_id).cloned().unwrap_or_default();
    let img = rt.remote_screen_images.get(&peer_id).cloned();
    let show_video = img.is_some();
    let audio_playing = rt
        .remote_screen_audio_until
        .get(&peer_id)
        .map(|&u| now < u)
        .unwrap_or(false);
    ParticipantTile {
        peer_id: SCREEN_TILE_PEER_ID,
        frame: img.unwrap_or_default(),
        cam_on: show_video,
        is_screen: true,
        is_speaking: false,
        audio_playing,
        is_muted: false,
        is_pinned: false,
        is_active_stage: false,
        is_local: false,
        display_name: name.into(),
        initial: "S".into(),
        avatar_tone: 0,
        grid_col: 0,
        grid_row: 0,
        row_items: 1,
    }
}

#[allow(clippy::too_many_arguments)]
fn sync_layout_models(
    rt: &mut ActiveRuntime,
    ui: &AppWindow,
    grid_model: &Rc<VecModel<ParticipantTile>>,
    deck_model: &Rc<VecModel<ParticipantTile>>,
    local_name: &str,
    local_speaking: bool,
    local_muted: bool,
    cam_on: bool,
    sharing: bool,
    now: Instant,
) {
    let remote_screen_peer = rt
        .remote_order
        .iter()
        .copied()
        .find(|id| *rt.remote_screen_on.get(id).unwrap_or(&false));

    let has_screen = sharing || remote_screen_peer.is_some();

    let pinned_valid = rt.pinned_peer.and_then(|p| {
        if p == SCREEN_TILE_PEER_ID && has_screen {
            Some(SCREEN_TILE_PEER_ID)
        } else if p == 0 {
            Some(0)
        } else if p > 0 && rt.remote_order.contains(&(p as u16)) {
            Some(p)
        } else {
            None
        }
    });
    if pinned_valid.is_none() {
        rt.pinned_peer = None;
    }

    if has_screen {
        let mut screen_tile = if sharing {
            make_local_screen_tile(rt, local_name, now)
        } else {
            make_remote_screen_tile(rt, remote_screen_peer.unwrap(), now)
        };

        let local_person =
            make_local_person_tile(rt, local_name, local_speaking, local_muted, cam_on);

        let mut all_people: Vec<ParticipantTile> = Vec::with_capacity(1 + rt.remote_order.len());
        if sharing {
            all_people.push(local_person);
            for &id in &rt.remote_order {
                all_people.push(make_remote_person_tile(rt, id, now));
            }
        } else {
            let presenter = remote_screen_peer.unwrap();
            all_people.push(make_remote_person_tile(rt, presenter, now));
            for &id in &rt.remote_order {
                if id != presenter {
                    all_people.push(make_remote_person_tile(rt, id, now));
                }
            }
            all_people.push(local_person);
        }

        let (main, deck) = match pinned_valid {
            Some(pid) if pid != SCREEN_TILE_PEER_ID => {
                if let Some(pos) = all_people.iter().position(|t| t.peer_id == pid) {
                    let mut pinned_person = all_people.remove(pos);
                    pinned_person.is_pinned = true;
                    let mut d = Vec::with_capacity(1 + all_people.len());
                    d.push(screen_tile);
                    d.extend(all_people);
                    (pinned_person, d)
                } else {
                    (screen_tile, all_people)
                }
            }
            Some(SCREEN_TILE_PEER_ID) => {
                screen_tile.is_pinned = true;
                (screen_tile, all_people)
            }
            _ => (screen_tile, all_people),
        };

        ui.set_stage_mode(true);
        ui.set_gallery_scrollable(false);
        ui.set_main_tile(main);
        sync_vec_model(deck_model, &deck);
        if grid_model.row_count() > 0 {
            sync_vec_model(grid_model, &[]);
        }
        return;
    }

    let total_count = 1 + rt.remote_order.len();
    let stage_w = ui.get_stage_width();
    let stage_h = ui.get_stage_height();

    let force_speaker = rt.view_mode == 1;
    let force_gallery = rt.view_mode == 2;
    let auto_pin_stage = rt.view_mode == 0 && pinned_valid.is_some();

    let grid_choice = if force_speaker || auto_pin_stage {
        None
    } else if force_gallery {
        Some(choose_equal_grid_forced(total_count, stage_w, stage_h))
    } else {
        choose_equal_grid(total_count, stage_w, stage_h).map(|(c, r)| (c, r, false))
    };

    if let Some((cols, rows, scrollable)) = grid_choice {
        let mut tiles = Vec::with_capacity(total_count);
        for &id in &rt.remote_order {
            tiles.push(make_remote_person_tile(rt, id, now));
        }
        tiles.push(make_local_person_tile(
            rt,
            local_name,
            local_speaking,
            local_muted,
            cam_on,
        ));

        for (idx, tile) in tiles.iter_mut().enumerate() {
            let row = idx / cols;
            let col = idx % cols;
            let row_items = if row + 1 == rows {
                total_count - row * cols
            } else {
                cols
            };
            tile.grid_col = col as i32;
            tile.grid_row = row as i32;
            tile.row_items = row_items as i32;
            tile.is_pinned = false;
        }

        ui.set_stage_mode(false);
        ui.set_gallery_scrollable(scrollable);
        ui.set_grid_cols(cols as i32);
        ui.set_grid_rows(rows as i32);
        sync_vec_model(grid_model, &tiles);
        if deck_model.row_count() > 0 {
            sync_vec_model(deck_model, &[]);
        }
    } else {
        if let Some((&latest_speaker, _)) = rt
            .remote_order
            .iter()
            .filter_map(|id| rt.remote_last_spoke.get(id).map(|t| (id, *t)))
            .max_by_key(|&(_, t)| t)
        {
            rt.sticky_speaker = Some(latest_speaker);
        }

        let local_tile =
            make_local_person_tile(rt, local_name, local_speaking, local_muted, cam_on);

        let mut all_people: Vec<ParticipantTile> = Vec::with_capacity(1 + rt.remote_order.len());
        for &id in &rt.remote_order {
            all_people.push(make_remote_person_tile(rt, id, now));
        }
        all_people.push(local_tile.clone());

        let (mut main, active_id) = if pinned_valid == Some(0) {
            let mut m = local_tile;
            m.is_pinned = true;
            (m, 0)
        } else if let Some(pin_id) = pinned_valid {
            let pid = pin_id as u16;
            let mut m = make_remote_person_tile(rt, pid, now);
            m.is_pinned = true;
            (m, pin_id)
        } else if total_count == 1 {
            (local_tile, 0)
        } else if total_count == 2 {
            let peer = rt.remote_order[0];
            (make_remote_person_tile(rt, peer, now), peer as i32)
        } else {
            let recent_remote_t = rt
                .sticky_speaker
                .filter(|id| rt.remote_order.contains(id))
                .and_then(|id| rt.remote_last_spoke.get(&id).copied());
            let local_recent = local_speaking
                || (now.duration_since(rt.local_last_spoke) < Duration::from_millis(1800)
                    && recent_remote_t
                        .map(|rt_t| rt.local_last_spoke > rt_t)
                        .unwrap_or(true));

            if local_recent {
                (local_tile, 0)
            } else {
                let main_peer = rt
                    .sticky_speaker
                    .filter(|id| rt.remote_order.contains(id))
                    .or_else(|| rt.remote_order.first().copied())
                    .unwrap();
                (
                    make_remote_person_tile(rt, main_peer, now),
                    main_peer as i32,
                )
            }
        };

        if pinned_valid.is_none() {
            main.is_pinned = false;
        }
        for t in &mut all_people {
            t.is_active_stage = t.peer_id == active_id;
            t.is_pinned = pinned_valid == Some(t.peer_id);
        }
        let deck = if total_count > 1 {
            all_people
        } else {
            Vec::new()
        };

        ui.set_stage_mode(true);
        ui.set_gallery_scrollable(false);
        ui.set_main_tile(main);
        sync_vec_model(deck_model, &deck);
        if grid_model.row_count() > 0 {
            sync_vec_model(grid_model, &[]);
        }
    }
}

fn stop_screen_share(
    rt: &mut ActiveRuntime,
    ui: &AppWindow,
    scr_flag: &AtomicBool,
    mic_muted: bool,
    cam_on: bool,
    profile: &LocalProfile,
    now: Instant,
) {
    scr_flag.store(false, Ordering::Relaxed);
    rt.screen = None;
    rt.screen_audio = None;
    rt.screen_audio_enc = None;
    rt.local_screen_frame = None;
    rt.local_screen_audio_until = now;
    if let Some(ref enc) = rt.screen_encode_worker {
        enc.invalidate();
    }
    rt.screen_encode_worker = None;
    rt.session.tx_queue.clear_video();
    if rt.pinned_peer == Some(SCREEN_TILE_PEER_ID) {
        rt.pinned_peer = None;
    }
    ui.set_screen_sharing(false);
    ui.set_screen_zoom(1.0);
    ui.set_share_picker_open(false);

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
    rt.ui_dirty = true;
}

fn reset_ui_to_lobby(
    ui: &AppWindow,
    grid_model: &Rc<VecModel<ParticipantTile>>,
    deck_model: &Rc<VecModel<ParticipantTile>>,
    banner: &str,
    is_error: bool,
) {
    ui.set_screen_mode(0);
    ui.set_stage_mode(false);
    ui.set_gallery_scrollable(false);
    ui.set_view_mode_label("Auto".into());
    ui.set_screen_sharing(false);
    ui.set_screen_zoom(1.0);
    ui.set_camera_enabled(false);
    ui.set_share_picker_open(false);
    ui.set_security_modal_open(false);
    ui.set_e2ee_verified(false);
    ui.set_code_copied(false);
    ui.set_security_code_line_1("".into());
    ui.set_security_code_line_2("".into());
    ui.set_local_speaking(false);
    sync_vec_model(grid_model, &[]);
    sync_vec_model(deck_model, &[]);
    ui.set_main_tile(ParticipantTile::default());
    ui.set_initial_pin("".into());
    ui.set_mutual_pin("".into());
    ui.set_join_pin_input("".into());
    sync_pin_boxes(ui, "");
    ui.set_status_is_error(is_error);
    ui.set_status_banner(banner.into());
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
    ui.set_license_text(agreement_text().into());
    ui.set_license_gate_open(!profile.borrow().license_accepted);
    {
        let ui_weak = ui.as_weak();
        let _ = MEDIA_PERMISSION_NOTIFY.set(Box::new(move |camera, microphone| {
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
        }));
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
    // Debug builds stay capturable so the UI can be inspected in screenshots.
    #[cfg(not(debug_assertions))]
    {
        let _ = protection::enable_protection(ui.window());
        #[cfg(target_os = "windows")]
        {
            let ui_weak = ui.as_weak();
            slint::Timer::single_shot(Duration::from_millis(800), move || {
                if let Some(ui) = ui_weak.upgrade() {
                    let _ = protection::enable_protection(ui.window());
                }
            });
        }
    }
    #[cfg(target_os = "windows")]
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
            {
                let mut p = profile_ref.borrow_mut();
                p.license_accepted = true;
                let _ = save_profile(&path, &p);
            }
            ui.set_license_gate_open(false);
        });
    }

    {
        let ui_weak = ui.as_weak();
        ui.on_share_active_code(move || {
            let ui_weak = ui_weak.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = ui_weak.upgrade() {
                    let code = if !ui.get_mutual_pin().is_empty() {
                        ui.get_mutual_pin()
                    } else {
                        ui.get_initial_pin()
                    };
                    let url = share::generate_share_url(&code);
                    ui.set_share_url(url.clone().into());
                    let _ = share::share("hush meeting", &format!("Join my hush meeting: {}", url));
                }
            });
        });
    }

    let _ = UPDATE_WINDOW.set(ui.as_weak());
    update::install_platform();
    {
        let ui_weak = ui.as_weak();
        ui.on_update_requested(move || {
            if UPDATE_IN_PROGRESS.swap(true, Ordering::SeqCst) {
                return;
            }
            let ui_weak = ui_weak.clone();
            std::thread::spawn(move || {
                let Some((_, url)) = update::pending() else {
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
                set_update_label(&ui_weak, "Installing");
                if update::install(&dest) {
                    #[cfg(target_os = "windows")]
                    let _ = slint::invoke_from_event_loop(move || std::process::exit(0));
                } else {
                    set_update_label(&ui_weak, "Update failed");
                    UPDATE_IN_PROGRESS.store(false, Ordering::SeqCst);
                }
            });
        });
    }
    {
        std::thread::spawn(|| {
            let Some((version, url)) = update::check_release() else {
                return;
            };
            if !update::is_newer(&version, APP_VERSION) {
                return;
            }
            publish_update(version, url);
        });
    }

    let grid_model = Rc::new(VecModel::<ParticipantTile>::default());
    let deck_model = Rc::new(VecModel::<ParticipantTile>::default());
    ui.set_grid_tiles(ModelRc::from(grid_model.clone()));
    ui.set_deck_tiles(ModelRc::from(deck_model.clone()));

    let runtime: Rc<RefCell<Option<ActiveRuntime>>> = Rc::new(RefCell::new(None));
    let mic_muted = Arc::new(AtomicBool::new(false));
    let camera_enabled = Arc::new(AtomicBool::new(false));
    let screen_sharing = Arc::new(AtomicBool::new(false));

    {
        let ui_weak = ui.as_weak();
        let profile_ref = Rc::clone(&profile);
        let runtime_ref = Rc::clone(&runtime);
        let mic_flag = Arc::clone(&mic_muted);
        let cam_flag = Arc::clone(&camera_enabled);
        let scr_flag = Arc::clone(&screen_sharing);
        let path = profile_path.clone();
        ui.on_name_edited(move |val| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let cleaned: String = val.as_str().chars().take(32).collect();
            let (name_now, dev_key, failed) = {
                let mut p = profile_ref.borrow_mut();
                p.name = cleaned.trim().to_string();
                let failed = save_profile(&path, &p).is_err();
                (p.name.clone(), p.device_key, failed)
            };
            if failed {
                ui.set_status_is_error(true);
                ui.set_status_banner("Unable to save preferences".into());
            }
            if let Some(rt) = runtime_ref.borrow_mut().as_mut() {
                let (cam_live, scr_live) = local_media_flags(
                    rt,
                    cam_flag.load(Ordering::Relaxed),
                    scr_flag.load(Ordering::Relaxed),
                );
                send_peer_meta_now(
                    rt,
                    cam_live,
                    scr_live,
                    mic_flag.load(Ordering::Relaxed),
                    &dev_key,
                    &name_now,
                );
                rt.ui_dirty = true;
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let profile_ref = Rc::clone(&profile);
        let runtime_ref = Rc::clone(&runtime);
        let grid_ref = Rc::clone(&grid_model);
        let deck_ref = Rc::clone(&deck_model);
        let mic_flag = Arc::clone(&mic_muted);
        let cam_flag = Arc::clone(&camera_enabled);
        let scr_flag = Arc::clone(&screen_sharing);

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
            let relay_addr = match resolve_relay_addr() {
                Ok(addr) => addr,
                Err(message) => {
                    ui.set_status_is_error(true);
                    ui.set_status_banner(message.into());
                    return;
                }
            };
            let Ok(socket) = bind_udp_for_target(relay_addr, 0) else {
                ui.set_status_is_error(true);
                ui.set_status_banner("Unable to open network socket".into());
                return;
            };
            let lan_socket = bind_lan_discovery_udp().ok();
            let Ok(opus_enc) = OpusVoiceEncoder::new(32_000) else {
                return;
            };
            let initial_profile = VideoProfile::high_1to1();
            let initial_screen_profile = VideoProfile::screen_high();
            let Ok(cam_encode_worker) = VideoEncodeWorker::start(initial_profile) else {
                return;
            };
            let Ok(fresh_pin) = PinCode::generate() else {
                return;
            };
            let fresh_pin_str = fresh_pin.as_str().to_owned();
            let (local_name, dev_key) = {
                let p = profile_ref.borrow();
                (p.name.clone(), p.device_key)
            };
            let (org_slot, org_secret) = derive_organizer_rejoin(&dev_key, &fresh_pin);

            let now = Instant::now();
            let past = now - Duration::from_secs(30);
            let room_id = random_u32();
            let sender_id = random_u16();
            let mut session =
                MeetingSession::new_waiting_with_pin(room_id, sender_id, fresh_pin, now);
            session.set_organizer_rejoin(org_slot, org_secret);
            let Ok(mut v3) = HushMeeting::new(sender_id) else {
                return;
            };
            let relay_key = read_relay_key();
            let relay_link = RefCell::new(match &relay_key {
                Some(key) => RelayLink::new_with_key(relay_addr, sender_id, *key),
                None => RelayLink::new(relay_addr, sender_id),
            });

            if v3.create_group().is_err() {
                return;
            }

            if let Some(slot_id) = session.initial_slot_id() {
                let reg = ControlSignal::RegisterSlot {
                    slot_id,
                    room_id,
                    sender_id,
                    version: PROTOCOL_VERSION,
                };
                send_through_relay(&socket, &relay_link, &reg);
            }
            let org_reg = ControlSignal::RegisterSlot {
                slot_id: org_slot,
                room_id,
                sender_id,
                version: PROTOCOL_VERSION,
            };
            send_through_relay(&socket, &relay_link, &org_reg);

            mic_flag.store(false, Ordering::Relaxed);
            cam_flag.store(false, Ordering::Relaxed);
            scr_flag.store(false, Ordering::Relaxed);
            ui.set_mic_muted(false);
            ui.set_camera_enabled(false);
            ui.set_screen_sharing(false);
            ui.set_screen_zoom(1.0);
            ui.set_share_picker_open(false);
            ui.set_security_modal_open(false);
            ui.set_e2ee_verified(false);
            ui.set_code_copied(false);
            ui.set_e2ee_verified(false);
            ui.set_code_copied(false);
            ui.set_security_code_line_1("".into());
            ui.set_security_code_line_2("".into());
            ui.set_local_speaking(false);
            ui.set_status_banner("".into());
            ui.set_status_is_error(false);
            ui.set_initial_pin(fresh_pin_str.into());
            ui.set_mutual_pin("".into());
            ui.set_stage_mode(false);
            ui.set_gallery_scrollable(false);
            ui.set_view_mode_label("Auto".into());
            ui.set_screen_mode(1);

            let mut rt = ActiveRuntime {
                socket,
                lan_socket,
                configured_relay: relay_addr,
                relay_link,
                relay_addr,
                has_relay_peers: false,
                direct_peers: HashMap::new(),
                session,
                v3,
                is_group_host: true,
                group_sas_dirty: false,
                control_reassembler: Reassembler::default(),
                pending_host_pakes: HashMap::new(),
                pending_guest_pake: None,
                joiner_awaiting_host_confirm: false,
                pending_join_raw: None,
                pending_org_fallback: None,
                used_org_rejoin: None,
                join_started_at: None,
                relay_expired_at: None,
                join_retried: false,
                callback_attempts: 0,
                last_callback_at: None,
                audio: Some(LockFreeAudioEngine::start(Arc::clone(&mic_flag))),
                opus_enc,
                voice_bundler: VoicePacketBundler::new(),
                relay_key,
                opus_decs: HashMap::new(),
                voice_unpackers: HashMap::new(),
                active_audio_profile: AudioCodecProfile::select(2_400, 0),
                rx_monitor: RxLinkMonitor::new(now),
                net_sim: NetProfile::from_env()
                    .map(|p| NetworkImpairment::new(p, random_u32() as u64)),
                tx_bytes_window: 0,
                last_tx_kbps: 0,
                screen_audio: None,
                screen_audio_enc: None,
                opus_screen_decs: HashMap::new(),
                camera: None,
                screen: None,
                local_cam_frame: None,
                local_screen_frame: None,
                cam_encode_worker,
                screen_encode_worker: None,
                cam_decode_worker: VideoDecodeWorker::start(),
                screen_decode_worker: VideoDecodeWorker::start(),
                active_profile: initial_profile,
                active_screen_profile: initial_screen_profile,
                active_thermal: ThermalTier::Nominal,
                cam_reassemblers: HashMap::new(),
                screen_reassemblers: HashMap::new(),
                remote_order: Vec::new(),
                remote_cam_images: HashMap::new(),
                remote_screen_images: HashMap::new(),
                remote_cam_on: HashMap::new(),
                remote_screen_on: HashMap::new(),
                remote_cam_off_at: HashMap::new(),
                remote_screen_off_at: HashMap::new(),
                remote_cam_last_frame: HashMap::new(),
                remote_screen_last_frame: HashMap::new(),
                remote_last_pli: HashMap::new(),
                pli_seq: 0,
                playout_queue: VecDeque::new(),
                playout_next: now,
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
                pinned_peer: None,
                view_mode: 0,
                cam_pkt_seq: 0,
                screen_pkt_seq: 0,
                audio_seq: 0,
                screen_audio_seq: 0,
                telemetry_seq: 0,
                meta_seq: 0,
                org_sync_seq: 0,
                meta_burst_remaining: 0,
                last_meta_burst: now,
                rx_bytes_window: 0,
                rx_highest_seq: 0,
                local_speaking_until: now,
                last_keyframe_force: now,
                last_governor_tick: now,
                last_register_ping: now,
                last_telemetry_send: now,
                last_meta_send: now,
                last_org_sync_send: now,
                code_copied_until: None,
                last_ui_sync: now,
                ui_dirty: true,
                copied_codes: Vec::new(),
            };
            sync_layout_models(
                &mut rt,
                &ui,
                &grid_ref,
                &deck_ref,
                &local_name,
                false,
                false,
                false,
                false,
                now,
            );
            *runtime_ref.borrow_mut() = Some(rt);
        });
    }

    {
        let ui_weak = ui.as_weak();
        let profile_ref = Rc::clone(&profile);
        let runtime_ref = Rc::clone(&runtime);
        let mic_flag = Arc::clone(&mic_muted);
        let cam_flag = Arc::clone(&camera_enabled);
        let scr_flag = Arc::clone(&screen_sharing);

        ui.on_join_pin_edited(move |raw| {
            let Some(ui) = ui_weak.upgrade() else { return };
            if ui.get_license_gate_open() {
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
            let Ok(pin) = PinCode::parse(&filtered) else {
                return;
            };
            let relay_addr = match resolve_relay_addr() {
                Ok(addr) => addr,
                Err(message) => {
                    ui.set_status_is_error(true);
                    ui.set_status_banner(message.into());
                    return;
                }
            };
            let Ok(socket) = bind_udp_for_target(relay_addr, 0) else {
                ui.set_status_is_error(true);
                ui.set_status_banner("Unable to open network socket".into());
                return;
            };
            let Ok(opus_enc) = OpusVoiceEncoder::new(32_000) else {
                return;
            };
            let initial_profile = VideoProfile::high_1to1();
            let initial_screen_profile = VideoProfile::screen_high();
            let Ok(cam_encode_worker) = VideoEncodeWorker::start(initial_profile) else {
                return;
            };
            let dev_key = profile_ref.borrow().device_key;
            let org_fallback = derive_organizer_rejoin(&dev_key, &pin);

            let now = Instant::now();
            let past = now - Duration::from_secs(30);
            let slot_id = compute_slot_id(&pin);
            let sender_id = random_u16();
            let Ok(session) = MeetingSession::new_waiting(0, sender_id, now) else {
                return;
            };
            let Ok(v3) = HushMeeting::new(sender_id) else {
                return;
            };
            let public_context =
                bind_public_context(PROTOCOL_VERSION, &slot_id, sender_id, HUSH_BROADCAST);
            let mut rng = OsEntropy;
            let Ok((initiator, msg1)) =
                cpace_oquake_offer(pin.as_str().as_bytes(), &public_context, &[], &mut rng)
            else {
                return;
            };
            let pending_joiner = PendingGuestPake {
                initiator: Some(initiator),
                pake_key: None,
                prs: Zeroizing::new(pin.as_str().as_bytes().to_vec()),
                slot_id,
                room_id: 0,
                host_sender_id: HUSH_BROADCAST,
            };

            let join_msg = ControlSignal::PakeInit {
                slot_id,
                room_id: 0,
                sender_id,
                target_sender_id: HUSH_BROADCAST,
                payload: msg1,
            }
            .encode();
            let relay_key = read_relay_key();
            let relay_link = RefCell::new(match &relay_key {
                Some(key) => RelayLink::new_with_key(relay_addr, sender_id, *key),
                None => RelayLink::new(relay_addr, sender_id),
            });
            send_join_everywhere(&socket, &relay_link, &join_msg);

            mic_flag.store(false, Ordering::Relaxed);
            cam_flag.store(false, Ordering::Relaxed);
            scr_flag.store(false, Ordering::Relaxed);
            ui.set_camera_enabled(false);
            ui.set_screen_sharing(false);
            ui.set_screen_zoom(1.0);
            ui.set_share_picker_open(false);
            ui.set_security_modal_open(false);
            ui.set_e2ee_verified(false);
            ui.set_code_copied(false);
            ui.set_e2ee_verified(false);
            ui.set_code_copied(false);
            ui.set_view_mode_label("Auto".into());
            ui.set_status_is_error(false);
            ui.set_status_banner("Joining...".into());

            *runtime_ref.borrow_mut() = Some(ActiveRuntime {
                socket,
                lan_socket: None,
                configured_relay: relay_addr,
                relay_link,
                relay_addr,
                has_relay_peers: false,
                direct_peers: HashMap::new(),
                session,
                v3,
                is_group_host: false,
                group_sas_dirty: false,
                control_reassembler: Reassembler::default(),
                pending_host_pakes: HashMap::new(),
                pending_guest_pake: Some(pending_joiner),
                joiner_awaiting_host_confirm: false,
                pending_join_raw: Some(join_msg),
                pending_org_fallback: Some(org_fallback),
                used_org_rejoin: None,
                join_started_at: Some(now),
                relay_expired_at: None,
                join_retried: false,
                relay_key,
                callback_attempts: 0,
                last_callback_at: None,
                audio: None,
                opus_enc,
                voice_bundler: VoicePacketBundler::new(),
                opus_decs: HashMap::new(),
                voice_unpackers: HashMap::new(),
                active_audio_profile: AudioCodecProfile::select(2_400, 0),
                rx_monitor: RxLinkMonitor::new(now),
                net_sim: NetProfile::from_env()
                    .map(|p| NetworkImpairment::new(p, random_u32() as u64)),
                tx_bytes_window: 0,
                last_tx_kbps: 0,
                screen_audio: None,
                screen_audio_enc: None,
                opus_screen_decs: HashMap::new(),
                camera: None,
                screen: None,
                local_cam_frame: None,
                local_screen_frame: None,
                cam_encode_worker,
                screen_encode_worker: None,
                cam_decode_worker: VideoDecodeWorker::start(),
                screen_decode_worker: VideoDecodeWorker::start(),
                active_profile: initial_profile,
                active_screen_profile: initial_screen_profile,
                active_thermal: ThermalTier::Nominal,
                cam_reassemblers: HashMap::new(),
                screen_reassemblers: HashMap::new(),
                remote_order: Vec::new(),
                remote_cam_images: HashMap::new(),
                remote_screen_images: HashMap::new(),
                remote_cam_on: HashMap::new(),
                remote_screen_on: HashMap::new(),
                remote_cam_off_at: HashMap::new(),
                remote_screen_off_at: HashMap::new(),
                remote_cam_last_frame: HashMap::new(),
                remote_screen_last_frame: HashMap::new(),
                remote_last_pli: HashMap::new(),
                pli_seq: 0,
                playout_queue: VecDeque::new(),
                playout_next: now,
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
                pinned_peer: None,
                view_mode: 0,
                cam_pkt_seq: 0,
                screen_pkt_seq: 0,
                audio_seq: 0,
                screen_audio_seq: 0,
                telemetry_seq: 0,
                meta_seq: 0,
                org_sync_seq: 0,
                meta_burst_remaining: 0,
                last_meta_burst: now,
                rx_bytes_window: 0,
                rx_highest_seq: 0,
                local_speaking_until: now,
                last_keyframe_force: now,
                last_governor_tick: now,
                last_register_ping: now,
                last_telemetry_send: now,
                last_meta_send: now,
                last_org_sync_send: now,
                code_copied_until: None,
                last_ui_sync: now,
                ui_dirty: true,
                copied_codes: Vec::new(),
            });
        });
    }

    {
        let ui_weak = ui.as_weak();
        let runtime_ref = Rc::clone(&runtime);
        ui.on_copy_active_code(move || {
            if let Some(ui) = ui_weak.upgrade() {
                let mutual = ui.get_mutual_pin();
                let code = if mutual.is_empty() {
                    ui.get_initial_pin()
                } else {
                    mutual
                };
                copy_text_to_clipboard(code.as_str());
                ui.set_code_copied(true);
                if let Some(rt) = runtime_ref.borrow_mut().as_mut() {
                    rt.code_copied_until = Some(Instant::now() + Duration::from_millis(1_400));
                    let copied = code.to_string();
                    if !rt.copied_codes.contains(&copied) {
                        rt.copied_codes.push(copied);
                    }
                }
            }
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
        let runtime_ref = Rc::clone(&runtime);
        let profile_ref = Rc::clone(&profile);
        let grid_ref = Rc::clone(&grid_model);
        let deck_ref = Rc::clone(&deck_model);
        let mic_flag = Arc::clone(&mic_muted);
        let cam_flag = Arc::clone(&camera_enabled);
        let scr_flag = Arc::clone(&screen_sharing);

        ui.on_cycle_view_mode(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            if let Some(rt) = runtime_ref.borrow_mut().as_mut() {
                rt.view_mode = (rt.view_mode + 1) % 3;
                if rt.view_mode == 2 {
                    rt.pinned_peer = None;
                }
                let label = match rt.view_mode {
                    1 => "Speaker",
                    2 => "Gallery",
                    _ => "Auto",
                };
                ui.set_view_mode_label(label.into());
                let now = Instant::now();
                let is_muted = mic_flag.load(Ordering::Relaxed);
                let local_speaking = !is_muted && now < rt.local_speaking_until;
                let cam_on = cam_flag.load(Ordering::Relaxed);
                let sharing = scr_flag.load(Ordering::Relaxed);
                let local_name = profile_ref.borrow().name.clone();
                sync_layout_models(
                    rt,
                    &ui,
                    &grid_ref,
                    &deck_ref,
                    &local_name,
                    local_speaking,
                    is_muted,
                    cam_on,
                    sharing,
                    now,
                );
                rt.ui_dirty = false;
                rt.last_ui_sync = now;
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let runtime_ref = Rc::clone(&runtime);
        let profile_ref = Rc::clone(&profile);
        let grid_ref = Rc::clone(&grid_model);
        let deck_ref = Rc::clone(&deck_model);
        let mic_flag = Arc::clone(&mic_muted);
        let cam_flag = Arc::clone(&camera_enabled);
        let scr_flag = Arc::clone(&screen_sharing);

        ui.on_pin_participant(move |peer_id| {
            let Some(ui) = ui_weak.upgrade() else { return };
            if let Some(rt) = runtime_ref.borrow_mut().as_mut() {
                if rt.pinned_peer == Some(peer_id) {
                    rt.pinned_peer = None;
                } else {
                    rt.pinned_peer = Some(peer_id);
                    rt.view_mode = 0;
                    ui.set_view_mode_label("Auto".into());
                }
                let now = Instant::now();
                let is_muted = mic_flag.load(Ordering::Relaxed);
                let local_speaking = !is_muted && now < rt.local_speaking_until;
                let cam_on = cam_flag.load(Ordering::Relaxed);
                let sharing = scr_flag.load(Ordering::Relaxed);
                let local_name = profile_ref.borrow().name.clone();
                sync_layout_models(
                    rt,
                    &ui,
                    &grid_ref,
                    &deck_ref,
                    &local_name,
                    local_speaking,
                    is_muted,
                    cam_on,
                    sharing,
                    now,
                );
                rt.ui_dirty = false;
                rt.last_ui_sync = now;
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let mic_flag = Arc::clone(&mic_muted);
        let cam_flag = Arc::clone(&camera_enabled);
        let scr_flag = Arc::clone(&screen_sharing);
        let runtime_ref = Rc::clone(&runtime);
        let profile_ref = Rc::clone(&profile);
        ui.on_toggle_mic(move || {
            let next = !mic_flag.load(Ordering::Relaxed);
            mic_flag.store(next, Ordering::Relaxed);
            if let Some(rt) = runtime_ref.borrow_mut().as_mut() {
                if next {
                    rt.local_speaking_until = Instant::now();
                }
                let (cam_live, scr_live) = local_media_flags(
                    rt,
                    cam_flag.load(Ordering::Relaxed),
                    scr_flag.load(Ordering::Relaxed),
                );
                let p = profile_ref.borrow();
                send_peer_meta_now(rt, cam_live, scr_live, next, &p.device_key, &p.name);
                rt.meta_burst_remaining = 2;
                rt.last_meta_burst = Instant::now();
                rt.ui_dirty = true;
            }
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_mic_muted(next);
                if next {
                    ui.set_local_speaking(false);
                }
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let mic_flag = Arc::clone(&mic_muted);
        let cam_flag = Arc::clone(&camera_enabled);
        let scr_flag = Arc::clone(&screen_sharing);
        let runtime_ref = Rc::clone(&runtime);
        let profile_ref = Rc::clone(&profile);
        ui.on_toggle_camera(move || {
            let next = !cam_flag.load(Ordering::Relaxed);
            cam_flag.store(next, Ordering::Relaxed);
            let sharing = scr_flag.load(Ordering::Relaxed);
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_camera_enabled(next);
            }
            if let Some(rt) = runtime_ref.borrow_mut().as_mut() {
                let now = Instant::now();
                rt.cam_encode_worker.invalidate();
                if next {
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
                    rt.local_cam_frame = None;
                }
                let p = profile_ref.borrow();
                send_peer_meta_now(
                    rt,
                    next,
                    sharing,
                    mic_flag.load(Ordering::Relaxed),
                    &p.device_key,
                    &p.name,
                );
                rt.meta_burst_remaining = 3;
                rt.last_meta_burst = now;
                rt.ui_dirty = true;
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let mic_flag = Arc::clone(&mic_muted);
        let cam_flag = Arc::clone(&camera_enabled);
        let scr_flag = Arc::clone(&screen_sharing);
        let runtime_ref = Rc::clone(&runtime);
        let profile_ref = Rc::clone(&profile);
        ui.on_toggle_screen(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            if scr_flag.load(Ordering::Relaxed) {
                if let Some(rt) = runtime_ref.borrow_mut().as_mut() {
                    let cam_on = cam_flag.load(Ordering::Relaxed);
                    let muted = mic_flag.load(Ordering::Relaxed);
                    let p = profile_ref.borrow();
                    stop_screen_share(rt, &ui, &scr_flag, muted, cam_on, &p, Instant::now());
                }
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
        let mic_flag = Arc::clone(&mic_muted);
        let cam_flag = Arc::clone(&camera_enabled);
        let scr_flag = Arc::clone(&screen_sharing);
        let runtime_ref = Rc::clone(&runtime);
        let profile_ref = Rc::clone(&profile);
        ui.on_select_share_source(move |source_id, is_window, share_audio| {
            let Some(ui) = ui_weak.upgrade() else { return };
            ui.set_share_picker_open(false);

            let target = if is_window {
                CaptureTarget::Window(source_id as u32)
            } else {
                CaptureTarget::Monitor(source_id as u32)
            };

            if let Some(rt) = runtime_ref.borrow_mut().as_mut() {
                let now = Instant::now();
                let cam_on = cam_flag.load(Ordering::Relaxed);
                scr_flag.store(true, Ordering::Relaxed);
                ui.set_screen_sharing(true);
                ui.set_screen_zoom(1.0);
                rt.local_screen_frame = None;
                rt.local_screen_audio_until = now;
                rt.pinned_peer = None;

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
                if share_audio {
                    let cap = SystemAudioCapture::start();
                    if cap.is_active()
                        && let Ok(enc) = OpusMediaEncoder::new(48_000)
                    {
                        rt.screen_audio = Some(cap);
                        rt.screen_audio_enc = Some(enc);
                    } else {
                        rt.screen_audio = None;
                        rt.screen_audio_enc = None;
                    }
                } else {
                    rt.screen_audio = None;
                    rt.screen_audio_enc = None;
                }
                let p = profile_ref.borrow();
                send_peer_meta_now(
                    rt,
                    cam_on,
                    true,
                    mic_flag.load(Ordering::Relaxed),
                    &p.device_key,
                    &p.name,
                );
                rt.meta_burst_remaining = 3;
                rt.last_meta_burst = now;
                rt.ui_dirty = true;
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let scr_flag = Arc::clone(&screen_sharing);
        let cam_flag = Arc::clone(&camera_enabled);
        let runtime_ref = Rc::clone(&runtime);
        let grid_ref = Rc::clone(&grid_model);
        let deck_ref = Rc::clone(&deck_model);
        ui.on_end_call(move || {
            scr_flag.store(false, Ordering::Relaxed);
            cam_flag.store(false, Ordering::Relaxed);
            if let Some(rt) = runtime_ref.borrow_mut().as_mut() {
                if let Ok(bye) = rt.v3.seal_media(rt.session.room_id, 0, 3, 1, b"BYE") {
                    send_media_packet(rt, &bye, Instant::now());
                }
                if rt.remote_order.is_empty() {
                    if let Some(slot_id) = rt.session.initial_slot_id() {
                        let burn = ControlSignal::BurnSlot { slot_id };
                        send_through_relay(&rt.socket, &rt.relay_link, &burn);
                    }
                    if let Some(slot_id) = rt.session.second_slot_id() {
                        let burn = ControlSignal::BurnSlot { slot_id };
                        send_through_relay(&rt.socket, &rt.relay_link, &burn);
                    }
                    if let Some(slot_id) = rt.session.organizer_rejoin_slot_id() {
                        let burn = ControlSignal::BurnSlot { slot_id };
                        send_through_relay(&rt.socket, &rt.relay_link, &burn);
                    }
                }
            }
            *runtime_ref.borrow_mut() = None;
            if let Some(ui) = ui_weak.upgrade() {
                reset_ui_to_lobby(&ui, &grid_ref, &deck_ref, "You left the meeting", false);
            }
        });
    }

    let timer = Timer::default();
    let ui_weak = ui.as_weak();
    let runtime_ref = Rc::clone(&runtime);
    let profile_ref = Rc::clone(&profile);
    let grid_ref = Rc::clone(&grid_model);
    let deck_ref = Rc::clone(&deck_model);
    let mic_flag = Arc::clone(&mic_muted);
    let cam_flag = Arc::clone(&camera_enabled);
    let scr_flag = Arc::clone(&screen_sharing);

    timer.start(TimerMode::Repeated, Duration::from_millis(4), move || {
        let Some(ui) = ui_weak.upgrade() else { return };
        let mut abort_message: Option<String> = None;

        {
            let mut guard = runtime_ref.borrow_mut();
            let Some(rt) = guard.as_mut() else { return };
            let now = Instant::now();

            if let Some(exp_at) = rt.relay_expired_at
                && rt.pending_guest_pake.is_some()
                && !rt.joiner_awaiting_host_confirm
                && now.duration_since(exp_at) >= RELAY_EXPIRED_LAN_GRACE
                && !try_organizer_rejoin_fallback(rt, now)
            {
                abort_message = Some("Meeting ended".to_string());
            }

            if abort_message.is_none()
                && let Some(started) = rt.join_started_at
                && rt.pending_guest_pake.is_some()
            {
                let elapsed = now.duration_since(started);
                let callback_due = rt
                    .last_callback_at
                    .is_none_or(|last| now.duration_since(last) >= CALLBACK_RETRY_AFTER);

                if rt.callback_attempts < MAX_CALLBACK_ATTEMPTS && callback_due {
                    if let Some(ref raw) = rt.pending_join_raw {
                        send_join_everywhere(&rt.socket, &rt.relay_link, raw);
                    }
                    rt.last_callback_at = Some(now);
                    rt.callback_attempts += 1;
                }

                if elapsed >= JOIN_HANDSHAKE_TIMEOUT
                    && rt.callback_attempts >= MAX_CALLBACK_ATTEMPTS
                    && !try_organizer_rejoin_fallback(rt, now)
                {
                    abort_message = Some("Call was missed".to_string());
                }
            }

            if abort_message.is_none()
                && rt.pending_guest_pake.is_none()
                && now.duration_since(rt.last_register_ping) >= Duration::from_secs(3)
            {
                register_active_slots(rt);
                rt.last_register_ping = now;
            }

            if let Some(ref mut sim) = rt.net_sim {
                for (dst, pkt) in sim.pop_ready(now) {
                    let _ = rt.socket.send_to(&pkt, dst);
                }
            }

            if let Some(until) = rt.code_copied_until
                && now >= until
            {
                rt.code_copied_until = None;
                ui.set_code_copied(false);
            }

            let mut incoming: Vec<(Vec<u8>, SocketAddr)> = Vec::new();
            drain_udp_packets(&rt.socket, &mut incoming);
            if let Some(ref lan) = rt.lan_socket {
                drain_udp_packets(lan, &mut incoming);
            }

            rt.control_reassembler.expire(now);
            let mut decoded_audio_frames: Vec<[f32; VOICE_FRAME_SAMPLES]> = Vec::new();
            for (pkt, src) in incoming {
                let pkt = match rt.relay_key {
                    Some(key) => match relay_open(&key, &pkt) {
                        Some(inner) => inner,
                        None => continue,
                    },
                    None => pkt,
                };
                if abort_message.is_some() {
                    break;
                }
                let len = pkt.len();
                if len >= 5 && pkt[0..4] == CONTROL_MAGIC {
                    if pkt[4] == COOKIE_CHALLENGE_TYPE {
                        let resend = rt.relay_link.borrow_mut().on_challenge(src, &pkt, now);
                        for datagram in resend {
                            let _ = rt.socket.send_to(&datagram, rt.configured_relay);
                        }
                    } else {
                        let assembled = if pkt[4] == CHUNK_FRAME_TYPE {
                            Chunk::decode(&pkt)
                                .ok()
                                .and_then(|chunk| rt.control_reassembler.accept(src, chunk, now))
                        } else {
                            Some(pkt.clone())
                        };
                        if let Some(frame) = assembled
                            && let Ok(sig) = ControlSignal::decode(&frame)
                        {
                            let (local_name, dev_key) = {
                                let p = profile_ref.borrow();
                                (p.name.clone(), p.device_key)
                            };
                            let (cam_live, scr_live) = local_media_flags(
                                rt,
                                cam_flag.load(Ordering::Relaxed),
                                scr_flag.load(Ordering::Relaxed),
                            );
                            if let Some(err_msg) = handle_incoming_control(
                                rt,
                                sig,
                                src,
                                now,
                                &ui,
                                &mic_flag,
                                &cam_flag,
                                cam_live,
                                scr_live,
                                &dev_key,
                                &local_name,
                            ) {
                                abort_message = Some(err_msg);
                                break;
                            }
                        }
                    }
                } else if let Ok((hdr, plain)) = rt.v3.open_media(&pkt) {
                    if hdr.sender_id == rt.session.local_sender_id {
                        continue;
                    }
                    if src != rt.relay_addr {
                        rt.direct_peers.insert(hdr.sender_id, src);
                    }
                    forward_lan_media(rt, hdr.sender_id, src, &pkt);

                    rt.rx_bytes_window = rt.rx_bytes_window.saturating_add(len as u64);
                    rt.rx_highest_seq = rt.rx_highest_seq.max(hdr.seq_num);
                    rt.rx_monitor
                        .on_packet(hdr.sender_id, hdr.media_kind, hdr.seq_num, len, now);
                    rt.remote_last_seen.insert(hdr.sender_id, now);

                    if hdr.media_kind == 3 {
                        remove_remote_peer(rt, hdr.sender_id);
                        continue;
                    }

                    if insert_remote_peer_sorted(rt, hdr.sender_id) {
                        rt.session.sync_participant_count(1 + rt.remote_order.len());
                        maybe_force_keyframe(rt, now);
                        let (local_name, dev_key) = {
                            let p = profile_ref.borrow();
                            (p.name.clone(), p.device_key)
                        };
                        let (cam_live, scr_live) = local_media_flags(
                            rt,
                            cam_flag.load(Ordering::Relaxed),
                            scr_flag.load(Ordering::Relaxed),
                        );
                        send_peer_meta_now(
                            rt,
                            cam_live,
                            scr_live,
                            mic_flag.load(Ordering::Relaxed),
                            &dev_key,
                            &local_name,
                        );
                        send_org_rejoin_now(rt);
                    }

                    if hdr.media_kind == 0 {
                        rt.remote_audio_last_rx.insert(hdr.sender_id, now);
                        if let std::collections::hash_map::Entry::Vacant(v) =
                            rt.opus_decs.entry(hdr.sender_id)
                            && let Ok(dec) = OpusVoiceDecoder::new()
                        {
                            v.insert(dec);
                        }
                        let unpacker = rt.voice_unpackers.entry(hdr.sender_id).or_default();
                        unpacker.push_packet(hdr.stream_tier, &plain);
                        let wait_frames = if rt.rx_monitor.jitter_ms() >= 55 {
                            4
                        } else {
                            2
                        };
                        if let Some(dec) = rt.opus_decs.get_mut(&hdr.sender_id) {
                            for (pcm, is_real) in unpacker.drain_playable(dec, wait_frames) {
                                if is_real {
                                    let rms = frame_rms_f32(&pcm);
                                    let tracker =
                                        rt.session.speakers.entry(hdr.sender_id).or_default();
                                    let _ = tracker.update_20ms(rms, 0.012);
                                    if rms > 0.0035 {
                                        let was_speaking = rt
                                            .remote_speaking_until
                                            .get(&hdr.sender_id)
                                            .map(|&u| now < u)
                                            .unwrap_or(false);
                                        rt.remote_speaking_until
                                            .insert(hdr.sender_id, now + REMOTE_SPEAK_HOLD);
                                        rt.remote_last_spoke.insert(hdr.sender_id, now);
                                        if !was_speaking || rt.sticky_speaker != Some(hdr.sender_id)
                                        {
                                            rt.sticky_speaker = Some(hdr.sender_id);
                                            rt.ui_dirty = true;
                                        }
                                    }
                                }
                                decoded_audio_frames.push(pcm);
                            }
                        }
                    } else if hdr.media_kind == 6 {
                        if let std::collections::hash_map::Entry::Vacant(v) =
                            rt.opus_screen_decs.entry(hdr.sender_id)
                            && let Ok(dec) = OpusVoiceDecoder::new()
                        {
                            v.insert(dec);
                        }
                        if let Some(dec) = rt.opus_screen_decs.get_mut(&hdr.sender_id)
                            && let Ok(pcm) = dec.decode_20ms(&plain)
                        {
                            if frame_rms_f32(&pcm) > 0.004 {
                                let was_live = rt
                                    .remote_screen_audio_until
                                    .get(&hdr.sender_id)
                                    .map(|&u| now < u)
                                    .unwrap_or(false);
                                rt.remote_screen_audio_until
                                    .insert(hdr.sender_id, now + SCREEN_AUDIO_HOLD);
                                if !was_live {
                                    rt.ui_dirty = true;
                                }
                            }
                            decoded_audio_frames.push(pcm);
                        }
                    } else if hdr.media_kind == 1 {
                        let recently_off = rt
                            .remote_cam_off_at
                            .get(&hdr.sender_id)
                            .map(|&t| now.duration_since(t) < Duration::from_millis(600))
                            .unwrap_or(false);
                        if !recently_off {
                            if !*rt.remote_cam_on.get(&hdr.sender_id).unwrap_or(&false) {
                                rt.remote_cam_on.insert(hdr.sender_id, true);
                                rt.ui_dirty = true;
                            }
                            let reasm = rt.cam_reassemblers.entry(hdr.sender_id).or_default();
                            if let Ok(Some((frame_id, au))) = reasm.push_chunk(&plain, now) {
                                let gap = rt.cam_decode_worker.submit(
                                    hdr.sender_id,
                                    hdr.stream_tier,
                                    frame_id,
                                    au,
                                );
                                if gap {
                                    let can_send = rt
                                        .remote_last_pli
                                        .get(&(hdr.sender_id, 1))
                                        .map(|&t| {
                                            now.duration_since(t) >= Duration::from_millis(300)
                                        })
                                        .unwrap_or(true);
                                    if can_send {
                                        rt.remote_last_pli.insert((hdr.sender_id, 1), now);
                                        rt.pli_seq = rt.pli_seq.wrapping_add(1);
                                        let _ = rt.enqueue_sealed_media(8, 0, rt.pli_seq, &[1]);
                                    }
                                }
                            }
                        }
                    } else if hdr.media_kind == 7 {
                        let recently_off = rt
                            .remote_screen_off_at
                            .get(&hdr.sender_id)
                            .map(|&t| now.duration_since(t) < Duration::from_millis(600))
                            .unwrap_or(false);
                        if !recently_off {
                            if !*rt.remote_screen_on.get(&hdr.sender_id).unwrap_or(&false) {
                                rt.remote_screen_on.insert(hdr.sender_id, true);
                                rt.pinned_peer = None;
                                rt.ui_dirty = true;
                            }
                            let reasm = rt.screen_reassemblers.entry(hdr.sender_id).or_default();
                            if let Ok(Some((frame_id, au))) = reasm.push_chunk(&plain, now) {
                                let gap = rt.screen_decode_worker.submit(
                                    hdr.sender_id,
                                    hdr.stream_tier,
                                    frame_id,
                                    au,
                                );
                                if gap {
                                    let can_send = rt
                                        .remote_last_pli
                                        .get(&(hdr.sender_id, 7))
                                        .map(|&t| {
                                            now.duration_since(t) >= Duration::from_millis(600)
                                        })
                                        .unwrap_or(true);
                                    if can_send {
                                        rt.remote_last_pli.insert((hdr.sender_id, 7), now);
                                        rt.pli_seq = rt.pli_seq.wrapping_add(1);
                                        let _ = rt.enqueue_sealed_media(8, 0, rt.pli_seq, &[7]);
                                    }
                                }
                            }
                        }
                    } else if hdr.media_kind == 8 {
                        match plain.first().copied() {
                            Some(1) => rt.cam_encode_worker.request_keyframe(),
                            Some(7) => {
                                if let Some(ref scr_enc) = rt.screen_encode_worker {
                                    scr_enc.request_keyframe();
                                }
                                if let Some(ref scr) = rt.screen {
                                    scr.request_refresh();
                                }
                            }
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
                        let _ = rt.session.rate_controller.on_telemetry_with_tx(
                            now,
                            report,
                            rt.last_tx_kbps,
                        );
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
                        let stale_duplicates: Vec<u16> = rt
                            .remote_tags
                            .iter()
                            .filter_map(|(&old_id, &tag)| {
                                if old_id != hdr.sender_id && tag == peer_tag {
                                    Some(old_id)
                                } else {
                                    None
                                }
                            })
                            .collect();
                        for old_id in stale_duplicates {
                            remove_remote_peer(rt, old_id);
                        }
                        rt.remote_tags.insert(hdr.sender_id, peer_tag);

                        if let Ok(Some(old_slot)) = rt.session.sync_epoch(peer_epoch, now) {
                            if is_slot_leader(rt) {
                                let burn = ControlSignal::BurnSlot { slot_id: old_slot };
                                send_through_relay(&rt.socket, &rt.relay_link, &burn);
                            }
                            register_active_slots(rt);
                        }

                        let prev_cam = *rt.remote_cam_on.get(&hdr.sender_id).unwrap_or(&false);
                        let prev_scr = *rt.remote_screen_on.get(&hdr.sender_id).unwrap_or(&false);
                        let prev_muted = *rt.remote_muted.get(&hdr.sender_id).unwrap_or(&false);
                        let prev_name = rt
                            .remote_names
                            .get(&hdr.sender_id)
                            .cloned()
                            .unwrap_or_default();

                        if !peer_cam_on && prev_cam {
                            rt.remote_cam_images.remove(&hdr.sender_id);
                            rt.cam_reassemblers.remove(&hdr.sender_id);
                            rt.cam_decode_worker.remove_peer(hdr.sender_id);
                            rt.ui_dirty = true;
                        }
                        if !peer_screen_on && prev_scr {
                            rt.remote_screen_images.remove(&hdr.sender_id);
                            rt.screen_reassemblers.remove(&hdr.sender_id);
                            rt.screen_decode_worker.remove_peer(hdr.sender_id);
                            rt.opus_screen_decs.remove(&hdr.sender_id);
                            rt.remote_screen_audio_until.remove(&hdr.sender_id);
                            ui.set_screen_zoom(1.0);
                            if rt.pinned_peer == Some(SCREEN_TILE_PEER_ID) {
                                rt.pinned_peer = None;
                            }
                            rt.ui_dirty = true;
                        }
                        if peer_screen_on && !prev_scr {
                            ui.set_screen_zoom(1.0);
                            rt.pinned_peer = None;
                            rt.ui_dirty = true;
                        }
                        if prev_cam != peer_cam_on
                            || prev_scr != peer_screen_on
                            || prev_muted != peer_muted
                            || prev_name != peer_name
                        {
                            rt.ui_dirty = true;
                        }

                        rt.remote_names.insert(hdr.sender_id, peer_name);
                        rt.remote_cam_on.insert(hdr.sender_id, peer_cam_on);
                        rt.remote_screen_on.insert(hdr.sender_id, peer_screen_on);
                        rt.remote_muted.insert(hdr.sender_id, peer_muted);
                    } else if hdr.media_kind == 5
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
            if rt.pending_host_pakes.len() > 16 {
                rt.pending_host_pakes.clear();
            }

            if abort_message.is_none() && rt.pending_guest_pake.is_none() {
                if !decoded_audio_frames.is_empty() {
                    let mut mixed = [0.0f32; VOICE_FRAME_SAMPLES];
                    let norm = (decoded_audio_frames.len() as f32).sqrt().max(1.0);
                    for frame in &decoded_audio_frames {
                        for (dst, &s) in mixed.iter_mut().zip(frame.iter()) {
                            *dst += s / norm;
                        }
                    }
                    for s in &mut mixed {
                        *s = s.clamp(-0.98, 0.98);
                    }
                    rt.opus_enc.feed_render_20ms(&mixed);
                    rt.playout_queue.push_back(mixed);
                    while rt.playout_queue.len() > 12 {
                        rt.playout_queue.pop_front();
                    }
                }

                for (peer_id, _, frame) in rt.cam_decode_worker.drain_decoded() {
                    if *rt.remote_cam_on.get(&peer_id).unwrap_or(&false) {
                        rt.remote_cam_images
                            .insert(peer_id, decoded_to_slint_image(frame));
                        rt.remote_cam_last_frame.insert(peer_id, now);
                        rt.ui_dirty = true;
                    }
                }

                for (peer_id, _, frame) in rt.screen_decode_worker.drain_decoded() {
                    if *rt.remote_screen_on.get(&peer_id).unwrap_or(&false) {
                        rt.remote_screen_images
                            .insert(peer_id, decoded_to_slint_image(frame));
                        rt.remote_screen_last_frame.insert(peer_id, now);
                        rt.ui_dirty = true;
                    }
                }

                if rt.session.second_pin().is_some() {
                    let peers_snapshot = rt.remote_order.clone();
                    for peer_id in peers_snapshot {
                        if *rt.remote_cam_on.get(&peer_id).unwrap_or(&false) {
                            let missing_or_stale = rt
                                .remote_cam_last_frame
                                .get(&peer_id)
                                .map(|&t| now.duration_since(t) > Duration::from_millis(900))
                                .unwrap_or(true);
                            let can_send = rt
                                .remote_last_pli
                                .get(&(peer_id, 1))
                                .map(|&t| now.duration_since(t) >= Duration::from_millis(300))
                                .unwrap_or(true);
                            if missing_or_stale && can_send {
                                rt.remote_last_pli.insert((peer_id, 1), now);
                                rt.pli_seq = rt.pli_seq.wrapping_add(1);
                                let _ = rt.enqueue_sealed_media(8, 0, rt.pli_seq, &[1]);
                            }
                        }
                        if *rt.remote_screen_on.get(&peer_id).unwrap_or(&false) {
                            let missing_or_stale = rt
                                .remote_screen_last_frame
                                .get(&peer_id)
                                .map(|&t| now.duration_since(t) > Duration::from_millis(3_000))
                                .unwrap_or(true);
                            let can_send = rt
                                .remote_last_pli
                                .get(&(peer_id, 7))
                                .map(|&t| now.duration_since(t) >= Duration::from_millis(600))
                                .unwrap_or(true);
                            if missing_or_stale && can_send {
                                rt.remote_last_pli.insert((peer_id, 7), now);
                                rt.pli_seq = rt.pli_seq.wrapping_add(1);
                                let _ = rt.enqueue_sealed_media(8, 0, rt.pli_seq, &[7]);
                            }
                        }
                    }
                }

                for (&peer_id, tracker) in rt.session.speakers.iter_mut() {
                    let silent_for = rt
                        .remote_audio_last_rx
                        .get(&peer_id)
                        .map(|&t| now.duration_since(t))
                        .unwrap_or(Duration::from_secs(1));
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
                    remove_remote_peer(rt, peer_id);
                }

                let is_muted = mic_flag.load(Ordering::Relaxed);
                let mut sharing = scr_flag.load(Ordering::Relaxed);
                let cam_on = cam_flag.load(Ordering::Relaxed);

                let leader_now = is_slot_leader(rt);
                if let Ok(Some(old_slot)) = rt.session.tick(now, leader_now) {
                    let burn = ControlSignal::BurnSlot { slot_id: old_slot };
                    send_through_relay(&rt.socket, &rt.relay_link, &burn);
                    register_active_slots(rt);
                    let (cam_live, scr_live) = local_media_flags(rt, cam_on, sharing);
                    let p = profile_ref.borrow();
                    send_peer_meta_now(rt, cam_live, scr_live, is_muted, &p.device_key, &p.name);
                }

                if now.duration_since(rt.last_governor_tick) >= Duration::from_millis(500) {
                    rt.last_governor_tick = now;
                    let cam_ema = rt.cam_encode_worker.ema_encode_ms();
                    let scr_ema = rt
                        .screen_encode_worker
                        .as_ref()
                        .map(|w| w.ema_encode_ms())
                        .unwrap_or(0.0);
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
                    let loss_bps = rt.session.rate_controller.last_loss_bps();
                    let jitter_ms = rt
                        .session
                        .rate_controller
                        .last_jitter_ms()
                        .max(rt.rx_monitor.jitter_ms());
                    let next_audio_prof = AudioCodecProfile::select(avail_kbps, loss_bps);
                    if next_audio_prof != rt.active_audio_profile {
                        rt.active_audio_profile = next_audio_prof;
                        rt.opus_enc.apply_profile(next_audio_prof);
                        rt.voice_bundler.set_profile(next_audio_prof);
                    }
                    if let Some(ref audio) = rt.audio {
                        audio.set_network_jitter_ms(jitter_ms);
                    }
                    let count = rt.session.participant_count();
                    let next_profile = VideoProfile::select_with_hysteresis(
                        rt.active_profile,
                        count,
                        avail_kbps,
                        cam_ema,
                    );
                    if next_profile != rt.active_profile {
                        rt.active_profile = next_profile;
                        if !sharing && let Some(ref cam) = rt.camera {
                            cam.set_target(
                                next_profile.width,
                                next_profile.height,
                                next_profile.fps,
                            );
                        }
                    }

                    let next_scr = VideoProfile::select_screen(count, avail_kbps, scr_ema);
                    if next_scr != rt.active_screen_profile {
                        rt.active_screen_profile = next_scr;
                        if let Some(ref scr) = rt.screen {
                            scr.set_target(next_scr.width, next_scr.height, next_scr.fps);
                        }
                    }
                }

                let tier = QualityTier::from_available_kbps(
                    rt.session.rate_controller.target_video_kbps(),
                );
                let audio_only = tier.preset().is_none();

                if rt.session.second_pin().is_some() {
                    let telem_interval = if audio_only {
                        Duration::from_secs(1)
                    } else {
                        TELEMETRY_INTERVAL
                    };
                    if now.duration_since(rt.last_telemetry_send) >= telem_interval {
                        let dt_secs = now
                            .duration_since(rt.last_telemetry_send)
                            .as_secs_f64()
                            .max(0.05);
                        rt.last_tx_kbps =
                            ((rt.tx_bytes_window as f64 * 8.0) / (dt_secs * 1000.0)) as u32;
                        rt.tx_bytes_window = 0;
                        rt.rx_bytes_window = 0;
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
                        let (cam_live, scr_live) = local_media_flags(rt, cam_on, sharing);
                        let p = profile_ref.borrow();
                        send_peer_meta_now(
                            rt,
                            cam_live,
                            scr_live,
                            is_muted,
                            &p.device_key,
                            &p.name,
                        );
                    } else if now.duration_since(rt.last_meta_send)
                        >= if audio_only {
                            Duration::from_secs(3)
                        } else {
                            Duration::from_secs(1)
                        }
                    {
                        rt.last_meta_send = now;
                        let (cam_live, scr_live) = local_media_flags(rt, cam_on, sharing);
                        let p = profile_ref.borrow();
                        send_peer_meta_now(
                            rt,
                            cam_live,
                            scr_live,
                            is_muted,
                            &p.device_key,
                            &p.name,
                        );
                    }

                    if now.duration_since(rt.last_org_sync_send)
                        >= if audio_only {
                            Duration::from_secs(8)
                        } else {
                            Duration::from_secs(3)
                        }
                    {
                        rt.last_org_sync_send = now;
                        send_org_rejoin_now(rt);
                    }
                }

                let prev_local_speaking = ui.get_local_speaking();
                if let Some(ref mut audio) = rt.audio {
                    let mut budget = 12;
                    while rt.playout_next <= now && budget > 0 {
                        let frame = rt
                            .playout_queue
                            .pop_front()
                            .unwrap_or([0.0f32; VOICE_FRAME_SAMPLES]);
                        audio.push_playback(&frame);
                        rt.playout_next += Duration::from_millis(20);
                        budget -= 1;
                    }
                    if budget == 0 && rt.playout_next <= now {
                        rt.playout_next = now + Duration::from_millis(20);
                    }
                }
                if let Some(ref mut audio) = rt.audio {
                    while let Some(pcm) = audio.pop_20ms_capture() {
                        if let Ok((encoded, _rms, speaking)) = rt.opus_enc.process_and_encode(&pcm)
                        {
                            let active_voice = !is_muted && speaking;
                            if active_voice {
                                rt.local_speaking_until = now + LOCAL_SPEAK_HOLD;
                                rt.local_last_spoke = now;
                            }
                            if let Some(bundle) =
                                rt.voice_bundler.push_encoded_20ms(encoded, active_voice)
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
                if local_speaking != prev_local_speaking {
                    ui.set_local_speaking(local_speaking);
                    rt.ui_dirty = true;
                }

                if sharing
                    && let (Some(ref mut cap), Some(ref mut enc)) =
                        (rt.screen_audio.as_mut(), rt.screen_audio_enc.as_mut())
                {
                    while let Some(pcm) = cap.pop_20ms() {
                        if frame_rms_f32(&pcm) > 0.004 {
                            let was_live = now < rt.local_screen_audio_until;
                            rt.local_screen_audio_until = now + SCREEN_AUDIO_HOLD;
                            if !was_live {
                                rt.ui_dirty = true;
                            }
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

                if sharing && rt.screen.as_ref().map(|s| s.is_ended()).unwrap_or(false) {
                    let p = profile_ref.borrow();
                    stop_screen_share(rt, &ui, &scr_flag, is_muted, cam_on, &p, now);
                    sharing = false;
                }

                if cam_on {
                    let cam_prof = if sharing {
                        VideoProfile::low_restricted()
                    } else {
                        rt.active_profile
                    };
                    if let Some(frame) = rt.camera.as_ref().and_then(|c| c.take_latest()) {
                        let should_encode = rt.session.second_pin().is_some() && !audio_only;
                        rt.cam_encode_worker.submit(
                            frame,
                            cam_prof,
                            rt.active_thermal,
                            true,
                            should_encode,
                        );
                    }
                    if let Some(preview) = rt.cam_encode_worker.take_local_preview() {
                        rt.local_cam_frame = Some(decoded_to_slint_image(preview));
                        rt.ui_dirty = true;
                    }
                } else if rt.local_cam_frame.is_some() {
                    rt.local_cam_frame = None;
                    rt.ui_dirty = true;
                }

                if sharing {
                    if let Some(ref scr_enc) = rt.screen_encode_worker {
                        if let Some(frame) = rt.screen.as_ref().and_then(|s| s.take_latest()) {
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
                            rt.local_screen_frame = Some(decoded_to_slint_image(preview));
                            rt.ui_dirty = true;
                        }
                    }
                } else if rt.local_screen_frame.is_some() {
                    rt.local_screen_frame = None;
                    rt.ui_dirty = true;
                }

                for encoded in rt.cam_encode_worker.drain_encoded() {
                    if cam_on && !audio_only && rt.session.second_pin().is_some() {
                        for chunk in encoded.chunks {
                            rt.cam_pkt_seq = rt.cam_pkt_seq.wrapping_add(1);
                            let _ =
                                rt.enqueue_sealed_media(1, encoded.tier, rt.cam_pkt_seq, &chunk);
                        }
                    }
                }

                if let Some(ref scr_enc) = rt.screen_encode_worker {
                    for encoded in scr_enc.drain_encoded() {
                        if sharing && !audio_only && rt.session.second_pin().is_some() {
                            for chunk in encoded.chunks {
                                rt.screen_pkt_seq = rt.screen_pkt_seq.wrapping_add(1);
                                let _ = rt.enqueue_sealed_media(
                                    7,
                                    encoded.tier,
                                    rt.screen_pkt_seq,
                                    &chunk,
                                );
                            }
                        }
                    }
                }

                while let Some(pkt) = rt.session.tx_queue.pop_next() {
                    send_media_packet(rt, &pkt, now);
                }

                if rt.session.live_key().is_some() {
                    rt.session
                        .sync_participant_count((1 + rt.remote_order.len()).max(2));
                }

                if let Some(mp) = rt.session.second_pin()
                    && ui.get_mutual_pin().as_str() != mp
                {
                    ui.set_mutual_pin(mp.into());
                }

                if rt.group_sas_dirty || ui.get_security_code_line_1().is_empty() {
                    publish_group_sas(rt, &ui);
                    if rt.group_sas_dirty {
                        ui.set_e2ee_verified(false);
                    }
                    rt.group_sas_dirty = false;
                }

                if rt.ui_dirty || now.duration_since(rt.last_ui_sync) >= Duration::from_millis(120)
                {
                    rt.ui_dirty = false;
                    rt.last_ui_sync = now;
                    let local_name = profile_ref.borrow().name.clone();
                    sync_layout_models(
                        rt,
                        &ui,
                        &grid_ref,
                        &deck_ref,
                        &local_name,
                        local_speaking,
                        is_muted,
                        cam_on,
                        sharing,
                        now,
                    );
                }
            }
        }

        if let Some(msg) = abort_message {
            scr_flag.store(false, Ordering::Relaxed);
            cam_flag.store(false, Ordering::Relaxed);
            *runtime_ref.borrow_mut() = None;
            reset_ui_to_lobby(&ui, &grid_ref, &deck_ref, &msg, true);
            cleanup::cleanup_after_meeting(&profile_path);
            cleanup::cleanup_temp_files();
        }
    });

    ui.run()
}

fn try_organizer_rejoin_fallback(rt: &mut ActiveRuntime, now: Instant) -> bool {
    let Some((org_slot, org_secret)) = rt.pending_org_fallback.take() else {
        return false;
    };
    let public_context = bind_public_context(
        PROTOCOL_VERSION,
        &org_slot,
        rt.session.local_sender_id,
        HUSH_BROADCAST,
    );
    let mut rng = OsEntropy;
    let Ok((initiator, msg1)) = cpace_oquake_offer(&org_secret, &public_context, &[], &mut rng)
    else {
        return false;
    };
    let join_msg = ControlSignal::PakeInit {
        slot_id: org_slot,
        room_id: 0,
        sender_id: rt.session.local_sender_id,
        target_sender_id: HUSH_BROADCAST,
        payload: msg1,
    }
    .encode();
    send_join_everywhere(&rt.socket, &rt.relay_link, &join_msg);
    rt.pending_guest_pake = Some(PendingGuestPake {
        initiator: Some(initiator),
        pake_key: None,
        prs: Zeroizing::new(org_secret.to_vec()),
        slot_id: org_slot,
        room_id: 0,
        host_sender_id: HUSH_BROADCAST,
    });
    rt.joiner_awaiting_host_confirm = false;
    rt.pending_join_raw = Some(join_msg);
    rt.used_org_rejoin = Some((org_slot, org_secret));
    rt.join_started_at = Some(now);
    rt.relay_expired_at = None;
    rt.join_retried = false;
    true
}

fn remove_remote_peer(rt: &mut ActiveRuntime, peer_id: u16) {
    rt.remote_order.retain(|&id| id != peer_id);
    rt.direct_peers.remove(&peer_id);
    rt.remote_cam_images.remove(&peer_id);
    rt.remote_screen_images.remove(&peer_id);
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
    rt.opus_decs.remove(&peer_id);
    rt.voice_unpackers.remove(&peer_id);
    rt.rx_monitor.remove_peer(peer_id);
    rt.opus_screen_decs.remove(&peer_id);
    rt.cam_decode_worker.remove_peer(peer_id);
    rt.screen_decode_worker.remove_peer(peer_id);
    rt.remote_last_seen.remove(&peer_id);
    rt.remote_audio_last_rx.remove(&peer_id);
    rt.remote_speaking_until.remove(&peer_id);
    rt.remote_screen_audio_until.remove(&peer_id);
    rt.remote_last_spoke.remove(&peer_id);
    if rt.sticky_speaker == Some(peer_id) {
        rt.sticky_speaker = None;
    }
    if rt.pinned_peer == Some(peer_id as i32) {
        rt.pinned_peer = None;
    }
    let group_removal = if rt.is_group_host
        && rt
            .v3
            .member_sender_ids()
            .is_ok_and(|members| members.contains(&peer_id))
    {
        rt.v3.remove_sender(peer_id).ok()
    } else {
        None
    };
    if let Some(commit) = group_removal {
        let slot_id = rt
            .session
            .second_slot_id()
            .or_else(|| rt.session.initial_slot_id())
            .unwrap_or([0; 8]);
        spread_group_commit(rt, slot_id, commit, Some(peer_id));
        adopt_group_code_key(rt, false, Instant::now());
        rt.group_sas_dirty = true;
    }
    rt.session.on_participant_left(peer_id);
    rt.session.sync_participant_count(1 + rt.remote_order.len());
    rt.ui_dirty = true;
    register_active_slots(rt);
}

#[allow(clippy::too_many_arguments)]
fn handle_incoming_control(
    rt: &mut ActiveRuntime,
    sig: ControlSignal,
    src: SocketAddr,
    now: Instant,
    ui: &AppWindow,
    mic_flag: &Arc<AtomicBool>,
    cam_flag: &Arc<AtomicBool>,
    local_cam_on: bool,
    local_screen_on: bool,
    device_key: &[u8; 32],
    local_name: &str,
) -> Option<String> {
    let local_muted = mic_flag.load(Ordering::Relaxed);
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
                || rt.pending_guest_pake.is_some()
                || !rt.session.accepts_code_attempt(&slot_id)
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

            let prs = if rt.session.initial_slot_id() == Some(slot_id) {
                rt.session
                    .initial_pin()
                    .map(|pin| Zeroizing::new(pin.as_bytes().to_vec()))
            } else if rt.session.second_slot_id() == Some(slot_id) {
                rt.session
                    .second_pin()
                    .map(|pin| Zeroizing::new(pin.as_bytes().to_vec()))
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
                return Some("Meeting ended".to_string());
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
                return Some("Meeting ended".to_string());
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
            send_control(&rt.socket, &rt.relay_link, &finish, src);
            let package = ControlSignal::KeyPackage {
                slot_id,
                room_id,
                sender_id: rt.session.local_sender_id,
                target_sender_id: sender_id,
                payload: sealed_package,
            };
            send_control(&rt.socket, &rt.relay_link, &package, src);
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
            match cpace_oquake_confirm(&DST_CPACEOQUAKE_P384_1024, &responder, &payload, &mut rng) {
                Ok((key, _)) => {
                    pending.pake_key = Some(SessionKey::from_bytes(*key.as_bytes()));
                }
                Err(_) => {
                    pending.responder = Some(responder);
                    return None;
                }
            }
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
            let pending = rt.pending_guest_pake.take()?;
            if pending.slot_id != slot_id
                || pending.host_sender_id != sender_id
                || pending.room_id != room_id
            {
                return Some("Meeting ended".to_string());
            }
            let Some(pake_key) = pending.pake_key.clone() else {
                return Some("Meeting ended".to_string());
            };
            let Ok(welcome) = open_welcome(&pake_key, &slot_id, sender_id, &payload) else {
                return Some("Meeting ended".to_string());
            };
            if rt.v3.join_group(&welcome).is_err() {
                return Some("Meeting ended".to_string());
            }
            rt.v3.clear_pake_key();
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
            rt.join_started_at = None;
            rt.relay_expired_at = None;
            rt.joiner_awaiting_host_confirm = false;
            rt.pending_join_raw = None;
            rt.pending_org_fallback = None;
            if src == rt.configured_relay {
                rt.relay_addr = src;
                rt.has_relay_peers = true;
            }
            if rt.lan_socket.is_none() {
                rt.lan_socket = bind_lan_discovery_udp().ok();
            }
            if let Some((org_slot, org_secret)) = rt.used_org_rejoin.take() {
                rt.session.set_organizer_rejoin(org_slot, org_secret);
            }
            rt.audio = Some(LockFreeAudioEngine::start(Arc::clone(mic_flag)));
            cam_flag.store(false, Ordering::Relaxed);
            rt.camera = None;
            rt.local_cam_frame = None;
            rt.local_screen_frame = None;
            rt.remote_last_seen.insert(sender_id, now);
            align_group_roster(rt);
            publish_group_sas(rt, ui);
            maybe_force_keyframe(rt, now);
            register_active_slots(rt);
            send_peer_meta_now(rt, false, false, local_muted, device_key, local_name);
            send_org_rejoin_now(rt);
            rt.ui_dirty = true;

            ui.set_mic_muted(false);
            ui.set_camera_enabled(false);
            ui.set_screen_sharing(false);
            ui.set_screen_zoom(1.0);
            ui.set_share_picker_open(false);
            ui.set_security_modal_open(false);
            ui.set_e2ee_verified(false);
            ui.set_code_copied(false);
            ui.set_join_pin_input("".into());
            sync_pin_boxes(ui, "");
            ui.set_initial_pin("".into());
            ui.set_status_banner("".into());
            ui.set_status_is_error(false);
            if let Some(mp) = rt.session.second_pin() {
                ui.set_mutual_pin(mp.into());
            }
            ui.set_screen_mode(1);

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
            if room_id != rt.session.room_id
                || sender_id == rt.session.local_sender_id
                || rt.session.live_key().is_none()
            {
                return None;
            }
            let Ok(still_member) = rt.v3.process_commit(&payload) else {
                return None;
            };
            if !still_member {
                return Some("You were removed from the meeting".to_string());
            }
            let Ok(members) = rt.v3.member_sender_ids() else {
                return None;
            };
            if !members.contains(&sender_id) {
                return None;
            }
            adopt_group_code_key(rt, false, now);
            align_group_roster(rt);
            publish_group_sas(rt, ui);
            ui.set_e2ee_verified(false);
            rt.ui_dirty = true;
        }
        ControlSignal::PunchProbe { room_id, sender_id } => {
            if sender_id == rt.session.local_sender_id
                || room_id != rt.session.room_id
                || rt.session.live_key().is_none()
            {
                return None;
            }
            insert_remote_peer_sorted(rt, sender_id);
            rt.remote_last_seen.insert(sender_id, now);
            rt.cam_encode_worker.request_keyframe();
            if let Some(ref scr_enc) = rt.screen_encode_worker {
                scr_enc.request_keyframe();
            }
            if let Some(ref scr) = rt.screen {
                scr.request_refresh();
            }
            rt.last_keyframe_force = now;
            rt.session.on_direct_punch_confirmed();
            send_peer_meta_now(
                rt,
                local_cam_on,
                local_screen_on,
                local_muted,
                device_key,
                local_name,
            );
            rt.meta_burst_remaining = 3;
            rt.last_meta_burst = now;
            send_org_rejoin_now(rt);
            let ack = ControlSignal::PunchAck {
                room_id: rt.session.room_id,
                sender_id: rt.session.local_sender_id,
            };
            send_control(&rt.socket, &rt.relay_link, &ack, src);
        }
        ControlSignal::PunchAck { room_id, sender_id } => {
            if sender_id == rt.session.local_sender_id
                || room_id != rt.session.room_id
                || rt.session.live_key().is_none()
            {
                return None;
            }
            insert_remote_peer_sorted(rt, sender_id);
            rt.remote_last_seen.insert(sender_id, now);
            rt.cam_encode_worker.request_keyframe();
            if let Some(ref scr_enc) = rt.screen_encode_worker {
                scr_enc.request_keyframe();
            }
            if let Some(ref scr) = rt.screen {
                scr.request_refresh();
            }
            rt.last_keyframe_force = now;
            rt.session.on_direct_punch_confirmed();
            send_peer_meta_now(
                rt,
                local_cam_on,
                local_screen_on,
                local_muted,
                device_key,
                local_name,
            );
            rt.meta_burst_remaining = 3;
            rt.last_meta_burst = now;
            send_org_rejoin_now(rt);
        }
        ControlSignal::SlotExpired { slot_id } => {
            if let Some(pending) = rt.pending_guest_pake.as_ref()
                && slot_id == pending.slot_id
                && !rt.joiner_awaiting_host_confirm
                && rt.relay_expired_at.is_none()
            {
                rt.relay_expired_at = Some(now);
            }
        }
        ControlSignal::SlotLocked { .. } => {
            if rt.pending_guest_pake.is_some() {
                return Some("Meeting ended".to_string());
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
                && is_slot_leader(rt)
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
            slot_id, version, ..
        } => {
            if version != PROTOCOL_VERSION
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

    const SLOT: [u8; 8] = [0x44; 8];
    const PRS: &[u8] = b"123456";

    fn context_for(guest_id: u16) -> Vec<u8> {
        bind_public_context(PROTOCOL_VERSION, &SLOT, guest_id, HUSH_BROADCAST)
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

    fn scratch_profile() -> PathBuf {
        let mut key = [0u8; 8];
        getrandom::fill(&mut key).expect("os csprng failure");
        let mut text = String::with_capacity(16);
        for byte in key {
            text.push_str(&format!("{byte:02x}"));
        }
        std::env::temp_dir().join(format!("hush-profile-{text}.txt"))
    }

    #[test]
    fn the_device_identity_survives_a_restart() {
        let path = scratch_profile();
        let first = load_profile(&path);
        save_profile(&path, &first).expect("save");
        let second = load_profile(&path);
        assert_eq!(first.device_key, second.device_key);
        assert_ne!(first.device_key, [0u8; 32]);
        let _ = fs::remove_file(&path);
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
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn a_malformed_identity_is_replaced_rather_than_kept() {
        let path = scratch_profile();
        fs::write(&path, "name=someone\ndevice=not-hex\nlicense=2026-12-14\n").expect("write");
        let profile = load_profile(&path);
        assert_ne!(profile.device_key, [0u8; 32]);
        assert!(profile.license_accepted);
        let _ = fs::remove_file(&path);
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
    }

    #[test]
    fn a_mistyped_relay_address_is_reported_instead_of_ignored() {
        assert!(resolve_relay_addr().is_ok());
        unsafe { std::env::set_var("HUSH_RELAY_ADDR", "not-an-address") };
        let outcome = resolve_relay_addr();
        unsafe { std::env::remove_var("HUSH_RELAY_ADDR") };
        assert!(outcome.is_err());
    }
}
