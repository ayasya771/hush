use std::sync::OnceLock;

type Protector = fn(&slint::Window) -> bool;
static PROTECTOR: OnceLock<Protector> = OnceLock::new();

pub fn set_protector(protector: Protector) {
    let _ = PROTECTOR.set(protector);
}

pub fn enable_protection(window: &slint::Window) -> bool {
    PROTECTOR.get().is_some_and(|f| f(window))
}

#[cfg(target_os = "windows")]
fn windows_protection(window: &slint::Window) -> bool {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    let window_handle = window.window_handle();
    let Ok(handle) = window_handle.window_handle() else {
        return false;
    };
    let RawWindowHandle::Win32(win32) = handle.as_raw() else {
        return false;
    };
    #[link(name = "user32")]
    unsafe extern "system" {
        fn SetWindowDisplayAffinity(hwnd: *mut core::ffi::c_void, affinity: u32) -> i32;
    }
    unsafe { SetWindowDisplayAffinity(win32.hwnd.get() as *mut core::ffi::c_void, 0x11) != 0 }
}

#[cfg(target_os = "macos")]
fn macos_protection(window: &slint::Window) -> bool {
    use core::ffi::c_void;
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};

    let window_handle = window.window_handle();
    let Ok(handle) = window_handle.window_handle() else {
        return false;
    };
    let RawWindowHandle::AppKit(appkit) = handle.as_raw() else {
        return false;
    };

    #[link(name = "objc")]
    unsafe extern "C" {
        fn sel_registerName(name: *const core::ffi::c_char) -> *const c_void;
        fn objc_msgSend();
    }

    unsafe {
        let ns_view = appkit.ns_view.as_ptr();
        let sel_window = sel_registerName(c"window".as_ptr());
        let get_win: unsafe extern "C" fn(*mut c_void, *const c_void) -> *mut c_void =
            core::mem::transmute(objc_msgSend as *const ());
        let ns_window = get_win(ns_view, sel_window);
        if ns_window.is_null() {
            return false;
        }
        let sel_sharing = sel_registerName(c"setSharingType:".as_ptr());
        let set_sharing: unsafe extern "C" fn(*mut c_void, *const c_void, usize) =
            core::mem::transmute(objc_msgSend as *const ());
        // NSWindowSharingNone = 0 (blocks ScreenCaptureKit, CGWindowList, screenshots).
        set_sharing(ns_window, sel_sharing, 0);
        true
    }
}

#[cfg(target_os = "macos")]
fn scan_macos_capture_procs() -> bool {
    use core::ffi::c_void;
    const PROC_ALL_PIDS: u32 = 1;
    // proc_name truncates to MAXCOMLEN - 1 (15 bytes), so match prefixes cleanly.
    const WATCHED: &[&str] = &[
        "screencaptureui",
        "screencapture",
        "obs",
        "quicktime playe",
        "loom",
    ];
    unsafe extern "C" {
        fn proc_listpids(type_: u32, typeinfo: u32, buffer: *mut c_void, buffersize: i32) -> i32;
        fn proc_name(pid: i32, buffer: *mut c_void, buffersize: u32) -> i32;
    }
    unsafe {
        let needed = proc_listpids(PROC_ALL_PIDS, 0, core::ptr::null_mut(), 0);
        if needed <= 0 {
            return false;
        }
        let count = (needed as usize / core::mem::size_of::<i32>()).min(4096);
        let mut pids = vec![0i32; count];
        let written = proc_listpids(
            PROC_ALL_PIDS,
            0,
            pids.as_mut_ptr().cast(),
            (count * core::mem::size_of::<i32>()) as i32,
        );
        if written <= 0 {
            return false;
        }
        let actual = (written as usize / core::mem::size_of::<i32>()).min(count);
        let mut name_buf = [0u8; 64];
        for &pid in &pids[..actual] {
            if pid <= 0 {
                continue;
            }
            let len = proc_name(pid, name_buf.as_mut_ptr().cast(), name_buf.len() as u32);
            if len > 0 {
                let s = String::from_utf8_lossy(&name_buf[..(len as usize).min(name_buf.len())])
                    .to_ascii_lowercase();
                if WATCHED.iter().any(|w| s == *w || s.starts_with(w)) {
                    return true;
                }
            }
        }
        false
    }
}

#[cfg(target_os = "macos")]
pub fn capture_detected_macos() -> bool {
    use std::sync::atomic::{AtomicBool, Ordering};
    static DETECTED: AtomicBool = AtomicBool::new(false);
    static WATCHER: OnceLock<()> = OnceLock::new();
    WATCHER.get_or_init(|| {
        let _ = std::thread::Builder::new()
            .name("hush-capture-watch".into())
            .spawn(|| loop {
                DETECTED.store(scan_macos_capture_procs(), Ordering::Relaxed);
                std::thread::sleep(std::time::Duration::from_millis(900));
            });
    });
    DETECTED.load(Ordering::Relaxed)
}

#[cfg(target_os = "android")]
pub fn install_protector() {}

#[cfg(target_os = "windows")]
pub fn install_protector() {
    set_protector(windows_protection);
}

#[cfg(target_os = "macos")]
pub fn install_protector() {
    set_protector(macos_protection);
}

#[cfg(not(any(target_os = "android", target_os = "windows", target_os = "macos")))]
pub fn install_protector() {}