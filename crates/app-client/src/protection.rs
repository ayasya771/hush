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

#[cfg(all(target_os = "linux", not(target_os = "android")))]
fn linux_protection(_window: &slint::Window) -> bool {
    use std::process::Command;
    Command::new("sh")
        .args(["-c", "xset s off; xset -dpms; xset s noblank"])
        .status()
        .is_ok_and(|s| s.success())
}

#[cfg(target_os = "android")]
pub fn install_protector() {}

#[cfg(target_os = "windows")]
pub fn install_protector() {
    set_protector(windows_protection);
}

#[cfg(all(target_os = "linux", not(target_os = "android")))]
pub fn install_protector() {
    set_protector(linux_protection);
}

#[cfg(not(any(target_os = "android", target_os = "windows", target_os = "linux")))]
pub fn install_protector() {}
