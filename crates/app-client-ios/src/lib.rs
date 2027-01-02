use core::ffi::{CStr, c_char};
use core_net::PROTOCOL_VERSION;
use core_net::qr::QrMatrix;
use core_net::relay_uri::{PrivacyMode, parse_relay_uri};
use std::sync::atomic::{AtomicBool, Ordering};

static IOS_SCREEN_CAPTURED: AtomicBool = AtomicBool::new(false);

/// Returns the wire protocol version compiled into the iOS core library.
#[unsafe(no_mangle)]
pub extern "C" fn hush_ios_protocol_version() -> u8 {
    PROTOCOL_VERSION
}

/// Records the latest `UIScreen.isCaptured` state from Swift.
#[unsafe(no_mangle)]
pub extern "C" fn hush_ios_set_capture_state(captured: bool) {
    IOS_SCREEN_CAPTURED.store(captured, Ordering::SeqCst);
}

/// Returns whether iOS screen capture/mirroring is currently active.
#[unsafe(no_mangle)]
pub extern "C" fn hush_ios_is_captured() -> bool {
    IOS_SCREEN_CAPTURED.load(Ordering::Acquire)
}

/// Validates a UTF-8 `hush://relay?...` URI and optionally writes `out_zero_trace` / `out_cbr`.
///
/// # Safety
/// `uri_ptr` must be a valid NUL-terminated C string or NULL. Output pointers may be NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hush_ios_validate_relay_uri(
    uri_ptr: *const c_char,
    out_zero_trace: *mut bool,
    out_cbr: *mut bool,
) -> i32 {
    if uri_ptr.is_null() {
        return -1;
    }
    let Ok(raw) = (unsafe { CStr::from_ptr(uri_ptr) }).to_str() else {
        return -1;
    };
    let Ok(cfg) = parse_relay_uri(raw) else {
        return -1;
    };
    if !out_zero_trace.is_null() {
        unsafe { *out_zero_trace = cfg.privacy == PrivacyMode::ZeroTraceRelay };
    }
    if !out_cbr.is_null() {
        unsafe { *out_cbr = cfg.cbr_shaping };
    }
    0
}

/// Encodes a NUL-terminated payload into an RGBA QR bitmap, returning written byte count or -1.
///
/// # Safety
/// `text_ptr` must be a valid NUL-terminated string and `out_buf` must point to `out_cap` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hush_ios_qr_rgba(
    text_ptr: *const c_char,
    target_px: u32,
    out_buf: *mut u8,
    out_cap: usize,
    out_side: *mut u32,
) -> i32 {
    if text_ptr.is_null() || out_buf.is_null() || out_side.is_null() || target_px == 0 {
        return -1;
    }
    let bytes = unsafe { CStr::from_ptr(text_ptr) }.to_bytes();
    let Some(qr) = QrMatrix::encode(bytes) else {
        return -1;
    };
    let (side, rgba) = qr.render_rgba(target_px as usize);
    if rgba.len() > out_cap || i32::try_from(rgba.len()).is_err() {
        return -1;
    }
    unsafe {
        *out_side = side;
        core::ptr::copy_nonoverlapping(rgba.as_ptr(), out_buf, rgba.len());
    }
    rgba.len() as i32
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_net::RelayProfileConfig;
    use std::ffi::CString;

    #[test]
    fn ios_bridge_validates_relay_uri_and_generates_qr() {
        let mut cfg =
            RelayProfileConfig::new("203.0.113.9:3478".parse().unwrap(), Some([0x5a; 32]));
        cfg.privacy = PrivacyMode::ZeroTraceRelay;
        cfg.cbr_shaping = true;
        let c_uri = CString::new(cfg.to_uri()).unwrap();

        let (mut zt, mut cbr) = (false, false);
        assert_eq!(
            unsafe { hush_ios_validate_relay_uri(c_uri.as_ptr(), &mut zt, &mut cbr) },
            0
        );
        assert!(zt && cbr);

        let bad = CString::new("https://example.com").unwrap();
        assert_eq!(
            unsafe { hush_ios_validate_relay_uri(bad.as_ptr(), &mut zt, &mut cbr) },
            -1
        );

        let mut buf = vec![0u8; 256 * 256 * 4];
        let mut side = 0u32;
        let written = unsafe {
            hush_ios_qr_rgba(c_uri.as_ptr(), 160, buf.as_mut_ptr(), buf.len(), &mut side)
        };
        assert!(written > 0);
        assert!(side >= 160);
    }
}
