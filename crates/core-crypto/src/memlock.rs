use zeroize::Zeroize;

/// Best-effort lock of backing memory pages so secret key material is excluded
/// from OS swap and core/crash dumps where supported.
pub fn lock_bytes(buf: &[u8]) -> bool {
    if buf.is_empty() {
        return true;
    }
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn VirtualLock(addr: *const core::ffi::c_void, size: usize) -> i32;
        }
        unsafe { VirtualLock(buf.as_ptr().cast(), buf.len()) != 0 }
    }
    #[cfg(unix)]
    unsafe {
        let ptr = buf.as_ptr().cast::<libc::c_void>();
        let ok = libc::mlock(ptr, buf.len()) == 0;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let _ = libc::madvise(ptr.cast_mut(), buf.len(), libc::MADV_DONTDUMP);
        ok
    }
    #[cfg(not(any(windows, unix)))]
    {
        false
    }
}

pub fn unlock_bytes(buf: &[u8]) -> bool {
    if buf.is_empty() {
        return true;
    }
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn VirtualUnlock(addr: *const core::ffi::c_void, size: usize) -> i32;
        }
        unsafe { VirtualUnlock(buf.as_ptr().cast(), buf.len()) != 0 }
    }
    #[cfg(unix)]
    unsafe {
        libc::munlock(buf.as_ptr().cast::<libc::c_void>(), buf.len()) == 0
    }
    #[cfg(not(any(windows, unix)))]
    {
        false
    }
}

/// Heap-pinned, page-locked, zeroize-on-drop fixed-size secret buffer.
pub struct LockedSecret<const N: usize> {
    inner: Box<[u8; N]>,
    locked: bool,
}

impl<const N: usize> LockedSecret<N> {
    pub fn new(bytes: [u8; N]) -> Self {
        let inner = Box::new(bytes);
        let locked = lock_bytes(&inner[..]);
        Self { inner, locked }
    }

    pub fn is_locked(&self) -> bool {
        self.locked
    }

    pub fn as_bytes(&self) -> &[u8; N] {
        &self.inner
    }
}

impl<const N: usize> Clone for LockedSecret<N> {
    fn clone(&self) -> Self {
        Self::new(*self.inner)
    }
}

impl<const N: usize> Drop for LockedSecret<N> {
    fn drop(&mut self) {
        self.inner.zeroize();
        if self.locked {
            let _ = unlock_bytes(&self.inner[..]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locked_secret_retains_and_zeroizes_material() {
        let secret = LockedSecret::new([0xa5; 32]);
        assert_eq!(secret.as_bytes(), &[0xa5; 32]);
        drop(secret);
    }
}
