use zeroize::Zeroizing;

pub fn seal_secret_hex(label: &str, plaintext: &[u8]) -> Option<String> {
    let sealed = Zeroizing::new(seal_secret(label, plaintext)?);
    Some(encode_hex(&sealed))
}

pub fn open_secret_hex(label: &str, hex: &str) -> Option<Zeroizing<Vec<u8>>> {
    let raw = Zeroizing::new(decode_hex(hex.trim())?);
    let plain = open_secret(label, &raw)?;
    Some(Zeroizing::new(plain))
}

fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn decode_hex(value: &str) -> Option<Vec<u8>> {
    let bytes = value.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let h = core_crypto::hex_nibble(pair[0])?;
        let l = core_crypto::hex_nibble(pair[1])?;
        out.push((h << 4) | l);
    }
    Some(out)
}

#[cfg(target_os = "windows")]
mod imp {
    use zeroize::Zeroize;

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;

    #[repr(C)]
    struct CryptBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    #[link(name = "crypt32")]
    unsafe extern "system" {
        fn CryptProtectData(
            data_in: *const CryptBlob,
            data_descr: *const u16,
            optional_entropy: *const CryptBlob,
            reserved: *mut core::ffi::c_void,
            prompt_struct: *mut core::ffi::c_void,
            flags: u32,
            data_out: *mut CryptBlob,
        ) -> i32;
        fn CryptUnprotectData(
            data_in: *const CryptBlob,
            data_descr_out: *mut *mut u16,
            optional_entropy: *const CryptBlob,
            reserved: *mut core::ffi::c_void,
            prompt_struct: *mut core::ffi::c_void,
            flags: u32,
            data_out: *mut CryptBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LocalFree(mem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
    }

    fn entropy_bytes(label: &str) -> Vec<u8> {
        format!("org.hush.client:{label}").into_bytes()
    }

    pub fn seal_secret(label: &str, plaintext: &[u8]) -> Option<Vec<u8>> {
        let mut ent = entropy_bytes(label);
        let in_len = u32::try_from(plaintext.len()).ok()?;
        let ent_len = u32::try_from(ent.len()).ok()?;
        let in_blob = CryptBlob {
            cb_data: in_len,
            pb_data: plaintext.as_ptr() as *mut u8,
        };
        let ent_blob = CryptBlob {
            cb_data: ent_len,
            pb_data: ent.as_mut_ptr(),
        };
        let mut out_blob = CryptBlob {
            cb_data: 0,
            pb_data: core::ptr::null_mut(),
        };
        let ok = unsafe {
            CryptProtectData(
                &in_blob,
                core::ptr::null(),
                &ent_blob,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        ent.zeroize();
        if ok == 0 || out_blob.pb_data.is_null() {
            return None;
        }
        let slice =
            unsafe { core::slice::from_raw_parts_mut(out_blob.pb_data, out_blob.cb_data as usize) };
        let out = slice.to_vec();
        slice.zeroize();
        unsafe {
            LocalFree(out_blob.pb_data as *mut core::ffi::c_void);
        }
        Some(out)
    }

    pub fn open_secret(label: &str, blob: &[u8]) -> Option<Vec<u8>> {
        let mut ent = entropy_bytes(label);
        let in_len = u32::try_from(blob.len()).ok()?;
        let ent_len = u32::try_from(ent.len()).ok()?;
        let in_blob = CryptBlob {
            cb_data: in_len,
            pb_data: blob.as_ptr() as *mut u8,
        };
        let ent_blob = CryptBlob {
            cb_data: ent_len,
            pb_data: ent.as_mut_ptr(),
        };
        let mut out_blob = CryptBlob {
            cb_data: 0,
            pb_data: core::ptr::null_mut(),
        };
        let ok = unsafe {
            CryptUnprotectData(
                &in_blob,
                core::ptr::null_mut(),
                &ent_blob,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        ent.zeroize();
        if ok == 0 || out_blob.pb_data.is_null() {
            return None;
        }
        let slice =
            unsafe { core::slice::from_raw_parts_mut(out_blob.pb_data, out_blob.cb_data as usize) };
        let out = slice.to_vec();
        slice.zeroize();
        unsafe {
            LocalFree(out_blob.pb_data as *mut core::ffi::c_void);
        }
        Some(out)
    }
}

#[cfg(target_os = "android")]
mod imp {
    use std::sync::OnceLock;

    type KeyFn = fn(&str, &[u8]) -> Option<Vec<u8>>;
    static ANDROID_KEYSTORE: OnceLock<(KeyFn, KeyFn)> = OnceLock::new();

    pub fn set_hooks(seal: KeyFn, open: KeyFn) {
        let _ = ANDROID_KEYSTORE.set((seal, open));
    }

    pub fn seal_secret(label: &str, plaintext: &[u8]) -> Option<Vec<u8>> {
        ANDROID_KEYSTORE
            .get()
            .and_then(|(seal, _)| seal(label, plaintext))
    }

    pub fn open_secret(label: &str, blob: &[u8]) -> Option<Vec<u8>> {
        ANDROID_KEYSTORE
            .get()
            .and_then(|(_, open)| open(label, blob))
    }
}

#[cfg(all(unix, not(target_os = "android")))]
mod imp {
    use core_net::relay_link::{relay_open, relay_seal};
    use std::io::Write;
    use std::process::{Command, Stdio};
    use std::sync::OnceLock;
    use zeroize::Zeroizing;

    static MASTER_KEY: OnceLock<Zeroizing<[u8; 32]>> = OnceLock::new();

    fn master_key() -> &'static [u8; 32] {
        MASTER_KEY.get_or_init(|| {
            if let Some(existing) = load_os_master() {
                let _ = core_crypto::memlock::lock_bytes(&*existing);
                return existing;
            }
            let mut key = Zeroizing::new([0u8; 32]);
            let _ = getrandom::fill(&mut *key);
            let _ = core_crypto::memlock::lock_bytes(&*key);
            store_os_master(&key);
            key
        })
    }

    #[cfg(target_os = "macos")]
    fn load_os_master() -> Option<Zeroizing<[u8; 32]>> {
        let mut out = Command::new("/usr/bin/security")
            .args([
                "find-generic-password",
                "-a",
                "hush-master",
                "-s",
                "org.hush.client",
                "-w",
            ])
            .output()
            .ok()?;
        if !out.status.success() {
            zeroize::Zeroize::zeroize(&mut out.stdout);
            return None;
        }
        let s = String::from_utf8(std::mem::take(&mut out.stdout)).ok()?;
        let raw = Zeroizing::new(super::decode_hex(s.trim())?);
        <[u8; 32]>::try_from(raw.as_slice())
            .ok()
            .map(Zeroizing::new)
    }

    #[cfg(target_os = "macos")]
    fn store_os_master(key: &[u8; 32]) {
        let Ok(mut child) = Command::new("/usr/bin/security")
            .arg("-i")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            return;
        };
        let cmd = Zeroizing::new(format!(
            "add-generic-password -U -a hush-master -s org.hush.client -w {}\n",
            super::encode_hex(key)
        ));
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(cmd.as_bytes());
        }
        let _ = child.wait();
    }

    #[cfg(not(target_os = "macos"))]
    fn load_os_master() -> Option<Zeroizing<[u8; 32]>> {
        let mut out = Command::new("secret-tool")
            .args([
                "lookup",
                "service",
                "org.hush.client",
                "account",
                "hush-master",
            ])
            .output()
            .ok()?;
        if !out.status.success() {
            zeroize::Zeroize::zeroize(&mut out.stdout);
            return None;
        }
        let s = String::from_utf8(std::mem::take(&mut out.stdout)).ok()?;
        let raw = Zeroizing::new(super::decode_hex(s.trim())?);
        <[u8; 32]>::try_from(raw.as_slice())
            .ok()
            .map(Zeroizing::new)
    }

    #[cfg(not(target_os = "macos"))]
    fn store_os_master(key: &[u8; 32]) {
        let Ok(mut child) = Command::new("secret-tool")
            .args([
                "store",
                "--label=hush profile master key",
                "service",
                "org.hush.client",
                "account",
                "hush-master",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            return;
        };
        let hex = Zeroizing::new(super::encode_hex(key));
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(hex.as_bytes());
        }
        let _ = child.wait();
    }

    pub fn seal_secret(label: &str, plaintext: &[u8]) -> Option<Vec<u8>> {
        let l = u8::try_from(label.len()).ok()?;
        let mut framed = Zeroizing::new(Vec::with_capacity(1 + label.len() + plaintext.len()));
        framed.push(l);
        framed.extend_from_slice(label.as_bytes());
        framed.extend_from_slice(plaintext);
        Some(relay_seal(master_key(), &framed))
    }

    pub fn open_secret(label: &str, blob: &[u8]) -> Option<Vec<u8>> {
        let opened = Zeroizing::new(relay_open(master_key(), blob)?);
        let (&l, rest) = opened.split_first()?;
        let len = usize::from(l);
        if rest.len() < len || rest[..len] != *label.as_bytes() {
            return None;
        }
        Some(rest[len..].to_vec())
    }
}

pub fn seal_secret(label: &str, plaintext: &[u8]) -> Option<Vec<u8>> {
    imp::seal_secret(label, plaintext)
}

pub fn open_secret(label: &str, blob: &[u8]) -> Option<Vec<u8>> {
    imp::open_secret(label, blob)
}

#[cfg(target_os = "android")]
pub fn set_android_keystore(
    seal: fn(&str, &[u8]) -> Option<Vec<u8>>,
    open: fn(&str, &[u8]) -> Option<Vec<u8>>,
) {
    imp::set_hooks(seal, open);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_keystore_seals_and_binds_label_without_leaking_plaintext() {
        let secret = b"0123456789abcdef0123456789abcdef";
        if cfg!(target_os = "android") {
            return;
        }
        let hex = seal_secret_hex("device", secret).expect("seal must work on desktop OS");
        assert!(!hex.contains("0123456789abcdef"));
        let opened = open_secret_hex("device", &hex).expect("sealed secret opens");
        assert_eq!(opened.as_slice(), secret);
        assert!(open_secret_hex("relay", &hex).is_none());

        let mut tampered = hex.into_bytes();
        let last = tampered.len() - 1;
        tampered[last] = if tampered[last] == b'0' { b'1' } else { b'0' };
        let bad = String::from_utf8(tampered).unwrap();
        assert!(open_secret_hex("device", &bad).is_none());
    }
}
