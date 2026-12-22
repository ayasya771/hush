use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const SHARE_ROTATE_INTERVAL: Duration = Duration::from_secs(300);
const SHARE_TITLE: &str = "hush meeting";

type Sharer = fn(&str, &str) -> bool;
static SHARER: OnceLock<Sharer> = OnceLock::new();
static CURRENT_SHARE_URL: Mutex<Option<(String, String, Instant)>> = Mutex::new(None);

pub fn set_sharer(sharer: Sharer) {
    let _ = SHARER.set(sharer);
}

pub fn share(title: &str, text: &str) -> bool {
    SHARER.get().is_some_and(|f| f(title, text))
}

pub(crate) fn share_code(code: &str) -> bool {
    share(SHARE_TITLE, code)
}

pub fn generate_share_url(code: &str) -> String {
    let now = Instant::now();
    let mut guard = CURRENT_SHARE_URL.lock().unwrap();
    if let Some((cached_code, url, last)) = &*guard
        && cached_code == code
        && now.duration_since(*last) < SHARE_ROTATE_INTERVAL
    {
        return url.clone();
    }
    let url = format!("https://hush.example.com/join/{}", percent_encode(code));

    *guard = Some((code.to_owned(), url.clone(), now));
    url
}

fn percent_encode(s: &str) -> String {
    const HEX: &[u8] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len() * 3);
    for byte in s.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(*byte as char);
        } else {
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0xF) as usize] as char);
        }
    }
    out
}

#[cfg(not(target_os = "android"))]
fn clipboard_share(_title: &str, text: &str) -> bool {
    crate::copy_text_to_clipboard(text)
}

#[cfg(target_os = "android")]
pub fn install_sharer() {}

#[cfg(not(target_os = "android"))]
pub fn install_sharer() {
    set_sharer(clipboard_share);
}

#[cfg(test)]
mod tests {
    use super::*;

    static SHARED: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());

    fn record_share(title: &str, text: &str) -> bool {
        SHARED
            .lock()
            .unwrap()
            .push((title.to_owned(), text.to_owned()));
        true
    }

    #[test]
    fn sharing_sends_the_plain_meeting_code() {
        set_sharer(record_share);
        let generated = core_crypto::PinCode::generate().unwrap();
        let codes = ["Ab3!kZ", "xY7@qR", "a%b&c#", generated.as_str()];
        for code in codes {
            assert!(share_code(code));
        }
        let expected = codes.map(|code| ("hush meeting".to_owned(), code.to_owned()));
        assert_eq!(*SHARED.lock().unwrap(), expected);
    }

    #[test]
    fn cached_share_urls_do_not_cross_meeting_codes() {
        let first = generate_share_url("Ab3!kZ");
        assert_eq!(generate_share_url("Ab3!kZ"), first);
        let second = generate_share_url("xY7@qR");
        assert_ne!(first, second);
        assert!(second.ends_with("/xY7%40qR"));
    }
}
