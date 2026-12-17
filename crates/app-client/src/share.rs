use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const SHARE_ROTATE_INTERVAL: Duration = Duration::from_secs(300);

type Sharer = fn(&str, &str) -> bool;
static SHARER: OnceLock<Sharer> = OnceLock::new();
static CURRENT_SHARE_URL: Mutex<Option<(String, String, Instant)>> = Mutex::new(None);

pub fn set_sharer(sharer: Sharer) {
    let _ = SHARER.set(sharer);
}

pub fn share(title: &str, text: &str) -> bool {
    SHARER.get().is_some_and(|f| f(title, text))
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

#[cfg(target_os = "windows")]
fn windows_share(title: &str, text: &str) -> bool {
    use std::process::Command;
    let script = format!(
        "Add-Type -AssemblyName System.Runtime.WindowsRuntime;
        $as = [Windows.System.DataTransfer.DataTransferManager]::GetForCurrentView();
        $as.add_DataRequested({{ param($s, $e) {{
          $dp = $e.Request.Data;
          $dp.Properties.Title = '{}';
          $dp.SetText('{}');
        }}}});
        [Windows.System.DataTransfer.DataTransferManager]::ShowShareUI()",
        title.replace("'", "''"),
        text.replace("'", "''")
    );
    Command::new("powershell")
        .args(["-NoProfile", "-Command", &script])
        .status()
        .is_ok_and(|s| s.success())
}

#[cfg(all(target_os = "linux", not(target_os = "android")))]
fn linux_share(title: &str, text: &str) -> bool {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let Ok(mut child) = Command::new("xclip")
        .args(["-selection", "clipboard"])
        .stdin(Stdio::piped())
        .spawn()
    else {
        return false;
    };
    let input = format!("{title}\n\n{text}");
    let written = child
        .stdin
        .take()
        .is_some_and(|mut stdin| stdin.write_all(input.as_bytes()).is_ok());
    let status = child.wait();
    written && status.is_ok_and(|status| status.success())
}

#[cfg(target_os = "android")]
pub fn install_sharer() {}

#[cfg(target_os = "windows")]
pub fn install_sharer() {
    set_sharer(windows_share);
}

#[cfg(all(target_os = "linux", not(target_os = "android")))]
pub fn install_sharer() {
    set_sharer(linux_share);
}

#[cfg(not(any(target_os = "android", target_os = "windows", target_os = "linux")))]
pub fn install_sharer() {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cached_share_urls_do_not_cross_meeting_codes() {
        let first = generate_share_url("Ab3!kZ");
        assert_eq!(generate_share_url("Ab3!kZ"), first);
        let second = generate_share_url("xY7@qR");
        assert_ne!(first, second);
        assert!(second.ends_with("/xY7%40qR"));
    }
}
