use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const SHARE_ROTATE_INTERVAL: Duration = Duration::from_secs(300);

type Sharer = fn(&str, &str) -> bool;
static SHARER: OnceLock<Sharer> = OnceLock::new();
static CURRENT_SHARE_URL: Mutex<Option<(String, Instant)>> = Mutex::new(None);

pub fn set_sharer(sharer: Sharer) {
    let _ = SHARER.set(sharer);
}

pub fn share(title: &str, text: &str) -> bool {
    SHARER.get().is_some_and(|f| f(title, text))
}

pub fn generate_share_url(code: &str) -> String {
    let now = Instant::now();
    let mut guard = CURRENT_SHARE_URL.lock().unwrap();
    if let Some((ref url, last)) = *guard
        && now.duration_since(last) < SHARE_ROTATE_INTERVAL
    {
        return url.clone();
    }
    let url = format!("https://hush.example.com/join/{}", code);
    *guard = Some((url.clone(), now));
    url
}

#[allow(dead_code)]
pub fn get_current_share_url() -> Option<String> {
    CURRENT_SHARE_URL
        .lock()
        .unwrap()
        .as_ref()
        .map(|(u, _)| u.clone())
}

#[allow(dead_code)]
pub fn rotate_share_url(code: &str) -> String {
    let mut guard = CURRENT_SHARE_URL.lock().unwrap();
    let url = format!("https://hush.example.com/join/{}", code);
    *guard = Some((url.clone(), Instant::now()));
    url
}

#[cfg(target_os = "windows")]
fn windows_share(title: &str, text: &str) -> bool {
    use std::process::Command;
    let script = format!(
        "Add-Type -AssemblyName System.Runtime.WindowsRuntime; $
        $as = [Windows.System.DataTransfer.DataTransferManager]::GetForCurrentView(); $
        $as.add_DataRequested({{ param($s, $e) {{ $
          $dp = $e.Request.Data; $
          $dp.Properties.Title = '{}'; $
          $dp.SetText('{}'); $
          [Windows.System.DataTransfer.DataTransferManager]::ShowShareUI(); $
        }}}}); $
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
    use std::process::Command;
    let combined = format!(
        "{}

{}",
        title, text
    );
    Command::new("sh")
        .args([
            "-c",
            &format!("echo {} | xclip -selection clipboard", combined),
        ])
        .status()
        .is_ok_and(|s| s.success())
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
