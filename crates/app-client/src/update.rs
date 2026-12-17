use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const RELEASES_URL: &str = "https://api.github.com/repos/ayasya771/hush/releases/latest";

type Fetcher = fn(&str) -> Option<String>;
type Downloader = fn(&str, &Path) -> bool;
type Installer = fn(&Path) -> bool;

static FETCHER: OnceLock<Fetcher> = OnceLock::new();
static DOWNLOADER: OnceLock<Downloader> = OnceLock::new();
static INSTALLER: OnceLock<Installer> = OnceLock::new();
static PENDING: OnceLock<(String, String)> = OnceLock::new();
#[cfg(target_os = "android")]
static DOWNLOAD_DIR: OnceLock<PathBuf> = OnceLock::new();

pub fn set_platform(fetcher: Fetcher, downloader: Downloader, installer: Installer) {
    let _ = FETCHER.set(fetcher);
    let _ = DOWNLOADER.set(downloader);
    let _ = INSTALLER.set(installer);
}

pub fn set_pending(version: String, url: String) {
    let _ = PENDING.set((version, url));
}

pub fn pending() -> Option<(String, String)> {
    PENDING.get().cloned()
}

#[cfg(target_os = "android")]
pub fn set_download_dir(path: PathBuf) {
    let _ = DOWNLOAD_DIR.set(path);
}

#[cfg(target_os = "android")]
pub fn asset_name() -> &'static str {
    "hush-app.apk"
}

#[cfg(all(target_os = "windows", target_arch = "x86_64"))]
pub fn asset_name() -> &'static str {
    "hush-setup-x64.exe"
}

#[cfg(all(target_os = "windows", target_arch = "x86"))]
pub fn asset_name() -> &'static str {
    "hush-setup-x86.exe"
}

#[cfg(all(target_os = "windows", target_arch = "aarch64"))]
pub fn asset_name() -> &'static str {
    "hush-setup-arm64.exe"
}

#[cfg(not(any(target_os = "android", target_os = "windows")))]
pub fn asset_name() -> &'static str {
    ""
}

fn json_string(body: &str, key: &str) -> Option<String> {
    let pattern = format!("\"{key}\":\"");
    let start = body.find(&pattern)? + pattern.len();
    let end = body[start..].find('"')? + start;
    Some(body[start..end].to_string())
}

fn asset_url(body: &str, name: &str) -> Option<String> {
    let mut rest = body;
    while let Some(index) = rest.find("\"name\":\"") {
        let after = &rest[index + 8..];
        let end = after.find('"')?;
        let found = &after[..end];
        let tail = &after[end..];
        if found == name {
            return json_string(tail, "browser_download_url");
        }
        rest = tail;
    }
    None
}

fn version_parts(version: &str) -> impl Iterator<Item = u32> + '_ {
    version.split(['.', '-', '+']).map(|part| {
        part.split(|c: char| !c.is_ascii_digit())
            .next()
            .unwrap_or_default()
            .parse()
            .unwrap_or(0)
    })
}

pub fn is_newer(remote: &str, current: &str) -> bool {
    let mut remote = version_parts(remote);
    let mut current = version_parts(current);
    loop {
        match (remote.next(), current.next()) {
            (None, None) => return false,
            (left, right) => {
                let left = left.unwrap_or_default();
                let right = right.unwrap_or_default();
                if left != right {
                    return left > right;
                }
            }
        }
    }
}

pub fn check_release() -> Option<(String, String)> {
    let body = FETCHER.get()?(RELEASES_URL)?;
    let tag = json_string(&body, "tag_name")?;
    let version = tag.trim_start_matches('v').to_string();
    let url = asset_url(&body, asset_name())?;
    Some((version, url))
}

pub fn download_path() -> PathBuf {
    let name = format!("hush-update-{}", asset_name());
    #[cfg(target_os = "android")]
    if let Some(dir) = DOWNLOAD_DIR.get() {
        return dir.join(&name);
    }
    std::env::temp_dir().join(name)
}

pub fn download(url: &str, dest: &Path) -> bool {
    let Some(downloader) = DOWNLOADER.get() else {
        return false;
    };
    if let Some(parent) = dest.parent()
        && fs::create_dir_all(parent).is_err()
    {
        return false;
    }
    downloader(url, dest)
}

pub fn install(dest: &Path) -> bool {
    INSTALLER.get().is_some_and(|f| f(dest))
}

#[cfg(target_os = "windows")]
fn curl(args: &[&str]) -> std::process::Command {
    let mut command = std::process::Command::new("curl.exe");
    command.args(args).creation_flags(CREATE_NO_WINDOW);
    command
}

#[cfg(target_os = "windows")]
fn windows_fetch(url: &str) -> Option<String> {
    let output = curl(&["-sSL", "--max-time", "25", url]).output().ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

#[cfg(target_os = "windows")]
fn windows_download(url: &str, dest: &Path) -> bool {
    curl(&[
        "-sSL",
        "--max-time",
        "1800",
        "-o",
        &dest.to_string_lossy(),
        url,
    ])
    .status()
    .is_ok_and(|status| status.success())
}

#[cfg(target_os = "windows")]
fn windows_install(dest: &Path) -> bool {
    let script = format!(
        "ping -n 4 127.0.0.1 >nul & start \"\" \"{}\"",
        dest.display()
    );
    std::process::Command::new("cmd")
        .args(["/C", &script])
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .is_ok()
}

#[cfg(target_os = "windows")]
pub fn install_platform() {
    set_platform(windows_fetch, windows_download, windows_install);
}

#[cfg(all(not(target_os = "windows"), not(target_os = "android")))]
pub fn install_platform() {}

#[cfg(target_os = "android")]
pub fn install_platform() {}

#[cfg(test)]
mod tests {
    use super::is_newer;

    #[test]
    fn version_comparison_pads_missing_parts_and_ignores_suffixes() {
        assert!(is_newer("1.2.4", "1.2.3"));
        assert!(!is_newer("1.2.3", "1.2.4"));
        assert!(!is_newer("1.2.3", "1.2.3"));
        assert!(!is_newer("1.2", "1.2.0"));
        assert!(!is_newer("1.2.0", "1.2"));
        assert!(is_newer("1.2.1", "1.2"));
        assert!(is_newer("1.10", "1.9"));
        assert!(!is_newer("1.0.0-rc1", "1.0.0"));
        assert!(is_newer("1.0.0-1", "1.0.0"));
    }
}
