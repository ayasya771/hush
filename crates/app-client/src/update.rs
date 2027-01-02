use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const RELEASES_URL: &str = "https://api.github.com/repos/ayasya771/hush/releases/latest";
const DOWNLOAD_PREFIX: &str = "https://github.com/ayasya771/hush/releases/download/";

type Fetcher = fn(&str) -> Option<String>;
type Downloader = fn(&str, &Path) -> bool;
type Installer = fn(&Path) -> bool;

static FETCHER: OnceLock<Fetcher> = OnceLock::new();
static DOWNLOADER: OnceLock<Downloader> = OnceLock::new();
static INSTALLER: OnceLock<Installer> = OnceLock::new();
static PENDING: OnceLock<(String, String, String)> = OnceLock::new();
#[cfg(target_os = "android")]
static DOWNLOAD_DIR: OnceLock<PathBuf> = OnceLock::new();

#[cfg(any(target_os = "windows", target_os = "android"))]
pub fn set_platform(fetcher: Fetcher, downloader: Downloader, installer: Installer) {
    let _ = FETCHER.set(fetcher);
    let _ = DOWNLOADER.set(downloader);
    let _ = INSTALLER.set(installer);
}

pub fn set_pending(version: String, url: String, digest: String) {
    let _ = PENDING.set((version, url, digest));
}

pub fn pending() -> Option<(String, String, String)> {
    PENDING.get().cloned()
}

#[cfg(target_os = "android")]
pub fn set_download_dir(path: PathBuf) {
    let _ = DOWNLOAD_DIR.set(path);
}

#[cfg(all(target_os = "android", target_arch = "x86_64"))]
pub fn asset_name() -> &'static str {
    "hush-app-x86_64.apk"
}

#[cfg(all(target_os = "android", not(target_arch = "x86_64")))]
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

fn json_string<'a>(body: &'a str, key: &str) -> Option<(&'a str, &'a str)> {
    let quoted = format!("\"{key}\"");
    let mut rest = body;
    while let Some(index) = rest.find(&quoted) {
        rest = &rest[index + quoted.len()..];
        let value = rest
            .trim_start()
            .strip_prefix(':')
            .and_then(|value| value.trim_start().strip_prefix('"'));
        if let Some(value) = value {
            let end = value.find('"')?;
            return Some((&value[..end], &value[end..]));
        }
    }
    None
}

fn asset_details(body: &str, name: &str) -> Option<(String, String)> {
    let mut rest = body;
    while let Some((found, tail)) = json_string(rest, "name") {
        if found == name {
            let end = tail.find("\"name\"").unwrap_or(tail.len());
            let block = &tail[..end];
            let url = json_string(block, "browser_download_url").map(|(url, _)| url.to_string())?;
            if !url.starts_with(DOWNLOAD_PREFIX) {
                return None;
            }
            let hex = json_string(block, "digest")?.0.strip_prefix("sha256:")?;
            if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            return Some((url, hex.to_ascii_lowercase()));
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

fn parse_release(body: &str, asset: &str) -> Option<(String, String, String)> {
    let (tag, _) = json_string(body, "tag_name")?;
    let version = tag.trim_start_matches('v').to_string();
    let (url, digest) = asset_details(body, asset)?;
    Some((version, url, digest))
}

pub fn verify(dest: &Path, digest: &str) -> bool {
    use sha2::Digest;
    let Ok(bytes) = fs::read(dest) else {
        return false;
    };
    sha2::Sha256::digest(&bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>()
        == digest
}

pub fn check_release() -> Option<(String, String, String)> {
    let body = FETCHER.get()?(RELEASES_URL)?;
    parse_release(&body, asset_name())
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
    let output = curl(&[
        "-sSL",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--max-time",
        "25",
        "--max-filesize",
        "1048576",
        url,
    ])
    .output()
    .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

#[cfg(target_os = "windows")]
fn windows_download(url: &str, dest: &Path) -> bool {
    curl(&[
        "-fsSL",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--max-time",
        "1800",
        "--max-filesize",
        "268435456",
        "-o",
        &dest.to_string_lossy(),
        url,
    ])
    .status()
    .is_ok_and(|status| status.success())
}

#[cfg(target_os = "windows")]
fn windows_install(dest: &Path) -> bool {
    std::process::Command::new(dest)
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
    use super::{is_newer, parse_release};

    const RELEASE: &str = r#"{
  "tag_name": "v1.0.1",
  "name": null,
  "assets": [
    {
      "name": "hush-setup-x64.exe",
      "label": "",
      "uploader": { "login": "someone" },
      "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "browser_download_url": "https://github.com/ayasya771/hush/releases/download/v1.0.1/hush-setup-x64.exe"
    },
    {
      "name": "hush-app.apk",
      "label": null,
      "digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "browser_download_url": "https://github.com/ayasya771/hush/releases/download/v1.0.0/hush-app.apk"
    }
  ]
}"#;

    #[test]
    fn release_details_are_read_from_indented_and_compact_json() {
        let compact: String = RELEASE.split_whitespace().collect();
        for body in [RELEASE, compact.as_str()] {
            let found = |asset| parse_release(body, asset);
            let expected = |url: &str, digest: &str| {
                Some(("1.0.1".to_string(), url.to_string(), digest.to_string()))
            };
            assert_eq!(
                found("hush-setup-x64.exe"),
                expected(
                    "https://github.com/ayasya771/hush/releases/download/v1.0.1/hush-setup-x64.exe",
                    &"a".repeat(64)
                )
            );
            assert_eq!(
                found("hush-app.apk"),
                expected(
                    "https://github.com/ayasya771/hush/releases/download/v1.0.0/hush-app.apk",
                    &"b".repeat(64)
                )
            );
            assert_eq!(found("hush-setup-arm64.exe"), None);
        }
    }

    #[test]
    fn an_asset_needs_its_own_valid_sha256_digest() {
        let body = |digest: &str| {
            format!(
                r#"{{"tag_name":"v1.0.1","assets":[{{"name":"hush-setup-x64.exe"{}"browser_download_url":"https://github.com/ayasya771/hush/releases/download/v1/hush-setup-x64.exe"}},{{"name":"hush-setup-arm64.exe","digest":"sha256:{}","browser_download_url":"https://github.com/ayasya771/hush/releases/download/v1/hush-setup-arm64.exe"}}]}}"#,
                if digest.is_empty() {
                    String::new()
                } else {
                    format!(r#","digest":"{digest}""#)
                },
                "a".repeat(64)
            )
        };
        for digest in ["", "sha256:abc", "sha256:zzzz", "md5:0000"] {
            assert_eq!(
                parse_release(&body(digest), "hush-setup-x64.exe"),
                None,
                "digest {digest:?} must be refused"
            );
        }
        assert!(parse_release(&body(""), "hush-setup-arm64.exe").is_some());
        let upper = format!("sha256:{}", "A".repeat(64));
        assert_eq!(
            parse_release(&body(&upper), "hush-setup-x64.exe").map(|(_, _, d)| d),
            Some("a".repeat(64))
        );
    }

    #[test]
    fn downloaded_update_must_match_its_sha256() {
        use super::verify;
        use sha2::Digest;
        let path =
            std::env::temp_dir().join(format!("hush-update-verify-{}.bin", std::process::id()));
        std::fs::write(&path, b"installer bytes").unwrap();
        let good: String = sha2::Sha256::digest(b"installer bytes")
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert!(verify(&path, &good));
        assert!(!verify(&path, &"0".repeat(64)));
        std::fs::write(&path, b"tampered bytes").unwrap();
        assert!(!verify(&path, &good));
        std::fs::remove_file(&path).unwrap();
        assert!(!verify(&path, &good));
    }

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