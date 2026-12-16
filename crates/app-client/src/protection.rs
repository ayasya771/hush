use std::sync::OnceLock;

type Protector = fn() -> bool;
static PROTECTOR: OnceLock<Protector> = OnceLock::new();

pub fn set_protector(protector: Protector) {
    let _ = PROTECTOR.set(protector);
}

pub fn enable_protection() -> bool {
    PROTECTOR.get().is_some_and(|f| f())
}

#[cfg(target_os = "windows")]
fn windows_protection() -> bool {
    use std::process::Command;
    let script = r#"
Add-Type @"
using System;
using System.Runtime.InteropServices;
public class HushCapture {
    [DllImport("user32.dll")] public static extern bool SetWindowDisplayAffinity(IntPtr hWnd, uint dwAffinity);
    public static bool Block(long hwnd) { return SetWindowDisplayAffinity(new IntPtr(hwnd), 0x11); }
}
"@
for ($i = 0; $i -lt 40; $i++) {
    $p = Get-Process -Name hush, app-client -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowHandle -ne 0 } | Select-Object -First 1
    if ($p -and [HushCapture]::Block($p.MainWindowHandle.ToInt64())) { break }
    Start-Sleep -Milliseconds 500
}
"#;
    Command::new("powershell")
        .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", script])
        .spawn()
        .is_ok()
}

#[cfg(all(target_os = "linux", not(target_os = "android")))]
fn linux_protection() -> bool {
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
