use std::sync::OnceLock;

type Protector = fn() -> bool;
static PROTECTOR: OnceLock<Protector> = OnceLock::new();

pub fn set_protector(protector: Protector) {
    let _ = PROTECTOR.set(protector);
}

pub fn enable_protection() -> bool {
    PROTECTOR.get().is_some_and(|f| f())
}

#[cfg(target_os = "android")]
fn android_protection() -> bool {
    use android_activity::AndroidApp;
    use jni::JavaVM;
    let Some(app) = AndroidApp::get_instance() else {
        return false;
    };
    let vm = unsafe { JavaVM::from_raw(app.vm_as_ptr() as _) };
    let Ok(mut env) = vm.attach_current_thread() else {
        return false;
    };
    let activity = app.activity_as_ptr();
    let window_class = match env.find_class("android/view/Window") {
        Ok(c) => c,
        Err(_) => return false,
    };
    let flag_secure = match env.get_static_field(window_class, "FLAG_SECURE", "I") {
        Ok(f) => f.i().ok(),
        Err(_) => return false,
    }
    .flatten();
    let flag_secure = flag_secure?;
    let window = match env.call_method(activity, "getWindow", "()Landroid/view/Window;", &[]) {
        Ok(w) => w.l().ok(),
        Err(_) => return false,
    }
    .flatten();
    let window = window?;
    let _ = env.call_method(&window, "addFlags", "(I)V", &[flag_secure.into()]);
    true
}

#[cfg(target_os = "windows")]
fn windows_protection() -> bool {
    use std::process::Command;
    let script = "Add-Type -AssemblyName System.Runtime.WindowsRuntime; $coreWindow = [Windows.UI.Core.CoreWindow]::GetForCurrentThread(); if ($coreWindow) { $coreWindow.add_IsVisibleChanged({ param($s, $e) { if (-not $coreWindow.Visible) { $coreWindow.Dispatcher.RunAsync([Windows.UI.Core.CoreDispatcherPriority]::Normal, { [Windows.UI.ViewManagement.ApplicationView]::GetForCurrentView().TryEnterFullScreenMode() }) } }) }";
    Command::new("powershell")
        .args(["-NoProfile", "-Command", script])
        .status()
        .is_ok_and(|s| s.success())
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
pub fn install_protector() {
    set_protector(android_protection);
}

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
