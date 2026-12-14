#[cfg(target_os = "android")]
mod android {
    use android_activity::AndroidContext;

    const MEDIA_PERMISSION_REQUEST: i32 = 7101;

    pub fn request_media_permissions() {
        let activity = AndroidContext::activity();
        let _ = activity.request_permissions(
            &[
                "android.permission.CAMERA",
                "android.permission.RECORD_AUDIO",
            ],
            MEDIA_PERMISSION_REQUEST,
        );
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn rust_main() {
    app_client::run().expect("the hush application starts");
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "C" fn native_permissions(camera: bool, microphone: bool) {
    app_client::set_media_permission_state(camera, microphone);
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "C" fn native_request_media_permissions() {
    android::request_media_permissions();
}
