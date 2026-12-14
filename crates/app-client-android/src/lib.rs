#[cfg(target_os = "android")]
mod android {
    use android_activity::AndroidApp;
    use jni::objects::JObject;
    use jni::refs::Global;
    use std::sync::OnceLock;

    static APP: OnceLock<AndroidApp> = OnceLock::new();

    pub fn initialize(app: AndroidApp) {
        let _ = APP.set(app);
        app_client::set_media_permission_request(request_media_permissions);
        app_client::set_clipboard_writer(write_clipboard);
    }

    pub fn request_media_permissions() {
        let Some(app) = APP.get() else {
            return;
        };
        let app = app.clone();
        app.run_on_java_main_thread(Box::new(move || {
            let vm = unsafe { jni::JavaVM::from_raw(app.vm_as_ptr() as _) };
            let _ = vm.attach_current_thread(|env| -> jni::errors::Result<()> {
                let raw: jni::sys::jobject = app.activity_as_ptr() as _;
                let activity = unsafe { env.as_cast_raw::<Global<JObject<'static>>>(&raw)? };
                env.call_method(activity.as_ref(), "requestMediaPermissions", "()V", &[])?;
                Ok(())
            });
        }));
    }

    fn write_clipboard(text: &str) {
        let Some(app) = APP.get() else {
            return;
        };
        let app = app.clone();
        let text = text.to_string();
        app.run_on_java_main_thread(Box::new(move || {
            let vm = unsafe { jni::JavaVM::from_raw(app.vm_as_ptr() as _) };
            let _ = vm.attach_current_thread(|env| -> jni::errors::Result<()> {
                let raw: jni::sys::jobject = app.activity_as_ptr() as _;
                let activity = unsafe { env.as_cast_raw::<Global<JObject<'static>>>(&raw)? };
                let service = env.new_string("clipboard")?;
                let manager = env
                    .call_method(
                        activity.as_ref(),
                        "getSystemService",
                        "(Ljava/lang/String;)Ljava/lang/Object;",
                        &[(&service).into()],
                    )?
                    .l()?;
                let label = env.new_string("hush")?;
                let value = env.new_string(&text)?;
                let clip = env
                    .call_static_method(
                        "android/content/ClipData",
                        "newPlainText",
                        "(Ljava/lang/CharSequence;Ljava/lang/CharSequence;)Landroid/content/ClipData;",
                        &[(&label).into(), (&value).into()],
                    )?
                    .l()?;
                env.call_method(
                    &manager,
                    "setPrimaryClip",
                    "(Landroid/content/ClipData;)V",
                    &[(&clip).into()],
                )?;
                Ok(())
            });
        }));
    }
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "Rust" fn android_main(app: slint::android::AndroidApp) {
    slint::android::init(app.clone()).expect("the hush Android platform starts");
    android::initialize(app);
    app_client::run().expect("the hush application starts");
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_hush_client_MainActivity_nativePermissions(
    _env: *mut std::ffi::c_void,
    _activity: *mut std::ffi::c_void,
    camera: u8,
    microphone: u8,
) {
    app_client::set_media_permission_state(camera != 0, microphone != 0);
}
