#[cfg(target_os = "android")]
mod android {
    use android_activity::AndroidApp;
    use jni::jni_sig;
    use jni::jni_str;
    use jni::objects::JObject;
    use jni::refs::Global;
    use std::sync::OnceLock;

    static APP: OnceLock<AndroidApp> = OnceLock::new();

    pub fn initialize(app: AndroidApp) {
        if let Some(dir) = app.internal_data_path() {
            app_client::set_profile_root(dir);
        }
        let _ = APP.set(app);
        app_client::set_media_permission_request(request_media_permissions);
        app_client::set_clipboard_writer(write_clipboard);
        app_client::set_clipboard_clearer(clear_clipboard);
    }

    fn with_activity<F>(action: F)
    where
        F: FnOnce(&mut jni::Env, &JObject) -> jni::errors::Result<()> + Send + 'static,
    {
        let Some(app) = APP.get() else {
            return;
        };
        let app = app.clone();
        let handle = app.clone();
        app.run_on_java_main_thread(Box::new(move || {
            let vm = unsafe { jni::JavaVM::from_raw(handle.vm_as_ptr() as _) };
            let _ = vm.attach_current_thread(|env| {
                let raw: jni::sys::jobject = handle.activity_as_ptr() as _;
                let activity = unsafe { env.as_cast_raw::<Global<JObject<'static>>>(&raw)? };
                action(env, activity.as_ref())
            });
        }));
    }

    pub fn request_media_permissions() {
        with_activity(|env, activity| {
            env.call_method(
                activity,
                jni_str!("requestMediaPermissions"),
                jni_sig!("()V"),
                &[],
            )?;
            Ok(())
        });
    }

    fn write_clipboard(text: &str) {
        let text = text.to_string();
        with_activity(move |env, activity| {
            let service = env.new_string("clipboard")?;
            let manager = env
                .call_method(
                    activity,
                    jni_str!("getSystemService"),
                    jni_sig!("(Ljava/lang/String;)Ljava/lang/Object;"),
                    &[(&service).into()],
                )?
                .l()?;
            let label = env.new_string("hush")?;
            let value = env.new_string(&text)?;
            let clip = env
                .call_static_method(
                    jni_str!("android/content/ClipData"),
                    jni_str!("newPlainText"),
                    jni_sig!(
                        "(Ljava/lang/CharSequence;Ljava/lang/CharSequence;)Landroid/content/ClipData;"
                    ),
                    &[(&label).into(), (&value).into()],
                )?
                .l()?;
            env.call_method(
                &manager,
                jni_str!("setPrimaryClip"),
                jni_sig!("(Landroid/content/ClipData;)V"),
                &[(&clip).into()],
            )?;
            Ok(())
        });
    }

    fn clear_clipboard(codes: &[String]) {
        let values = codes.join("\n");
        with_activity(move |env, activity| {
            let values = env.new_string(&values)?;
            env.call_method(
                activity,
                jni_str!("clearClipboardIfMatches"),
                jni_sig!("(Ljava/lang/String;)V"),
                &[(&values).into()],
            )?;
            Ok(())
        });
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

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_hush_client_MainActivity_installApk(
    env: *mut jni::sys::JNIEnv,
    _activity: *mut std::ffi::c_void,
    path: jni::sys::jstring,
) {
    let env = unsafe { jni::Env::from_raw(env) };
    let Ok(path_str) = env.get_string(path).map(|s| s.to_string_lossy().to_string()) else {
        return;
    };
    let _ = std::process::Command::new("sh")
        .args(["-c", &format!("am install -r {}", path_str)])
        .spawn();
}
