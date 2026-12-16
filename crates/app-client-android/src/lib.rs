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
        app_client::share::set_sharer(android_share);
        app_client::protection::set_protector(android_protection);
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

    fn android_protection(_window: &slint::Window) -> bool {
        with_activity(|env, activity| {
            let window = env
                .call_method(
                    activity,
                    jni_str!("getWindow"),
                    jni_sig!("()Landroid/view/Window;"),
                    &[],
                )?
                .l()?;
            let flag = env
                .get_static_field(
                    jni_str!("android/view/Window"),
                    jni_str!("FLAG_SECURE"),
                    jni_sig!("I"),
                )?
                .i()?;
            env.call_method(
                &window,
                jni_str!("addFlags"),
                jni_sig!("(I)V"),
                &[flag.into()],
            )?;
            Ok(())
        });
        true
    }

    fn android_share(title: &str, text: &str) -> bool {
        let title = title.to_string();
        let text = text.to_string();
        with_activity(move |env, activity| {
            let title_j = env.new_string(&title)?;
            let text_j = env.new_string(&text)?;
            let action = env
                .get_static_field(
                    jni_str!("android/content/Intent"),
                    jni_str!("ACTION_SEND"),
                    jni_sig!("Ljava/lang/String;"),
                )?
                .l()?;
            let intent = env.new_object(
                jni_str!("android/content/Intent"),
                jni_sig!("(Ljava/lang/String;)V"),
                &[(&action).into()],
            )?;
            let plain = env.new_string("text/plain")?;
            env.call_method(
                &intent,
                jni_str!("setType"),
                jni_sig!("(Ljava/lang/String;)Landroid/content/Intent;"),
                &[(&plain).into()],
            )?;
            let subject_key = env.new_string("android.intent.extra.SUBJECT")?;
            let text_key = env.new_string("android.intent.extra.TEXT")?;
            env.call_method(
                &intent,
                jni_str!("putExtra"),
                jni_sig!("(Ljava/lang/String;Ljava/lang/String;)Landroid/content/Intent;"),
                &[(&subject_key).into(), (&title_j).into()],
            )?;
            env.call_method(
                &intent,
                jni_str!("putExtra"),
                jni_sig!("(Ljava/lang/String;Ljava/lang/String;)Landroid/content/Intent;"),
                &[(&text_key).into(), (&text_j).into()],
            )?;
            let chooser = env
                .call_static_method(
                    jni_str!("android/content/Intent"),
                    jni_str!("createChooser"),
                    jni_sig!(
                        "(Landroid/content/Intent;Ljava/lang/CharSequence;)Landroid/content/Intent;"
                    ),
                    &[(&intent).into(), (&title_j).into()],
                )?
                .l()?;
            env.call_method(
                activity,
                jni_str!("startActivity"),
                jni_sig!("(Landroid/content/Intent;)V"),
                &[(&chooser).into()],
            )?;
            Ok(())
        });
        true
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
    _env: *mut std::ffi::c_void,
    _class: *mut std::ffi::c_void,
    _path: jni::sys::jstring,
) {
    let path = "/data/user/0/org.hush.client/cache/hush-update-hush-app.apk";
    let _ = std::process::Command::new("sh")
        .args(["-c", &format!("am install -r {}", path)])
        .spawn();
}
