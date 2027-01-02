#![cfg(target_os = "android")]

mod android {
    use android_activity::AndroidApp;
    use jni::jni_sig;
    use jni::jni_str;
    use jni::objects::{JByteBuffer, JObject, JString};
    use jni::refs::Global;
    use jni::{Env, EnvUnowned};
    use std::path::Path;
    use std::sync::{Mutex, mpsc};

    static APP: Mutex<Option<AndroidApp>> = Mutex::new(None);

    pub fn initialize(app: AndroidApp) {
        if let Some(dir) = app.internal_data_path() {
            app_client::set_profile_root(dir);
        }
        if let Ok(mut current) = APP.lock() {
            *current = Some(app);
        }
        app_client::set_media_permission_request(request_media_permissions);
        app_client::set_clipboard_writer(write_clipboard);
        app_client::set_clipboard_reader(read_clipboard);
        app_client::set_clipboard_clearer(clear_clipboard);
        app_client::set_call_listener(call_changed);
        app_client::set_screen_turn_source(screen_turn);
        app_client::set_screen_asker(ask_for_screen);
        app_client::phone_screen::set_closer(close_screen);
        app_client::share::set_sharer(android_share);
        app_client::protection::set_protector(android_protection);
        app_client::keystore::set_android_keystore(android_seal, android_open);
        app_client::set_android_update(android_fetch, android_download, install_apk);
    }

    fn to_hex(bytes: &[u8]) -> String {
        use std::fmt::Write;
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            let _ = write!(out, "{b:02x}");
        }
        out
    }

    fn from_hex(s: &str) -> Option<Vec<u8>> {
        let bytes = s.trim().as_bytes();
        if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
            return None;
        }
        let mut out = Vec::with_capacity(bytes.len() / 2);
        for pair in bytes.as_chunks::<2>().0 {
            let h = (pair[0] as char).to_digit(16)? as u8;
            let l = (pair[1] as char).to_digit(16)? as u8;
            out.push((h << 4) | l);
        }
        Some(out)
    }

    fn android_seal(alias: &str, plain: &[u8]) -> Option<Vec<u8>> {
        let hex = zeroize::Zeroizing::new(to_hex(plain));
        with_worker_activity(|env, activity| {
            let a = env.new_string(alias)?;
            let p = env.new_string(hex.as_str())?;
            let out = env
                .call_method(
                    activity,
                    jni_str!("protectSecretHex"),
                    jni_sig!("(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;"),
                    &[(&a).into(), (&p).into()],
                )?
                .l()?;
            if out.is_null() {
                return Ok(None);
            }
            let s = env.cast_local::<JString>(out)?.try_to_string(env)?;
            Ok(from_hex(&s))
        })
        .flatten()
    }

    fn android_open(alias: &str, blob: &[u8]) -> Option<Vec<u8>> {
        let hex = to_hex(blob);
        with_worker_activity(|env, activity| {
            let a = env.new_string(alias)?;
            let b = env.new_string(&hex)?;
            let out = env
                .call_method(
                    activity,
                    jni_str!("unprotectSecretHex"),
                    jni_sig!("(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;"),
                    &[(&a).into(), (&b).into()],
                )?
                .l()?;
            if out.is_null() {
                return Ok(None);
            }
            let s = zeroize::Zeroizing::new(env.cast_local::<JString>(out)?.try_to_string(env)?);
            Ok(from_hex(&s))
        })
        .flatten()
    }

    pub fn push_deep_link<'local>(mut env: EnvUnowned<'local>, uri: JString<'local>) {
        let _ = env
            .with_env(|env| -> jni::errors::Result<()> {
                let s = uri.try_to_string(env)?;
                app_client::push_deep_link(&s);
                Ok(())
            })
            .resolve::<jni::errors::LogErrorAndDefault>();
    }

    fn current_app() -> Option<AndroidApp> {
        APP.lock().ok()?.clone()
    }

    fn with_activity<F>(action: F)
    where
        F: FnOnce(&mut Env, &JObject) -> jni::errors::Result<()> + Send + 'static,
    {
        let Some(app) = current_app() else {
            return;
        };
        let vm = app.vm_as_ptr() as usize;
        let activity = app.activity_as_ptr() as usize;
        app.run_on_java_main_thread(Box::new(move || {
            let _ = run_with_activity(vm, activity, action);
        }));
    }

    fn run_with_activity<F, R>(vm: usize, activity: usize, action: F) -> Option<R>
    where
        F: FnOnce(&mut Env, &JObject) -> jni::errors::Result<R>,
    {
        let vm = unsafe { jni::JavaVM::from_raw(vm as _) };
        vm.attach_current_thread(|env| {
            let raw: jni::sys::jobject = activity as _;
            let activity = unsafe { env.as_cast_raw::<Global<JObject<'static>>>(&raw)? };
            action(env, activity.as_ref())
        })
        .ok()
    }

    fn with_worker_activity<F, R>(action: F) -> Option<R>
    where
        F: FnOnce(&mut Env, &JObject) -> jni::errors::Result<R>,
    {
        let app = current_app()?;
        let vm = app.vm_as_ptr() as usize;
        run_with_activity(vm, app.activity_as_ptr() as usize, action)
    }

    fn android_fetch(url: &str) -> Option<String> {
        with_worker_activity(|env, activity| {
            let url = env.new_string(url)?;
            let body = env
                .call_method(
                    activity,
                    jni_str!("fetchUpdate"),
                    jni_sig!("(Ljava/lang/String;)Ljava/lang/String;"),
                    &[(&url).into()],
                )?
                .l()?;
            if body.is_null() {
                return Ok(None);
            }
            Ok(Some(env.cast_local::<JString>(body)?.try_to_string(env)?))
        })
        .flatten()
    }

    fn android_download(url: &str, path: &Path) -> bool {
        with_worker_activity(|env, activity| {
            let url = env.new_string(url)?;
            let path = env.new_string(path.to_string_lossy())?;
            env.call_method(
                activity,
                jni_str!("downloadUpdate"),
                jni_sig!("(Ljava/lang/String;Ljava/lang/String;)Z"),
                &[(&url).into(), (&path).into()],
            )?
            .z()
        })
        .unwrap_or(false)
    }

    fn install_apk(path: &Path) -> bool {
        let Some(app) = current_app() else {
            return false;
        };
        let path = path.to_string_lossy().into_owned();
        let (tx, rx) = mpsc::channel();
        let vm = app.vm_as_ptr() as usize;
        let activity = app.activity_as_ptr() as usize;
        app.run_on_java_main_thread(Box::new(move || {
            let started = run_with_activity(vm, activity, |env, activity| {
                let path = env.new_string(&path)?;
                env.call_method(
                    activity,
                    jni_str!("installApk"),
                    jni_sig!("(Ljava/lang/String;)Z"),
                    &[(&path).into()],
                )?
                .z()
            })
            .unwrap_or(false);
            let _ = tx.send(started);
        }));
        rx.recv().unwrap_or(false)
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

    fn ask_for_screen() {
        with_activity(|env, activity| {
            env.call_method(activity, jni_str!("askForScreen"), jni_sig!("()V"), &[])?;
            Ok(())
        });
    }

    fn close_screen() {
        with_activity(|env, activity| {
            env.call_method(activity, jni_str!("closeScreen"), jni_sig!("()V"), &[])?;
            Ok(())
        });
    }

    pub fn screen_from_jni<'local>(
        mut env: EnvUnowned<'local>,
        pixels: JByteBuffer<'local>,
        [width, height, stride]: [i32; 3],
    ) {
        env.with_env(|env| -> jni::errors::Result<()> {
            let start = env.get_direct_buffer_address(&pixels)?;
            let len = env.get_direct_buffer_capacity(&pixels)?;
            let pixels = unsafe { std::slice::from_raw_parts(start, len) };
            let [width, height, stride] = [width, height, stride].map(|side| side.max(0) as usize);
            app_client::phone_screen::offer(pixels, width, height, stride);
            Ok(())
        })
        .resolve::<jni::errors::LogErrorAndDefault>();
    }

    fn call_changed(in_call: bool) {
        with_activity(move |env, activity| {
            env.call_method(
                activity,
                jni_str!("setInCall"),
                jni_sig!("(Z)V"),
                &[in_call.into()],
            )?;
            Ok(())
        });
    }

    fn screen_turn() -> u16 {
        let quarters = with_worker_activity(|env, activity| {
            let manager = env
                .call_method(
                    activity,
                    jni_str!("getWindowManager"),
                    jni_sig!("()Landroid/view/WindowManager;"),
                    &[],
                )?
                .l()?;
            let display = env
                .call_method(
                    &manager,
                    jni_str!("getDefaultDisplay"),
                    jni_sig!("()Landroid/view/Display;"),
                    &[],
                )?
                .l()?;
            env.call_method(&display, jni_str!("getRotation"), jni_sig!("()I"), &[])?
                .i()
        });
        quarters.unwrap_or(0).rem_euclid(4) as u16 * 90
    }

    fn read_clipboard() -> Option<String> {
        with_worker_activity(|env, activity| {
            let text = env
                .call_method(
                    activity,
                    jni_str!("clipboardText"),
                    jni_sig!("()Ljava/lang/String;"),
                    &[],
                )?
                .l()?;
            if text.is_null() {
                return Ok(None);
            }
            Ok(Some(env.cast_local::<JString>(text)?.try_to_string(env)?))
        })
        .flatten()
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
                    jni_str!("android/view/WindowManager$LayoutParams"),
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
            for (key, value) in [(&subject_key, &title_j), (&text_key, &text_j)] {
                env.call_method(
                    &intent,
                    jni_str!("putExtra"),
                    jni_sig!("(Ljava/lang/String;Ljava/lang/String;)Landroid/content/Intent;"),
                    &[key.into(), value.into()],
                )?;
            }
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

    fn start_install(env: &mut Env, activity: &JObject, path: &str) -> jni::errors::Result<bool> {
        let path = env.new_string(path)?;
        let file = env.new_object(
            jni_str!("java/io/File"),
            jni_sig!("(Ljava/lang/String;)V"),
            &[(&path).into()],
        )?;
        let authority = env.new_string("org.hush.client.fileprovider")?;
        let uri = env
            .call_static_method(
                jni_str!("androidx/core/content/FileProvider"),
                jni_str!("getUriForFile"),
                jni_sig!(
                    "(Landroid/content/Context;Ljava/lang/String;Ljava/io/File;)Landroid/net/Uri;"
                ),
                &[activity.into(), (&authority).into(), (&file).into()],
            )?
            .l()?;
        let action = env
            .get_static_field(
                jni_str!("android/content/Intent"),
                jni_str!("ACTION_VIEW"),
                jni_sig!("Ljava/lang/String;"),
            )?
            .l()?;
        let intent = env.new_object(
            jni_str!("android/content/Intent"),
            jni_sig!("(Ljava/lang/String;)V"),
            &[(&action).into()],
        )?;
        let mime = env.new_string("application/vnd.android.package-archive")?;
        env.call_method(
            &intent,
            jni_str!("setDataAndType"),
            jni_sig!("(Landroid/net/Uri;Ljava/lang/String;)Landroid/content/Intent;"),
            &[(&uri).into(), (&mime).into()],
        )?;
        let flag = env.get_static_field(
            jni_str!("android/content/Intent"),
            jni_str!("FLAG_GRANT_READ_URI_PERMISSION"),
            jni_sig!("I"),
        )?;
        env.call_method(
            &intent,
            jni_str!("addFlags"),
            jni_sig!("(I)Landroid/content/Intent;"),
            &[flag.i()?.into()],
        )?;
        env.call_method(
            activity,
            jni_str!("startActivity"),
            jni_sig!("(Landroid/content/Intent;)V"),
            &[(&intent).into()],
        )?;
        Ok(true)
    }

    pub fn install_from_jni<'local>(
        mut env: EnvUnowned<'local>,
        activity: JObject<'local>,
        path: JString<'local>,
    ) -> bool {
        env.with_env(|env| -> jni::errors::Result<bool> {
            let path = path.try_to_string(env)?;
            start_install(env, &activity, &path)
        })
        .resolve::<jni::errors::LogErrorAndDefault>()
    }
}

#[unsafe(no_mangle)]
pub extern "Rust" fn android_main(app: slint::android::AndroidApp) {
    slint::android::init(app.clone()).expect("the hush Android platform starts");
    android::initialize(app);
    app_client::run().expect("the hush application starts");
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_hush_client_MainActivity_nativePermissions(
    _env: *mut std::ffi::c_void,
    _activity: *mut std::ffi::c_void,
    camera: jni::sys::jboolean,
    microphone: jni::sys::jboolean,
) {
    app_client::set_media_permission_state(camera, microphone);
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_hush_client_MainActivity_nativeDeepLink<'local>(
    env: jni::EnvUnowned<'local>,
    _activity: jni::objects::JObject<'local>,
    uri: jni::objects::JString<'local>,
) {
    android::push_deep_link(env, uri);
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_hush_client_MainActivity_installApk<'local>(
    env: jni::EnvUnowned<'local>,
    activity: jni::objects::JObject<'local>,
    path: jni::objects::JString<'local>,
) -> jni::sys::jboolean {
    android::install_from_jni(env, activity, path)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_hush_client_ScreenService_screenOpened(
    _env: *mut std::ffi::c_void,
    _service: *mut std::ffi::c_void,
) {
    app_client::phone_screen::opened();
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_hush_client_ScreenService_screenClosed(
    _env: *mut std::ffi::c_void,
    _service: *mut std::ffi::c_void,
) {
    app_client::phone_screen::closed();
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_hush_client_ScreenService_screenPicture<'local>(
    env: jni::EnvUnowned<'local>,
    _service: jni::objects::JObject<'local>,
    pixels: jni::objects::JByteBuffer<'local>,
    width: jni::sys::jint,
    height: jni::sys::jint,
    stride: jni::sys::jint,
) {
    android::screen_from_jni(env, pixels, [width, height, stride]);
}
