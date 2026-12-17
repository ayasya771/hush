#![cfg(target_os = "android")]

mod android {
    use android_activity::AndroidApp;
    use jni::jni_sig;
    use jni::jni_str;
    use jni::objects::{JObject, JString};
    use jni::refs::Global;
    use jni::{Env, EnvUnowned};
    use std::path::Path;
    use std::sync::OnceLock;
    use std::sync::mpsc;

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
        app_client::set_android_update(android_fetch, android_download, install_apk);
    }

    fn with_activity<F>(action: F)
    where
        F: FnOnce(&mut Env, &JObject) -> jni::errors::Result<()> + Send + 'static,
    {
        let Some(app) = APP.get() else {
            return;
        };
        let vm = app.vm_as_ptr() as usize;
        let activity = app.activity_as_ptr() as usize;
        app.run_on_java_main_thread(Box::new(move || {
            run_with_activity(vm, activity, action);
        }));
    }

    fn run_with_activity<F>(vm: usize, activity: usize, action: F)
    where
        F: FnOnce(&mut Env, &JObject) -> jni::errors::Result<()>,
    {
        let vm = unsafe { jni::JavaVM::from_raw(vm as _) };
        let _ = vm.attach_current_thread(|env| {
            let raw: jni::sys::jobject = activity as _;
            let activity = unsafe { env.as_cast_raw::<Global<JObject<'static>>>(&raw)? };
            action(env, activity.as_ref())
        });
    }

    fn with_worker_activity<F, R>(action: F) -> Option<R>
    where
        F: FnOnce(&mut Env, &JObject) -> jni::errors::Result<R>,
    {
        let app = APP.get()?;
        let vm = unsafe { jni::JavaVM::from_raw(app.vm_as_ptr() as _) };
        vm.attach_current_thread(|env| -> jni::errors::Result<R> {
            let raw: jni::sys::jobject = app.activity_as_ptr() as _;
            let activity = unsafe { env.as_cast_raw::<Global<JObject<'static>>>(&raw)? };
            action(env, activity.as_ref())
        })
        .ok()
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
            let body = env.cast_local::<JString>(body)?;
            Ok(Some(body.try_to_string(env)?))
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
        let Some(app) = APP.get() else {
            return false;
        };
        let path = path.to_string_lossy().into_owned();
        let (tx, rx) = mpsc::channel();
        let vm = app.vm_as_ptr() as usize;
        let activity = app.activity_as_ptr() as usize;
        app.run_on_java_main_thread(Box::new(move || {
            let mut started = false;
            run_with_activity(vm, activity, |env, activity| {
                let path = env.new_string(&path)?;
                started = env
                    .call_method(
                        activity,
                        jni_str!("installApk"),
                        jni_sig!("(Ljava/lang/String;)Z"),
                        &[(&path).into()],
                    )?
                    .z()?;
                Ok(())
            });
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
pub extern "system" fn Java_org_hush_client_MainActivity_installApk<'local>(
    env: jni::EnvUnowned<'local>,
    activity: jni::objects::JObject<'local>,
    path: jni::objects::JString<'local>,
) -> jni::sys::jboolean {
    android::install_from_jni(env, activity, path)
}
