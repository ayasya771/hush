use crate::upright::{
    Plane, SensorPicture, choose_frame_rates, choose_size, turn_for_upright, upright_yuv_i420,
};
use crate::{screen_turn, sleep_interruptible, wants_back_camera};
use core_dsp::YuvI420Frame;
use ndk::media::image_reader::{AcquireResult, Image, ImageFormat, ImageReader};
use ndk::native_window::NativeWindow;
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

const PICTURES_IN_FLIGHT: i32 = 4;
const SILENCE_LIMIT: Duration = Duration::from_secs(3);
const REOPEN_AFTER: Duration = Duration::from_millis(400);
const READ_TURN_EVERY: Duration = Duration::from_millis(250);

const CAMERA_OK: c_int = 0;
const TEMPLATE_PREVIEW: c_int = 1;
const YUV_420_888: i32 = 0x23;

const CONTROL_AE_TARGET_FPS_RANGE: u32 = (1 << 16) + 5;
const CONTROL_AE_AVAILABLE_TARGET_FPS_RANGES: u32 = (1 << 16) + 20;
const LENS_FACING: u32 = (8 << 16) + 5;
const SCALER_AVAILABLE_STREAM_CONFIGURATIONS: u32 = (13 << 16) + 10;
const SENSOR_ORIENTATION: u32 = (14 << 16) + 14;

const FACES_USER: u8 = 0;
const FACES_AWAY: u8 = 1;

macro_rules! opaque {
    ($($name:ident),*) => {
        $(
            #[repr(C)]
            struct $name {
                _private: [u8; 0],
            }
        )*
    };
}

opaque!(
    ACameraManager,
    ACameraMetadata,
    ACameraDevice,
    ACaptureRequest,
    ACameraOutputTarget,
    ACaptureSessionOutput,
    ACaptureSessionOutputContainer,
    ACameraCaptureSession
);

#[repr(C)]
struct ACameraIdList {
    count: c_int,
    ids: *const *const c_char,
}

#[repr(C)]
struct MetadataEntry {
    tag: u32,
    kind: u8,
    count: u32,
    data: *const c_void,
}

#[repr(C)]
struct DeviceCallbacks {
    context: *mut c_void,
    on_disconnected: Option<extern "C" fn(*mut c_void, *mut ACameraDevice)>,
    on_error: Option<extern "C" fn(*mut c_void, *mut ACameraDevice, c_int)>,
    on_priority_changed: *const c_void,
}

#[repr(C)]
struct SessionCallbacks {
    context: *mut c_void,
    on_closed: Option<extern "C" fn(*mut c_void, *mut ACameraCaptureSession)>,
    on_ready: Option<extern "C" fn(*mut c_void, *mut ACameraCaptureSession)>,
    on_active: Option<extern "C" fn(*mut c_void, *mut ACameraCaptureSession)>,
}

#[link(name = "camera2ndk")]
unsafe extern "C" {
    fn ACameraManager_create() -> *mut ACameraManager;
    fn ACameraManager_delete(manager: *mut ACameraManager);
    fn ACameraManager_getCameraIdList(
        manager: *mut ACameraManager,
        list: *mut *mut ACameraIdList,
    ) -> c_int;
    fn ACameraManager_deleteCameraIdList(list: *mut ACameraIdList);
    fn ACameraManager_getCameraCharacteristics(
        manager: *mut ACameraManager,
        id: *const c_char,
        characteristics: *mut *mut ACameraMetadata,
    ) -> c_int;
    fn ACameraManager_openCamera(
        manager: *mut ACameraManager,
        id: *const c_char,
        callbacks: *mut DeviceCallbacks,
        device: *mut *mut ACameraDevice,
    ) -> c_int;
    fn ACameraMetadata_getConstEntry(
        metadata: *const ACameraMetadata,
        tag: u32,
        entry: *mut MetadataEntry,
    ) -> c_int;
    fn ACameraMetadata_free(metadata: *mut ACameraMetadata);
    fn ACameraDevice_close(device: *mut ACameraDevice) -> c_int;
    fn ACameraDevice_createCaptureRequest(
        device: *const ACameraDevice,
        template: c_int,
        request: *mut *mut ACaptureRequest,
    ) -> c_int;
    fn ACameraDevice_createCaptureSession(
        device: *mut ACameraDevice,
        outputs: *const ACaptureSessionOutputContainer,
        callbacks: *const SessionCallbacks,
        session: *mut *mut ACameraCaptureSession,
    ) -> c_int;
    fn ACaptureSessionOutputContainer_create(
        container: *mut *mut ACaptureSessionOutputContainer,
    ) -> c_int;
    fn ACaptureSessionOutputContainer_free(container: *mut ACaptureSessionOutputContainer);
    fn ACaptureSessionOutputContainer_add(
        container: *mut ACaptureSessionOutputContainer,
        output: *const ACaptureSessionOutput,
    ) -> c_int;
    fn ACaptureSessionOutput_create(
        window: *mut c_void,
        output: *mut *mut ACaptureSessionOutput,
    ) -> c_int;
    fn ACaptureSessionOutput_free(output: *mut ACaptureSessionOutput);
    fn ACameraOutputTarget_create(
        window: *mut c_void,
        target: *mut *mut ACameraOutputTarget,
    ) -> c_int;
    fn ACameraOutputTarget_free(target: *mut ACameraOutputTarget);
    fn ACaptureRequest_addTarget(
        request: *mut ACaptureRequest,
        target: *const ACameraOutputTarget,
    ) -> c_int;
    fn ACaptureRequest_setEntry_i32(
        request: *mut ACaptureRequest,
        tag: u32,
        count: u32,
        data: *const i32,
    ) -> c_int;
    fn ACaptureRequest_free(request: *mut ACaptureRequest);
    fn ACameraCaptureSession_setRepeatingRequest(
        session: *mut ACameraCaptureSession,
        callbacks: *mut c_void,
        count: c_int,
        requests: *mut *mut ACaptureRequest,
        sequence_id: *mut c_int,
    ) -> c_int;
    fn ACameraCaptureSession_stopRepeating(session: *mut ACameraCaptureSession) -> c_int;
    fn ACameraCaptureSession_close(session: *mut ACameraCaptureSession);
}

#[derive(Default)]
struct News {
    picture: bool,
    lost: bool,
}

#[derive(Default)]
struct Wake {
    news: Mutex<News>,
    changed: Condvar,
}

impl Wake {
    fn tell(&self, update: impl FnOnce(&mut News)) {
        if let Ok(mut news) = self.news.lock() {
            update(&mut news);
            self.changed.notify_one();
        }
    }

    fn wait(&self, limit: Duration) -> News {
        let Ok(news) = self.news.lock() else {
            return News {
                picture: false,
                lost: true,
            };
        };
        let waited = self
            .changed
            .wait_timeout_while(news, limit, |news| !news.picture && !news.lost);
        match waited {
            Ok((mut news, _)) => News {
                picture: std::mem::take(&mut news.picture),
                lost: news.lost,
            },
            Err(_) => News {
                picture: false,
                lost: true,
            },
        }
    }
}

extern "C" fn camera_lost(context: *mut c_void, _device: *mut ACameraDevice) {
    let wake = unsafe { &*context.cast::<Wake>() };
    wake.tell(|news| news.lost = true);
}

extern "C" fn camera_failed(context: *mut c_void, device: *mut ACameraDevice, _error: c_int) {
    camera_lost(context, device);
}

extern "C" fn session_changed(_context: *mut c_void, _session: *mut ACameraCaptureSession) {}

struct Manager(*mut ACameraManager);

impl Drop for Manager {
    fn drop(&mut self) {
        unsafe { ACameraManager_delete(self.0) };
    }
}

struct Characteristics(*mut ACameraMetadata);

impl Characteristics {
    fn read(manager: &Manager, id: &CStr) -> Option<Self> {
        let mut metadata = ptr::null_mut();
        let status = unsafe {
            ACameraManager_getCameraCharacteristics(manager.0, id.as_ptr(), &mut metadata)
        };
        (status == CAMERA_OK && !metadata.is_null()).then_some(Self(metadata))
    }

    fn values<T: Copy>(&self, tag: u32) -> Vec<T> {
        let mut entry = MetadataEntry {
            tag: 0,
            kind: 0,
            count: 0,
            data: ptr::null(),
        };
        let status = unsafe { ACameraMetadata_getConstEntry(self.0, tag, &mut entry) };
        if status != CAMERA_OK || entry.data.is_null() || entry.count == 0 {
            return Vec::new();
        }
        unsafe { std::slice::from_raw_parts(entry.data.cast::<T>(), entry.count as usize) }.to_vec()
    }
}

impl Drop for Characteristics {
    fn drop(&mut self) {
        unsafe { ACameraMetadata_free(self.0) };
    }
}

struct Choice {
    id: CString,
    faces_user: bool,
    sensor_turn: u16,
    size: (i32, i32),
    frame_rates: Option<[i32; 2]>,
}

fn camera_ids(manager: &Manager) -> Vec<CString> {
    let mut list = ptr::null_mut();
    let status = unsafe { ACameraManager_getCameraIdList(manager.0, &mut list) };
    if status != CAMERA_OK || list.is_null() {
        return Vec::new();
    }
    unsafe {
        let count = (*list).count.max(0) as usize;
        let ids = (0..count)
            .map(|i| CStr::from_ptr(*(*list).ids.add(i)).to_owned())
            .collect();
        ACameraManager_deleteCameraIdList(list);
        ids
    }
}

pub(crate) fn has_both_sides() -> bool {
    let manager = Manager(unsafe { ACameraManager_create() });
    if manager.0.is_null() {
        return false;
    }
    let ids = camera_ids(&manager);
    let sides: Vec<u8> = ids
        .iter()
        .filter_map(|id| Characteristics::read(&manager, id))
        .filter_map(|about| about.values::<u8>(LENS_FACING).first().copied())
        .collect();
    sides.contains(&FACES_USER) && sides.contains(&FACES_AWAY)
}

fn choose_camera(manager: &Manager, wants_back: bool) -> Option<Choice> {
    camera_ids(manager)
        .into_iter()
        .filter_map(|id| {
            let about = Characteristics::read(manager, &id)?;
            let facing = about.values::<u8>(LENS_FACING).first().copied()?;
            let configurations = about.values::<i32>(SCALER_AVAILABLE_STREAM_CONFIGURATIONS);
            let turn = about.values::<i32>(SENSOR_ORIENTATION).first().copied();
            let rates = about.values::<i32>(CONTROL_AE_AVAILABLE_TARGET_FPS_RANGES);
            let preference = match (facing, wants_back) {
                (FACES_USER, false) | (FACES_AWAY, true) => 0,
                (FACES_USER | FACES_AWAY, _) => 2,
                _ => 1,
            };
            let choice = Choice {
                id,
                faces_user: facing == FACES_USER,
                sensor_turn: turn.unwrap_or(0).rem_euclid(360) as u16,
                size: choose_size(&configurations, YUV_420_888),
                frame_rates: choose_frame_rates(&rates),
            };
            Some((preference, choice))
        })
        .min_by_key(|&(preference, _)| preference)
        .map(|(_, choice)| choice)
}

struct PhoneCamera {
    session: *mut ACameraCaptureSession,
    device: *mut ACameraDevice,
    request: *mut ACaptureRequest,
    target: *mut ACameraOutputTarget,
    outputs: *mut ACaptureSessionOutputContainer,
    output: *mut ACaptureSessionOutput,
    reader: ImageReader,
    _window: NativeWindow,
    manager: Manager,
    wake: Arc<Wake>,
    faces_user: bool,
    sensor_turn: u16,
}

impl PhoneCamera {
    fn open(wants_back: bool) -> Option<Self> {
        let manager = Manager(unsafe { ACameraManager_create() });
        if manager.0.is_null() {
            return None;
        }
        let choice = choose_camera(&manager, wants_back)?;
        let wake = Arc::new(Wake::default());
        let mut reader = ImageReader::new(
            choice.size.0,
            choice.size.1,
            ImageFormat::YUV_420_888,
            PICTURES_IN_FLIGHT,
        )
        .ok()?;
        let told = Arc::clone(&wake);
        reader
            .set_image_listener(Box::new(move |_| told.tell(|news| news.picture = true)))
            .ok()?;
        let window = reader.window().ok()?;
        let mut camera = Self {
            session: ptr::null_mut(),
            device: ptr::null_mut(),
            request: ptr::null_mut(),
            target: ptr::null_mut(),
            outputs: ptr::null_mut(),
            output: ptr::null_mut(),
            reader,
            _window: window.clone(),
            manager,
            wake,
            faces_user: choice.faces_user,
            sensor_turn: choice.sensor_turn,
        };
        camera
            .begin(&choice, window.ptr().as_ptr().cast())
            .then_some(camera)
    }

    fn begin(&mut self, choice: &Choice, window: *mut c_void) -> bool {
        let context = Arc::as_ptr(&self.wake).cast_mut().cast::<c_void>();
        let mut device_callbacks = DeviceCallbacks {
            context,
            on_disconnected: Some(camera_lost),
            on_error: Some(camera_failed),
            on_priority_changed: ptr::null(),
        };
        let session_callbacks = SessionCallbacks {
            context,
            on_closed: Some(session_changed),
            on_ready: Some(session_changed),
            on_active: Some(session_changed),
        };
        unsafe {
            ACameraManager_openCamera(
                self.manager.0,
                choice.id.as_ptr(),
                &mut device_callbacks,
                &mut self.device,
            ) == CAMERA_OK
                && ACaptureSessionOutputContainer_create(&mut self.outputs) == CAMERA_OK
                && ACaptureSessionOutput_create(window, &mut self.output) == CAMERA_OK
                && ACaptureSessionOutputContainer_add(self.outputs, self.output) == CAMERA_OK
                && ACameraDevice_createCaptureRequest(
                    self.device,
                    TEMPLATE_PREVIEW,
                    &mut self.request,
                ) == CAMERA_OK
                && ACameraOutputTarget_create(window, &mut self.target) == CAMERA_OK
                && ACaptureRequest_addTarget(self.request, self.target) == CAMERA_OK
                && self.set_frame_rates(choice.frame_rates)
                && ACameraDevice_createCaptureSession(
                    self.device,
                    self.outputs,
                    &session_callbacks,
                    &mut self.session,
                ) == CAMERA_OK
                && ACameraCaptureSession_setRepeatingRequest(
                    self.session,
                    ptr::null_mut(),
                    1,
                    &mut self.request,
                    ptr::null_mut(),
                ) == CAMERA_OK
        }
    }

    fn set_frame_rates(&self, rates: Option<[i32; 2]>) -> bool {
        if let Some(rates) = rates {
            unsafe {
                ACaptureRequest_setEntry_i32(
                    self.request,
                    CONTROL_AE_TARGET_FPS_RANGE,
                    2,
                    rates.as_ptr(),
                );
            }
        }
        true
    }

    fn newest(&self) -> Option<Image> {
        match self.reader.acquire_latest_image().ok()? {
            AcquireResult::Image(image) => Some(image),
            _ => None,
        }
    }

    fn upright(
        &self,
        image: &Image,
        screen_turn: u16,
        long_side: usize,
        short_side: usize,
    ) -> Option<YuvI420Frame> {
        let shown = image.crop_rect().ok()?;
        let plane = |index: i32| -> Option<Plane<'_>> {
            Some(Plane {
                data: image.plane_data(index).ok()?,
                row_stride: image.plane_row_stride(index).ok()? as usize,
                pixel_stride: image.plane_pixel_stride(index).ok()? as usize,
            })
        };
        let picture = SensorPicture {
            left: shown.left.max(0) as usize & !1,
            top: shown.top.max(0) as usize & !1,
            width: (shown.right - shown.left).max(0) as usize & !1,
            height: (shown.bottom - shown.top).max(0) as usize & !1,
            y: plane(0)?,
            u: plane(1)?,
            v: plane(2)?,
        };
        let turn = turn_for_upright(self.sensor_turn, screen_turn, self.faces_user);
        upright_yuv_i420(&picture, turn, long_side, short_side)
    }
}

impl Drop for PhoneCamera {
    fn drop(&mut self) {
        unsafe {
            if !self.session.is_null() {
                ACameraCaptureSession_stopRepeating(self.session);
                ACameraCaptureSession_close(self.session);
            }
            if !self.device.is_null() {
                ACameraDevice_close(self.device);
            }
            if !self.request.is_null() {
                ACaptureRequest_free(self.request);
            }
            if !self.target.is_null() {
                ACameraOutputTarget_free(self.target);
            }
            if !self.outputs.is_null() {
                ACaptureSessionOutputContainer_free(self.outputs);
            }
            if !self.output.is_null() {
                ACaptureSessionOutput_free(self.output);
            }
        }
    }
}

pub(crate) fn run(
    latest: &Mutex<Option<YuvI420Frame>>,
    wanted: &Mutex<(usize, usize, u8)>,
    active: &AtomicBool,
    stop: &AtomicBool,
) {
    while !stop.load(Ordering::Relaxed) {
        let wants_back = wants_back_camera();
        if let Some(camera) = PhoneCamera::open(wants_back) {
            film(&camera, latest, wanted, active, || {
                stop.load(Ordering::Relaxed) || wants_back_camera() != wants_back
            });
            active.store(false, Ordering::Relaxed);
        }
        if wants_back_camera() == wants_back {
            sleep_interruptible(REOPEN_AFTER, stop);
        }
    }
}

fn film(
    camera: &PhoneCamera,
    latest: &Mutex<Option<YuvI420Frame>>,
    wanted: &Mutex<(usize, usize, u8)>,
    active: &AtomicBool,
    is_done: impl Fn() -> bool,
) {
    let mut last_news = Instant::now();
    let mut pacer = crate::PicturePacer::new();
    let mut turn = screen_turn();
    let mut turn_read = Instant::now();
    while !is_done() && last_news.elapsed() < SILENCE_LIMIT {
        let news = camera.wake.wait(Duration::from_millis(40));
        if news.lost {
            return;
        }
        if !news.picture {
            continue;
        }
        let now = Instant::now();
        last_news = now;
        if now.duration_since(turn_read) >= READ_TURN_EVERY {
            turn = screen_turn();
            turn_read = now;
        }
        let Some(image) = camera.newest() else {
            continue;
        };
        let (long_side, short_side, fps) = wanted.lock().map(|g| *g).unwrap_or((640, 360, 30));
        if !pacer.accept(now, fps.max(15), false) {
            continue;
        }
        if let Some(frame) = camera.upright(&image, turn, long_side, short_side) {
            if let Ok(mut slot) = latest.lock() {
                *slot = Some(frame);
            }
            active.store(true, Ordering::Relaxed);
        }
    }
}
