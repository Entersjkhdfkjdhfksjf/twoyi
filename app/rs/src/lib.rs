// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use jni::objects::JValue;
use jni::sys::{jclass, jfloat, jint, jobject, JNI_ERR, jstring};
use jni::JNIEnv;
use jni::{JavaVM, NativeMethod};
use log::{error, info, Level, debug};
use ndk_sys;
use std::ffi::c_void;

use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use android_logger::Config;

use std::fs::{self, File};
use std::io::Write;
use std::os::unix::net::{SocketAddr, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

#[cfg(target_os = "android")]
use std::os::android::net::SocketAddrExt;
#[cfg(target_os = "linux")]
use std::os::linux::net::SocketAddrExt;

mod erofs;
mod gfx_bridge;
mod hal_server;
mod input;
mod renderer_bindings;

/// ## Examples
/// ```
/// let method:NativeMethod = jni_method!(native_method, "(Ljava/lang/String;)V");
/// ```
macro_rules! jni_method {
    ( $name: tt, $method:tt, $signature:expr ) => {{
        jni::NativeMethod {
            name: jni::strings::JNIString::from(stringify!($name)),
            sig: jni::strings::JNIString::from($signature),
            fn_ptr: $method as *mut c_void,
        }
    }};
}

static RENDERER_STARTED: AtomicBool = AtomicBool::new(false);

fn notify_boot_completed() {
    if let Ok(addr) = SocketAddr::from_abstract_name(b"TWOYI_SOCK") {
        if let Ok(mut stream) = UnixStream::connect_addr(&addr) {
            let _ = stream.write_all(b"BOOT_COMPLETED");
        }
    }
}

fn check_a13_boot_completed(rootfs: &Path) -> bool {
    let prop_dir = rootfs.join("dev/__properties__");
    if let Ok(entries) = fs::read_dir(prop_dir) {
        for entry in entries.flatten() {
            if let Ok(bytes) = fs::read(entry.path()) {
                // Bionic property_area stores property name right after prop_info(serial[4]+value[92]).
                // Match "\0boot_completed\0" and check value byte at -92 is '1'.
                let needle = b"\0boot_completed\0";
                if let Some(pos) = bytes.windows(needle.len()).position(|w| w == needle) {
                    if pos >= 92 && bytes[pos - 92] == b'1' && bytes[pos - 91] == 0 {
                        return true;
                    }
                }
            }
        }
    }
    false
}

#[no_mangle]
pub fn extract_erofs(
    env: JNIEnv,
    _clz: jclass,
    image_path: jstring,
    dest_dir: jstring,
) -> jni::sys::jboolean {
    let img: String = match env.get_string(image_path.into()) {
        Ok(s) => s.into(),
        Err(_) => return 0,
    };
    let dst: String = match env.get_string(dest_dir.into()) {
        Ok(s) => s.into(),
        Err(_) => return 0,
    };
    match erofs::extract_erofs_file(Path::new(&img), Path::new(&dst)) {
        Ok(()) => 1,
        Err(e) => {
            error!("extract_erofs failed: {}", e);
            0
        }
    }
}

#[no_mangle]
pub fn renderer_init(
    env: JNIEnv,
    _clz: jclass,
    surface: jobject,
    loader: jstring,
    xdpi: jfloat,
    ydpi: jfloat,
    fps: jint,
) {
    debug!("renderer_init");
    let window = unsafe { ndk_sys::ANativeWindow_fromSurface(env.get_native_interface(), surface) };

    let window = match std::ptr::NonNull::new(window) {
        Some(x) => x,
        None => {
            error!("ANativeWindow_fromSurface was null!");
            return;
        }
    };

    let window = unsafe { ndk::native_window::NativeWindow::from_ptr(window) };

    let width = window.width();
    let height = window.height();

    info!(
        "renderer_init width: {}, height: {}, fps: {}",
        width, height, fps
    );

    if RENDERER_STARTED.compare_exchange(false, true, 
        Ordering::Acquire, Ordering::Relaxed).is_err() {
        let win = window.ptr().as_ptr() as *mut c_void;
        unsafe {
            renderer_bindings::setNativeWindow(win);
            renderer_bindings::resetSubWindow(win, 0, 0, width, height, width, height, 1.0, 0.0);
        }
    } else {
        input::start_input_system(width, height);

        thread::spawn(move || {
            let win = window.ptr().as_ptr() as *mut c_void;
            info!("win: {:#?}", win);
            unsafe {
                renderer_bindings::startOpenGLRenderer(
                    win,
                    width,
                    height,
                    xdpi as i32,
                    ydpi as i32,
                    fps as i32,
                );
            }
        });

        let loader_path: String = env.get_string(loader.into()).unwrap().into();
        let working_dir = "/data/data/io.twoyi/rootfs";
        let rootfs_path = Path::new(working_dir);
        let log_path = "/data/data/io.twoyi/log.txt";
        let outputs = File::create(log_path).unwrap();
        let errors = outputs.try_clone().unwrap();

        let is_a13 = !rootfs_path.join("init").exists() && rootfs_path.join("system/bin/init").exists();
        if is_a13 {
            if let Err(e) = hal_server::start_hal_server() {
                error!("start_hal_server failed: {}", e);
            }
            let dpi = (xdpi.max(120.0)) as u32;
            let cfg = gfx_bridge::DisplayConfig {
                width: width as u32,
                height: height as u32,
                dpi,
                fps: fps as u32,
            };
            if let Err(e) = gfx_bridge::start_gfx_bridge(
                rootfs_path.join("gfxstream-vulkan"),
                rootfs_path.join("opengles"),
                cfg,
            ) {
                error!("start_gfx_bridge failed: {}", e);
            }

            let cmdline = format!(
                "androidboot.hardware=twoyi ro.twoyi.display.width={} ro.twoyi.display.height={} ro.twoyi.display.dpi={} ro.twoyi.display.refresh={} debug.twoyi.hwc.layers=0\n",
                width, height, dpi, fps
            );
            let _ = fs::write(rootfs_path.join("dev/.cmdline"), cmdline);

            let native_dir = Path::new(&loader_path)
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("/data/data/io.twoyi"));
            let supervisor = native_dir.join("libtwoyi_supervisor.so");
            let a13_loader = native_dir.join("libtwoyi_loader.so");

            let _ = Command::new(supervisor)
                .arg(working_dir)
                .arg(a13_loader)
                .arg("/system/bin/init")
                .arg("second_stage")
                .current_dir(working_dir)
                .stdout(Stdio::from(outputs))
                .stderr(Stdio::from(errors))
                .spawn();

            thread::spawn(move || {
                let watch_root = PathBuf::from(working_dir);
                for _ in 0..240 {
                    if check_a13_boot_completed(&watch_root) {
                        notify_boot_completed();
                        break;
                    }
                    thread::sleep(Duration::from_millis(500));
                }
            });
        } else {
            let _ = Command::new("./init")
                .current_dir(working_dir)
                .env("TYLOADER", loader_path)
                .stdout(Stdio::from(outputs))
                .stderr(Stdio::from(errors))
                .spawn();
        }
    }
}

#[no_mangle]
pub fn renderer_reset_window(
    env: JNIEnv,
    _clz: jclass,
    surface: jobject,
    _top: jint,
    _left: jint,
    _width: jint,
    _height: jint,
) {
    debug!("reset_window");
    unsafe {
        let window = ndk_sys::ANativeWindow_fromSurface(env.get_native_interface(), surface);
        renderer_bindings::resetSubWindow(window as *mut c_void, 0, 0, _width, _height, _width, _height, 1.0, 0.0);
    }
}

#[no_mangle]
pub fn renderer_remove_window(env: JNIEnv, _clz: jclass, surface: jobject) {
    debug!("renderer_remove_window");

    unsafe {
        let window = ndk_sys::ANativeWindow_fromSurface(env.get_native_interface(), surface);
        renderer_bindings::removeSubWindow(window as *mut c_void);
    }
}

#[no_mangle]
pub fn handle_touch(env: JNIEnv, _clz: jclass, event: jobject) {
    // TODO: cache the field id.
    let ptr = env.get_field(event, "mNativePtr", "J").unwrap();

    if let JValue::Long(p) = ptr {
        let ev = unsafe {
            let nonptr =
            std::ptr::NonNull::new(std::mem::transmute::<i64, *mut ndk_sys::AInputEvent>(p))
                .unwrap();
            ndk::event::MotionEvent::from_ptr(nonptr)
        };
        input::handle_touch(ev)
    }
}

pub fn send_key_code(_env: JNIEnv, _clz: jclass, keycode: jint) {
    debug!("send key code!");
    input::send_key_code(keycode);
}

unsafe fn register_natives(jvm: &JavaVM, class_name: &str, methods: &[NativeMethod]) -> jint {
    let env: JNIEnv = jvm.get_env().unwrap();
    let jni_version = env.get_version().unwrap();
    let version: jint = jni_version.into();

    debug!("JNI Version : {:#?} ", jni_version);

    let clazz = match env.find_class(class_name) {
        Ok(clazz) => clazz,
        Err(e) => {
            error!("java class not found : {:?}", e);
            return JNI_ERR;
        }
    };
    debug!("clazz: {:#?}", clazz);

    let result = env.register_native_methods(clazz, &methods);

    if result.is_ok() {
        debug!("register_natives : succeed");
        version
    } else {
        error!("register_natives : failed ");
        JNI_ERR
    }
}

#[no_mangle]
#[allow(non_snake_case)]
unsafe fn JNI_OnLoad(jvm: JavaVM, _reserved: *mut c_void) -> jint {
    android_logger::init_once(
        Config::default()
            .with_min_level(Level::Info)
            .with_tag("CLIENT_EGL"),
    );

    debug!("JNI_OnLoad");

    let class_name: &str = "io/twoyi/Renderer";
    let jni_methods = [
        jni_method!(init, renderer_init, "(Landroid/view/Surface;Ljava/lang/String;FFI)V"),
        jni_method!(
            resetWindow,
            renderer_reset_window,
            "(Landroid/view/Surface;IIII)V"
        ),
        jni_method!(
            removeWindow,
            renderer_remove_window,
            "(Landroid/view/Surface;)V"
        ),
        jni_method!(handleTouch, handle_touch, "(Landroid/view/MotionEvent;)V"),
        jni_method!(sendKeycode, send_key_code, "(I)V"),
        jni_method!(
            extractErofs,
            extract_erofs,
            "(Ljava/lang/String;Ljava/lang/String;)Z"
        ),
    ];

    register_natives(&jvm, class_name, jni_methods.as_ref())
}
