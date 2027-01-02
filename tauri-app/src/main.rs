// 群星终端安全软件 Tauri 前端宿主。
// 通过命名管道与 C++ Windows 服务通信，协议为 4 字节小端长度前缀 + UTF-8 JSON 帧。
// 与 src/av_ipc.cpp::WriteIpcFrame / ReadIpcFrame 保持一致。

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde_json::{json, Value};
use std::collections::HashMap;
use std::ffi::{c_void, OsStr};
use std::os::windows::ffi::OsStrExt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter, State, Window};

const PIPE_NAME: &str = r"\\.\pipe\StarlingsEndpointSecurityControl";
const BUILD_VERSION: &str = "1002";
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const OPEN_EXISTING: u32 = 3;
const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
const ERROR_IO_PENDING: u32 = 997;
const WAIT_OBJECT_0: u32 = 0;
const WAIT_TIMEOUT: u32 = 258;
const INFINITE: u32 = 0xFFFF_FFFF;
const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_ELEVATION_CLASS: u32 = 20;
const SW_SHOWNORMAL: i32 = 1;
const MAX_FRAME: usize = 4 * 1024 * 1024;

#[repr(C)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    h_event: *mut c_void,
}

impl Overlapped {
    fn new() -> Self {
        Self { internal: 0, internal_high: 0, offset: 0, offset_high: 0, h_event: std::ptr::null_mut() }
    }
}

extern "system" {
    fn CreateFileW(
        lp_file_name: *const u16,
        desired_access: u32,
        share_mode: u32,
        security_attributes: *mut c_void,
        creation_disposition: u32,
        flags_and_attributes: u32,
        template_file: *mut c_void,
    ) -> *mut c_void;
    fn WaitNamedPipeW(lp_named_pipe_name: *const u16, timeout: u32) -> i32;
    fn ReadFile(
        h_file: *mut c_void,
        lp_buffer: *mut c_void,
        number_of_bytes_to_read: u32,
        lp_number_of_bytes_read: *mut u32,
        lp_overlapped: *mut Overlapped,
    ) -> i32;
    fn WriteFile(
        h_file: *mut c_void,
        lp_buffer: *const c_void,
        number_of_bytes_to_write: u32,
        lp_number_of_bytes_written: *mut u32,
        lp_overlapped: *mut Overlapped,
    ) -> i32;
    fn GetOverlappedResult(
        h_file: *mut c_void,
        lp_overlapped: *mut Overlapped,
        lp_number_of_bytes_transferred: *mut u32,
        b_wait: i32,
    ) -> i32;
    fn CancelIoEx(h_file: *mut c_void, lp_overlapped: *mut Overlapped) -> i32;
    fn CreateEventW(attributes: *mut c_void, manual_reset: i32, initial_state: i32, name: *const u16) -> *mut c_void;
    fn WaitForMultipleObjects(count: u32, handles: *const *mut c_void, wait_all: i32, timeout: u32) -> u32;
    fn WaitForSingleObject(handle: *mut c_void, timeout: u32) -> u32;
    fn CloseHandle(handle: *mut c_void) -> i32;
    fn ResetEvent(h_event: *mut c_void) -> i32;
    fn GetLastError() -> u32;
    fn GetCurrentProcess() -> *mut c_void;
    fn OpenProcessToken(process: *mut c_void, desired_access: u32, token_handle: *mut *mut c_void) -> i32;
    fn GetTokenInformation(
        token_handle: *mut c_void,
        token_information_class: u32,
        token_information: *mut c_void,
        token_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
    fn ShellExecuteW(
        hwnd: *mut c_void,
        lp_operation: *const u16,
        lp_file: *const u16,
        lp_parameters: *const u16,
        lp_directory: *const u16,
        n_show_cmd: i32,
    ) -> *mut c_void;
    fn MessageBoxW(hwnd: *mut c_void, lp_text: *const u16, lp_caption: *const u16, u_type: u32) -> i32;
    fn CreateMutexW(lp_mutex_attributes: *mut c_void, b_initial_owner: i32, lp_name: *const u16) -> *mut c_void;
}

#[link(name = "user32")]
extern "system" {
    fn FindWindowW(lp_class_name: *const u16, lp_window_name: *const u16) -> *mut c_void;
    fn ShowWindow(h_wnd: *mut c_void, n_cmd_show: i32) -> i32;
    fn SetForegroundWindow(h_wnd: *mut c_void) -> i32;
}

const ERROR_ALREADY_EXISTS: u32 = 183;
const SW_RESTORE: i32 = 9;

fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

fn invalid_handle() -> *mut c_void {
    usize::MAX as *mut c_void
}

fn is_elevated() -> bool {
    unsafe {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation: i32 = 0;
        let mut ret: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TOKEN_ELEVATION_CLASS,
            &mut elevation as *mut i32 as *mut c_void,
            std::mem::size_of::<i32>() as u32,
            &mut ret,
        );
        CloseHandle(token);
        ok != 0 && elevation != 0
    }
}

fn show_message(text: &str) {
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            wide(text).as_ptr(),
            wide("群星终端安全软件 StarlingsEndpointSecurity").as_ptr(),
            0x0000_0010,
        );
    }
}

fn self_elevate() -> bool {
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(_) => return false,
    };
    let exe_w = wide(exe.to_string_lossy().as_ref());
    let op_w = wide("runas");
    let arg_w = wide("--elevated");
    unsafe {
        let result = ShellExecuteW(
            std::ptr::null_mut(),
            op_w.as_ptr(),
            exe_w.as_ptr(),
            arg_w.as_ptr(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        );
        result as usize > 32
    }
}

struct ServiceState {
    handle: Mutex<Option<usize>>,
    stop_event: usize,
    reader_started: AtomicBool,
    write_lock: Mutex<()>,
    responses: Mutex<HashMap<u64, Value>>,
    cv: Condvar,
    next_id: AtomicU64,
    app: Mutex<Option<AppHandle>>,
}

unsafe impl Send for ServiceState {}
unsafe impl Sync for ServiceState {}

impl ServiceState {
    fn new() -> Self {
        unsafe {
            Self {
                handle: Mutex::new(None),
                stop_event: CreateEventW(std::ptr::null_mut(), 1, 0, std::ptr::null()) as usize,
                reader_started: AtomicBool::new(false),
                write_lock: Mutex::new(()),
                responses: Mutex::new(HashMap::new()),
                cv: Condvar::new(),
                next_id: AtomicU64::new(1),
                app: Mutex::new(None),
            }
        }
    }

    fn connected(&self) -> bool {
        self.handle.lock().unwrap().is_some()
    }

    fn connect(&self, timeout: Duration) -> bool {
        if self.connected() {
            return true;
        }
        let pipe_w = wide(PIPE_NAME);
        let deadline = Instant::now() + timeout;
        loop {
            unsafe {
                let h = CreateFileW(
                    pipe_w.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    std::ptr::null_mut(),
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED,
                    std::ptr::null_mut(),
                );
                if h != invalid_handle() && !h.is_null() {
                    ResetEvent(self.stop_event as *mut c_void);
                    *self.handle.lock().unwrap() = Some(h as usize);
                    self.reader_started.store(true, Ordering::SeqCst);
                    let state_addr = self as *const ServiceState as usize;
                    std::thread::spawn(move || {
                        reader_loop(&*(state_addr as *const ServiceState));
                    });
                    return true;
                }
                let err = GetLastError();
                if err != 231 && err != 2 {
                    return false;
                }
                WaitNamedPipeW(pipe_w.as_ptr(), 200);
                if Instant::now() >= deadline {
                    return false;
                }
            }
        }
    }

    fn disconnect(&self) {
        unsafe {
            set_event_compat(self.stop_event as *mut c_void);
        }
        if let Some(h) = self.handle.lock().unwrap().take() {
            unsafe { CloseHandle(h as *mut c_void); }
        }
        self.reader_started.store(false, Ordering::SeqCst);
        self.responses.lock().unwrap().clear();
        self.cv.notify_all();
    }

    fn request(&self, cmd: &str, args: Value, timeout: Duration) -> Result<Value, String> {
        if !self.connect(Duration::from_millis(2000)) {
            return Err("无法连接到 StarlingsEndpointSecurity 服务，请确认服务已启动且本程序以管理员权限运行".to_string());
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut body = args.as_object().cloned().unwrap_or_default();
        body.insert("cmd".to_string(), Value::String(cmd.to_string()));
        body.insert("id".to_string(), json!(id));
        let frame_body = serde_json::to_vec(&Value::Object(body)).map_err(|e| e.to_string())?;
        {
            let _guard = self.write_lock.lock().unwrap();
            let handle = self.handle.lock().unwrap();
            let h = match *handle {
                Some(h) => h as *mut c_void,
                None => return Err("服务连接已断开".to_string()),
            };
            if !unsafe { write_frame(h, &frame_body) } {
                drop(handle);
                self.disconnect();
                return Err("向服务发送命令失败".to_string());
            }
        }
        let deadline = Instant::now() + timeout;
        let mut responses = self.responses.lock().unwrap();
        while !responses.contains_key(&id) {
            let now = Instant::now();
            if now >= deadline {
                return Err("等待服务响应超时".to_string());
            }
            let (guard, result) = self.cv.wait_timeout(responses, deadline - now).unwrap();
            responses = guard;
            if result.timed_out() && !responses.contains_key(&id) {
                return Err("等待服务响应超时".to_string());
            }
        }
        Ok(responses.remove(&id).unwrap())
    }
}

impl Drop for ServiceState {
    fn drop(&mut self) {
        self.disconnect();
        unsafe { CloseHandle(self.stop_event as *mut c_void); }
    }
}

unsafe fn set_event_compat(h: *mut c_void) {
    extern "system" {
        fn SetEvent(h_event: *mut c_void) -> i32;
    }
    SetEvent(h);
}

unsafe fn wait_io(h: *mut c_void, ov: &mut Overlapped, stop_event: *mut c_void, timeout: u32) -> Option<usize> {
    let has_stop = !stop_event.is_null();
    let waits = [ov.h_event, stop_event];
    let r = if has_stop {
        WaitForMultipleObjects(2, waits.as_ptr(), 0, timeout)
    } else {
        WaitForSingleObject(ov.h_event, timeout)
    };
    if r == WAIT_OBJECT_0 {
        let mut transferred = 0u32;
        if GetOverlappedResult(h, ov, &mut transferred, 0) != 0 {
            return Some(transferred as usize);
        }
        return None;
    }
    if has_stop && r == WAIT_OBJECT_0 + 1 || r == WAIT_TIMEOUT {
        CancelIoEx(h, ov);
        let mut ignored = 0u32;
        GetOverlappedResult(h, ov, &mut ignored, 1);
    }
    None
}

unsafe fn read_exact(h: *mut c_void, stop_event: *mut c_void, buf: &mut [u8]) -> bool {
    let mut total = 0usize;
    while total < buf.len() {
        let mut ov = Overlapped::new();
        ov.h_event = CreateEventW(std::ptr::null_mut(), 1, 0, std::ptr::null());
        if ov.h_event.is_null() {
            return false;
        }
        let mut got = 0u32;
        let ok = ReadFile(
            h,
            buf[total..].as_mut_ptr() as *mut c_void,
            (buf.len() - total) as u32,
            &mut got,
            &mut ov,
        );
        let err = GetLastError();
        let transferred = if ok != 0 {
            // 重叠句柄同步完成时直接采用已返回的字节数，避免事件未触发导致死等。
            Some(got as usize)
        } else if err == ERROR_IO_PENDING {
            wait_io(h, &mut ov, stop_event, INFINITE)
        } else {
            None
        };
        CloseHandle(ov.h_event);
        match transferred {
            Some(n) if n > 0 => total += n,
            _ => return false,
        }
    }
    true
}

unsafe fn read_frame(h: *mut c_void, stop_event: *mut c_void) -> Option<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    if !read_exact(h, stop_event, &mut len_buf) {
        return None;
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME {
        return None;
    }
    let mut body = vec![0u8; len];
    if !read_exact(h, stop_event, &mut body) {
        return None;
    }
    Some(body)
}

unsafe fn write_frame(h: *mut c_void, body: &[u8]) -> bool {
    if body.len() > MAX_FRAME {
        return false;
    }
    let len = body.len() as u32;
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(body);
    let mut ov = Overlapped::new();
    ov.h_event = CreateEventW(std::ptr::null_mut(), 1, 0, std::ptr::null());
    if ov.h_event.is_null() {
        return false;
    }
    let mut written = 0u32;
    let ok = WriteFile(
        h,
        frame.as_ptr() as *const c_void,
        frame.len() as u32,
        &mut written,
        &mut ov,
    );
    let err = GetLastError();
    let transferred = if ok != 0 {
        Some(written as usize)
    } else if err == ERROR_IO_PENDING {
        wait_io(h, &mut ov, std::ptr::null_mut(), 5000)
    } else {
        None
    };
    CloseHandle(ov.h_event);
    transferred == Some(frame.len())
}

unsafe fn reader_loop(state: &ServiceState) {
    loop {
        let h = match *state.handle.lock().unwrap() {
            Some(h) => h as *mut c_void,
            None => break,
        };
        let frame = match read_frame(h, state.stop_event as *mut c_void) {
            Some(f) => f,
            None => break,
        };
        if let Ok(msg) = serde_json::from_slice::<Value>(&frame) {
            if msg.get("event").and_then(|v| v.as_str()) == Some("av_event") {
                if let Some(app) = state.app.lock().unwrap().as_ref() {
                    let record = msg.get("record").cloned().unwrap_or(Value::Null);
                    let _ = app.emit("av-event", record);
                }
                continue;
            }
            if let Some(id) = msg.get("id").and_then(|v| v.as_u64()) {
                state.responses.lock().unwrap().insert(id, msg);
                state.cv.notify_all();
            }
        }
    }
    state.disconnect();
    if let Some(app) = state.app.lock().unwrap().as_ref() {
        let _ = app.emit("service-disconnected", json!({}));
    }
}

#[tauri::command]
fn service_request(state: State<'_, Arc<ServiceState>>, cmd: String, args: Value) -> Result<Value, String> {
    let timeout = if cmd == "scan_path" || cmd == "sandbox_submit" {
        Duration::from_secs(180)
    } else {
        Duration::from_secs(30)
    };
    state.request(&cmd, args, timeout)
}

#[tauri::command]
fn service_connected(state: State<'_, Arc<ServiceState>>) -> bool {
    state.connected()
}

#[tauri::command]
fn service_reconnect(state: State<'_, Arc<ServiceState>>) -> bool {
    state.disconnect();
    state.connect(Duration::from_millis(1500))
}

#[tauri::command]
fn get_build_version() -> &'static str {
    BUILD_VERSION
}

// 右键扫描：资源管理器以 "--scan <path>" 启动时携带的初始扫描路径。
static INITIAL_SCAN: OnceLock<String> = OnceLock::new();

#[tauri::command]
fn get_initial_scan() -> Option<String> {
    INITIAL_SCAN.get().cloned()
}

#[tauri::command]
fn window_close(window: Window) {
    let _ = window.destroy();
}

#[tauri::command]
fn window_minimize(window: Window) {
    let _ = window.minimize();
}

#[tauri::command]
fn window_maximize(window: Window) -> Result<bool, String> {
    if window.is_maximized().map_err(|e| e.to_string())? {
        window.unmaximize().map_err(|e| e.to_string())?;
        Ok(false)
    } else {
        window.maximize().map_err(|e| e.to_string())?;
        Ok(true)
    }
}

// 标题栏拖动：由前端 mousedown 直接调用 Rust API，不依赖 capability 中的窗口权限。
#[tauri::command]
fn window_start_drag(window: Window) -> Result<(), String> {
    window.start_dragging().map_err(|e| e.to_string())
}

fn main() {
    // 解析右键扫描参数：--scan <path>（由资源管理器上下文菜单注册表项传入）。
    let args: Vec<String> = std::env::args().collect();
    if let Some(pos) = args.iter().position(|a| a == "--scan") {
        if let Some(path) = args.get(pos + 1) {
            let _ = INITIAL_SCAN.set(path.clone());
        }
    }
    let elevated_arg = std::env::args().any(|a| a == "--elevated");
    if !is_elevated() && !elevated_arg {
        if !self_elevate() {
            show_message("本软件需要管理员权限与 Windows 安全服务通信。\n请在 UAC 提示中点击“是”以继续。");
        }
        return;
    }
    // 单实例保护：重复启动时激活已有窗口并退出，避免多个窗口互相遮挡或重复连接管道。
    unsafe {
        let mutex_name = wide(r"Local\StarlingsEndpointSecurityUI_SingleInstance");
        let h_mutex = CreateMutexW(std::ptr::null_mut(), 1, mutex_name.as_ptr());
        if !h_mutex.is_null() && GetLastError() == ERROR_ALREADY_EXISTS {
            let title = wide("群星终端安全软件 StarlingsEndpointSecurity");
            let hwnd = FindWindowW(std::ptr::null(), title.as_ptr());
            if !hwnd.is_null() {
                ShowWindow(hwnd, SW_RESTORE);
                SetForegroundWindow(hwnd);
            }
            CloseHandle(h_mutex);
            return;
        }
    }
    let state = Arc::new(ServiceState::new());
    tauri::Builder::default()
        .manage(state.clone())
        .invoke_handler(tauri::generate_handler![
            service_request,
            service_connected,
            service_reconnect,
            get_build_version,
            get_initial_scan,
            window_close,
            window_minimize,
            window_maximize,
            window_start_drag,
        ])
        .setup(move |app| {
            *state.app.lock().unwrap() = Some(app.handle().clone());
            let connected = state.connect(Duration::from_millis(1500));
            app.emit("service-connected", json!({ "connected": connected }))?;
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running StarlingsEndpointSecurity");
}
