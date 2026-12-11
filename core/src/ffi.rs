//! C ABI 导出层。
//!
//! 约定（见 docs/工程规范.md 第 5 节）：
//! - 参数与返回值只允许 `*const c_char` / `*mut c_char` / 整数 / 函数指针
//! - 返回值统一为 JSON：`{"ok":true,"data":{...}}` 或 `{"ok":false,"code":"...","message":"..."}`
//! - 出参字符串由 core 分配，调用方必须用 `lingxi_free_string` 释放
//! - 每个导出函数都用 `catch_unwind` 隔离 panic

use std::collections::HashMap;
use std::ffi::{c_char, c_void, CStr, CString};
use std::net::SocketAddr;
use std::panic::{self, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use tokio::runtime::Runtime;
use tokio::sync::{mpsc, RwLock};

use crate::config::Config;
use crate::discovery::DeviceMap;
use crate::event::Event;

type EventCallback = extern "C" fn(*const c_char, *mut c_void);

#[derive(Clone, Copy)]
struct CallbackSlot {
    cb: EventCallback,
    user_data: usize,
}

static CALLBACK: OnceLock<Mutex<Option<CallbackSlot>>> = OnceLock::new();
static RUNTIME: OnceLock<Runtime> = OnceLock::new();
static EVENTS: OnceLock<mpsc::UnboundedSender<Event>> = OnceLock::new();

// ---------- 工具 ----------

fn to_c_ptr(s: String) -> *mut c_char {
    match CString::new(s) {
        Ok(c) => c.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

fn ok_json<T: serde::Serialize>(data: T) -> *mut c_char {
    to_c_ptr(serde_json::json!({"ok": true, "data": data}).to_string())
}

fn err_json(code: &str, message: &str) -> *mut c_char {
    to_c_ptr(serde_json::json!({"ok": false, "code": code, "message": message}).to_string())
}

/// # Safety
/// `p` 必须指向一个以 NUL 结尾的合法 UTF-8 字符串，或为 NULL。
unsafe fn cstr_to_str<'a>(p: *const c_char) -> Option<&'a str> {
    if p.is_null() {
        return None;
    }
    CStr::from_ptr(p).to_str().ok()
}

fn emit(event: Event) {
    let json = event.to_json();
    let slot = {
        let guard = match CALLBACK.get().and_then(|m| m.lock().ok()) {
            Some(g) => g,
            None => return,
        };
        *guard
    };
    if let (Some(slot), Ok(cstr)) = (slot, CString::new(json)) {
        // 回调与 user_data 由调用方在 init 时提供并保证在 core 生命周期内有效。
        (slot.cb)(cstr.as_ptr(), slot.user_data as *mut c_void);
    }
}

// ---------- 导出函数 ----------

/// 返回库版本号。指针静态有效，调用方不得释放。
#[no_mangle]
pub extern "C" fn lingxi_core_version() -> *const c_char {
    static V: OnceLock<CString> = OnceLock::new();
    V.get_or_init(|| CString::new(crate::VERSION).unwrap_or_default())
        .as_ptr()
}

/// 释放 `lingxi_*` 返回的字符串。
///
/// # Safety
/// `s` 必须是本库通过 `CString::into_raw` 返回的指针，且只能释放一次。
#[no_mangle]
pub unsafe extern "C" fn lingxi_free_string(s: *mut c_char) {
    if s.is_null() {
        return;
    }
    // SAFETY: 由调用约定保证来源。
    unsafe { drop(CString::from_raw(s)) };
}

/// 初始化 core：启动组播发现与 HTTP 服务。
///
/// - `config_json` 可传 NULL，此时使用默认配置
/// - `cb` 在 core 内部线程被调用，UI 需自行切主线程
#[no_mangle]
pub extern "C" fn lingxi_core_init(
    config_json: *const c_char,
    cb: EventCallback,
    user_data: *mut c_void,
) -> *mut c_char {
    let r = panic::catch_unwind(|| init_inner(config_json, cb, user_data));
    r.unwrap_or_else(|_| err_json("ERR_PANIC", "panic during init"))
}

fn init_inner(
    config_json: *const c_char,
    cb: EventCallback,
    user_data: *mut c_void,
) -> *mut c_char {
    let cfg = {
        let raw = unsafe { cstr_to_str(config_json) };
        match raw {
            Some(s) if !s.trim().is_empty() => match serde_json::from_str::<Config>(s) {
                Ok(c) => c,
                Err(e) => return err_json("ERR_INVALID_ARG", &format!("bad config: {e}")),
            },
            _ => Config::with_save_dir(std::env::temp_dir()),
        }
    };

    if let Err(e) = cfg.validate() {
        return err_json(e.code(), &e.to_string());
    }

    let slot_mutex = CALLBACK.get_or_init(|| Mutex::new(None));
    if let Ok(mut g) = slot_mutex.lock() {
        *g = Some(CallbackSlot {
            cb,
            user_data: user_data as usize,
        });
    }

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return err_json("ERR_INIT", &format!("runtime: {e}")),
    };
    if RUNTIME.set(rt).is_err() {
        return err_json("ERR_INIT", "core already initialized");
    }

    let (tx, mut rx) = mpsc::unbounded_channel::<Event>();
    let _ = EVENTS.set(tx.clone());

    let runtime = RUNTIME.get();

    // 事件转发：core 内部事件 → C 回调
    if let Some(rt) = runtime {
        rt.spawn(async move {
            while let Some(ev) = rx.recv().await {
                emit(ev);
            }
        });

        let devices: DeviceMap = Arc::new(RwLock::new(HashMap::new()));
        let serve_cfg = cfg.clone();
        let serve_tx = tx.clone();
        rt.spawn(async move {
            if let Err(e) = crate::protocol::serve(serve_cfg, serve_tx, devices).await {
                emit(Event::Error {
                    code: e.code().to_string(),
                    message: e.to_string(),
                    session_id: None,
                });
            }
        });
    }

    ok_json(serde_json::json!({
        "handle": cfg.device_id,
        "deviceId": cfg.device_id,
        "alias": cfg.alias,
        "port": cfg.port,
        "version": crate::VERSION,
    }))
}

/// 触发一次主动扫描。当前实现中扫描随 init 自动常驻，此函数直接返回成功。
#[no_mangle]
pub extern "C" fn lingxi_core_start_discovery(_handle: *const c_char) -> *mut c_char {
    let r = panic::catch_unwind(|| {
        if RUNTIME.get().is_none() {
            return err_json("ERR_INIT", "core not initialized");
        }
        ok_json(serde_json::json!({"started": true}))
    });
    r.unwrap_or_else(|_| err_json("ERR_PANIC", "panic in start_discovery"))
}

/// 发送单个文件。
///
/// - `target`：`"ip:port"`，例如 `192.168.1.8:53317`
/// - `file`：本地文件绝对路径
/// - `fingerprint`：对端证书指纹（64 位 hex）。传 NULL 或空串进入 TOFU 模式
#[no_mangle]
pub extern "C" fn lingxi_core_send(
    _handle: *const c_char,
    target: *const c_char,
    file: *const c_char,
    fingerprint: *const c_char,
) -> *mut c_char {
    let r = panic::catch_unwind(AssertUnwindSafe(|| {
        send_single_inner(target, file, fingerprint)
    }));
    r.unwrap_or_else(|_| err_json("ERR_PANIC", "panic during send"))
}

/// 发送一批文件或目录。
///
/// - `paths_json`：JSON 数组，元素为文件或目录的绝对路径；
///   目录会递归展开，接收端保留相对目录结构
#[no_mangle]
pub extern "C" fn lingxi_core_send_paths(
    _handle: *const c_char,
    target: *const c_char,
    paths_json: *const c_char,
    fingerprint: *const c_char,
) -> *mut c_char {
    let r = panic::catch_unwind(AssertUnwindSafe(|| {
        send_paths_ptr_inner(target, paths_json, fingerprint)
    }));
    r.unwrap_or_else(|_| err_json("ERR_PANIC", "panic during send"))
}

/// 私有：解引用单文件指针后走批量通道。
fn send_single_inner(
    target: *const c_char,
    file: *const c_char,
    fingerprint: *const c_char,
) -> *mut c_char {
    let path = unsafe { cstr_to_str(file) }.unwrap_or("");
    let paths_json = serde_json::json!([path]).to_string();
    send_paths_inner(target, &paths_json, fingerprint)
}

/// 私有：解引用路径数组指针。
fn send_paths_ptr_inner(
    target: *const c_char,
    paths_json: *const c_char,
    fingerprint: *const c_char,
) -> *mut c_char {
    let json = unsafe { cstr_to_str(paths_json) }.unwrap_or("[]");
    send_paths_inner(target, json, fingerprint)
}

fn send_paths_inner(
    target: *const c_char,
    paths_json: &str,
    fingerprint: *const c_char,
) -> *mut c_char {
    let rt = match RUNTIME.get() {
        Some(rt) => rt,
        None => return err_json("ERR_INIT", "core not initialized"),
    };

    let target = unsafe { cstr_to_str(target) }.unwrap_or("");

    let addr: SocketAddr = match target.parse() {
        Ok(a) => a,
        Err(e) => return err_json("ERR_INVALID_ARG", &format!("bad target: {e}")),
    };
    let expected = match unsafe { cstr_to_str(fingerprint) } {
        Some(s) if !s.trim().is_empty() => match crate::tls::from_hex(s) {
            Ok(fp) => Some(fp),
            Err(e) => return err_json(e.code(), &e.to_string()),
        },
        _ => None,
    };
    let paths: Vec<PathBuf> = match serde_json::from_str(paths_json) {
        Ok(v) => v,
        Err(e) => return err_json("ERR_INVALID_ARG", &format!("bad paths json: {e}")),
    };
    let tx = match EVENTS.get() {
        Some(t) => t.clone(),
        None => return err_json("ERR_INIT", "core not initialized"),
    };

    match rt.block_on(crate::protocol::send_paths(addr, &paths, expected, tx)) {
        Ok(()) => ok_json(serde_json::json!({"sent": true})),
        Err(e) => err_json(e.code(), &e.to_string()),
    }
}

/// 关闭 core。当前实现只解绑回调，后台任务随进程退出回收。
#[no_mangle]
pub extern "C" fn lingxi_core_shutdown(_handle: *const c_char) {
    let _ = panic::catch_unwind(|| {
        if let Some(m) = CALLBACK.get() {
            if let Ok(mut g) = m.lock() {
                *g = None;
            }
        }
    });
}
