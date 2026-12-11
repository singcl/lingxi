//! 协议层：HTTP 服务端与客户端。
//!
//! 第一版使用明文 HTTP，TLS（rustls + 指纹校验）在 M1 第二阶段接入，
//! 接口形状保持不变，仅替换传输层。

use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::sync::{mpsc, Mutex};

use crate::config::Config;
use crate::discovery::{self, DeviceMap};
use crate::error::{CoreError, Result};
use crate::event::{Direction, Event, FileBrief};

// ---------- 协议数据结构 ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileMeta {
    pub id: String,
    pub file_name: String,
    pub size: u64,
    /// 相对路径（`/` 分隔），用于还原目录结构；缺省时按 fileName 平铺保存
    #[serde(default)]
    pub relative_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrepareRequest {
    pub alias: String,
    pub files: HashMap<String, FileMeta>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrepareResponse {
    pub session_id: String,
    /// file_id -> 一次性上传令牌
    pub files: HashMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UploadQuery {
    pub session_id: String,
    pub file_id: String,
    pub token: String,
}

#[derive(Debug, Clone, Default)]
pub struct SessionFiles {
    pub files: HashMap<String, FileMeta>,
}

// ---------- 服务端 ----------

pub struct ServerState {
    pub alias: String,
    pub device_id: String,
    pub port: u16,
    pub save_dir: PathBuf,
    pub auto_accept: bool,
    pub sessions: Mutex<HashMap<String, SessionFiles>>,
    pub events: mpsc::UnboundedSender<Event>,
}

struct AppError(StatusCode, String);

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        (self.0, self.1).into_response()
    }
}

impl From<CoreError> for AppError {
    fn from(e: CoreError) -> Self {
        AppError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
    }
}

pub fn router(state: Arc<ServerState>) -> Router {
    Router::new()
        .route("/api/lingxi/v1/info", get(info))
        .route("/api/lingxi/v1/prepare-upload", post(prepare))
        .route("/api/lingxi/v1/upload", post(upload))
        .with_state(state)
}

async fn info(State(s): State<Arc<ServerState>>) -> impl IntoResponse {
    Json(serde_json::json!({
        "alias": s.alias,
        "deviceId": s.device_id,
        "port": s.port,
        "protocol": "https",
        "version": crate::VERSION,
    }))
}

async fn prepare(
    State(s): State<Arc<ServerState>>,
    Json(req): Json<PrepareRequest>,
) -> std::result::Result<Json<PrepareResponse>, AppError> {
    let session_id = uuid::Uuid::new_v4().to_string();

    let mut tokens = HashMap::new();
    for id in req.files.keys() {
        tokens.insert(id.clone(), uuid::Uuid::new_v4().to_string());
    }

    let total: u64 = req.files.values().map(|f| f.size).sum();
    let briefs: Vec<FileBrief> = req
        .files
        .values()
        .map(|f| FileBrief {
            id: f.id.clone(),
            name: f.file_name.clone(),
            size: f.size,
        })
        .collect();

    {
        let mut sessions = s.sessions.lock().await;
        sessions.insert(
            session_id.clone(),
            SessionFiles {
                files: req.files.clone(),
            },
        );
    }

    if s.auto_accept {
        let _ = s.events.send(Event::IncomingRequest {
            session_id: session_id.clone(),
            from: crate::event::Device {
                id: String::new(),
                alias: req.alias.clone(),
                ip: String::new(),
                port: 0,
                fingerprint: String::new(),
            },
            files: briefs,
            total_size: total,
        });
    }

    Ok(Json(PrepareResponse {
        session_id,
        files: tokens,
    }))
}

async fn upload(
    State(s): State<Arc<ServerState>>,
    Query(q): Query<UploadQuery>,
    body: Body,
) -> std::result::Result<StatusCode, AppError> {
    let (file_name, relative, total) = {
        let sessions = s.sessions.lock().await;
        let sess = sessions.get(&q.session_id).ok_or(AppError(
            StatusCode::NOT_FOUND,
            "unknown session".to_string(),
        ))?;
        let meta = sess
            .files
            .get(&q.file_id)
            .ok_or(AppError(StatusCode::NOT_FOUND, "unknown file".to_string()))?;
        (
            meta.file_name.clone(),
            meta.relative_path.clone(),
            meta.size,
        )
    };

    let rel = relative.unwrap_or(file_name);
    let safe_rel = crate::transfer::sanitize_relative_path(&rel)
        .map_err(|e| AppError(StatusCode::BAD_REQUEST, e.to_string()))?;

    tokio::fs::create_dir_all(&s.save_dir)
        .await
        .map_err(|e| AppError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let dest = s.save_dir.join(&safe_rel);
    if let Some(parent) = dest.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| AppError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    }
    let mut file = tokio::fs::File::create(&dest)
        .await
        .map_err(|e| AppError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let mut stream = body.into_data_stream();
    let mut sent: u64 = 0;
    let mut last_report: u64 = 0;

    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| AppError(StatusCode::BAD_REQUEST, e.to_string()))?;
        file.write_all(&chunk)
            .await
            .map_err(|e| AppError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        sent += chunk.len() as u64;

        // 每 256 KB 上报一次，避免刷爆 UI
        if sent - last_report >= 256 * 1024 || sent == total {
            last_report = sent;
            let _ = s.events.send(Event::Progress {
                session_id: q.session_id.clone(),
                file_id: q.file_id.clone(),
                direction: Direction::Receive,
                sent,
                total,
            });
        }
    }

    file.flush()
        .await
        .map_err(|e| AppError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let _ = s.events.send(Event::FileDone {
        session_id: q.session_id.clone(),
        file_id: q.file_id.clone(),
        path: dest.to_string_lossy().to_string(),
    });
    let _ = s.events.send(Event::SessionDone {
        session_id: q.session_id.clone(),
        direction: Direction::Receive,
        files: 1,
        bytes: sent,
    });

    Ok(StatusCode::OK)
}

/// 文件名清洗：去路径、去控制字符、拦 Windows 保留名。
pub fn sanitize_file_name(input: &str) -> std::result::Result<String, CoreError> {
    let base = input.rsplit(['/', '\\']).next().unwrap_or(input).trim();

    if base.is_empty() || base == "." || base == ".." {
        return Err(CoreError::PathInvalid(input.to_string()));
    }

    let stem = base.split('.').next().unwrap_or("").to_ascii_uppercase();
    const RESERVED: [&str; 4] = ["CON", "PRN", "AUX", "NUL"];
    if RESERVED.contains(&stem.as_str()) {
        return Err(CoreError::PathInvalid(input.to_string()));
    }
    let is_device = if let Some(rest) = stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
    {
        rest.len() == 1
            && rest
                .chars()
                .next()
                .map(|c| ('1'..='9').contains(&c))
                .unwrap_or(false)
    } else {
        false
    };
    if is_device {
        return Err(CoreError::PathInvalid(input.to_string()));
    }

    let cleaned: String = base
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|'))
        .collect();

    if cleaned.is_empty() {
        return Err(CoreError::PathInvalid(input.to_string()));
    }
    Ok(cleaned)
}

/// 启动 HTTP 服务 + 设备发现，阻塞直到进程退出。
pub async fn serve(
    cfg: Config,
    events: mpsc::UnboundedSender<Event>,
    devices: DeviceMap,
) -> Result<()> {
    cfg.validate()?;
    tokio::fs::create_dir_all(&cfg.save_dir).await?;

    // 证书：不存在则生成并持久化，指纹随 announce 广播
    let identity = crate::tls::load_or_create(&cfg.cert_dir)?;
    let tls_config = crate::tls::server_config(&identity)?;
    let fingerprint_hex = crate::tls::to_hex(&identity.fingerprint);

    let state = Arc::new(ServerState {
        alias: cfg.alias.clone(),
        device_id: cfg.device_id.clone(),
        port: cfg.port,
        save_dir: cfg.save_dir.clone(),
        auto_accept: cfg.auto_accept,
        sessions: Mutex::new(HashMap::new()),
        events: events.clone(),
    });

    let app = router(state);

    let addr = SocketAddr::from((Ipv4Addr::UNSPECIFIED, cfg.port));
    // 提前探测端口占用，给调用方一个明确的错误
    {
        let probe = tokio::net::TcpListener::bind(addr).await.map_err(|e| {
            CoreError::Io(std::io::Error::new(
                std::io::ErrorKind::AddrInUse,
                format!("bind {addr} failed: {e}"),
            ))
        })?;
        drop(probe);
    }

    discovery::start(&cfg, &fingerprint_hex, events.clone(), devices).await?;

    let _ = events.send(Event::CoreReady {
        version: crate::VERSION.to_string(),
        device_id: cfg.device_id.clone(),
        alias: cfg.alias.clone(),
        port: cfg.port,
        fingerprint: fingerprint_hex.clone(),
    });

    tracing::info!(
        "lingxi core serving on https://{addr}, fingerprint={}, save_dir={:?}",
        &fingerprint_hex[..16],
        cfg.save_dir
    );

    let rustls_config = axum_server::tls_rustls::RustlsConfig::from_config(tls_config);
    axum_server::bind_rustls(addr, rustls_config)
        .serve(app.into_make_service())
        .await
        .map_err(CoreError::Io)?;
    Ok(())
}

// ---------- 客户端 ----------

/// 向目标设备发送一批文件/目录（目录递归展开，保留相对结构）。
///
/// `expected_fingerprint` 为对端证书指纹：
/// - `Some` 时严格校验，不匹配则握手失败（`ERR_TLS_FINGERPRINT`）
/// - `None` 时进入 TOFU 模式，接受任意自签证书（首次连接）
pub async fn send_paths(
    target: SocketAddr,
    paths: &[PathBuf],
    expected_fingerprint: Option<[u8; 32]>,
    events: mpsc::UnboundedSender<Event>,
) -> Result<()> {
    let entries = crate::transfer::collect(paths)?;
    if entries.is_empty() {
        return Err(CoreError::InvalidArgument("no files to send".into()));
    }
    let total: u64 = entries.iter().map(|e| e.size).sum();
    let count = entries.len();

    let tls = crate::tls::client_config(expected_fingerprint)?;
    let client = reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .timeout(Duration::from_secs(600))
        .build()?;
    let base = format!("https://{target}");

    // 1. 探测对端
    let _info: serde_json::Value = client
        .get(format!("{base}/api/lingxi/v1/info"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;

    // 2. 提交完整清单，一次性拿会话与所有令牌
    let mut files = HashMap::new();
    for e in &entries {
        files.insert(
            e.id.clone(),
            FileMeta {
                id: e.id.clone(),
                file_name: e.file_name.clone(),
                size: e.size,
                relative_path: Some(e.relative_path.clone()),
            },
        );
    }
    let prep = PrepareRequest {
        alias: "sender".to_string(),
        files,
    };
    let resp: PrepareResponse = client
        .post(format!("{base}/api/lingxi/v1/prepare-upload"))
        .json(&prep)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;

    let session_id = resp.session_id.clone();
    let mut sent_total: u64 = 0;

    // 3. 逐文件流式上传，边传边报进度
    for e in &entries {
        let token = resp
            .files
            .get(&e.id)
            .cloned()
            .ok_or(CoreError::PeerRejected)?;

        let file = tokio::fs::File::open(&e.abs_path).await?;
        let reader = tokio_util::io::ReaderStream::new(file);

        let ev = events.clone();
        let sid = session_id.clone();
        let fid = e.id.clone();
        let file_total = e.size;
        let mut sent_file: u64 = 0;
        let mut last_report: u64 = 0;

        let stream = reader.map(move |chunk| {
            if let Ok(ref buf) = chunk {
                sent_file += buf.len() as u64;
                if sent_file - last_report >= 256 * 1024 || sent_file == file_total {
                    last_report = sent_file;
                    let _ = ev.send(Event::Progress {
                        session_id: sid.clone(),
                        file_id: fid.clone(),
                        direction: Direction::Send,
                        sent: sent_file,
                        total: file_total,
                    });
                }
            }
            chunk
        });

        let body = reqwest::Body::wrap_stream(stream);
        let url = format!(
            "{base}/api/lingxi/v1/upload?sessionId={}&fileId={}&token={}",
            session_id, e.id, token
        );
        let res = client.post(url).body(body).send().await?;
        if !res.status().is_success() {
            return Err(CoreError::Http(format!(
                "upload {} failed: {}",
                e.relative_path,
                res.status()
            )));
        }

        sent_total += e.size;
        let _ = events.send(Event::SessionProgress {
            session_id: session_id.clone(),
            direction: Direction::Send,
            sent: sent_total,
            total,
        });
    }

    let _ = events.send(Event::SessionDone {
        session_id,
        direction: Direction::Send,
        files: count,
        bytes: total,
    });

    Ok(())
}

/// 单文件发送（`send_paths` 的便捷包装）。
pub async fn send_file(
    target: SocketAddr,
    path: &Path,
    expected_fingerprint: Option<[u8; 32]>,
    events: mpsc::UnboundedSender<Event>,
) -> Result<()> {
    send_paths(target, &[path.to_path_buf()], expected_fingerprint, events).await
}
