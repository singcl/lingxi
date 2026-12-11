//! 统一错误类型与错误码映射。

use thiserror::Error;

pub type Result<T> = std::result::Result<T, CoreError>;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("http error: {0}")]
    Http(String),

    #[error("invalid path: {0}")]
    PathInvalid(String),

    #[error("cancelled")]
    Cancelled,

    #[error("peer rejected the request")]
    PeerRejected,

    #[error("operation timed out")]
    Timeout,

    #[error("core not initialized")]
    NotInitialized,

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("certificate fingerprint mismatch")]
    TlsFingerprint,
}

impl CoreError {
    /// 映射为对 UI 暴露的稳定错误码，见 `contracts/errors.json`。
    pub fn code(&self) -> &'static str {
        match self {
            CoreError::Io(_) => "ERR_NETWORK",
            CoreError::Json(_) => "ERR_PROTOCOL",
            CoreError::Http(_) => "ERR_NETWORK",
            CoreError::PathInvalid(_) => "ERR_PATH_INVALID",
            CoreError::Cancelled => "ERR_CANCELLED",
            CoreError::PeerRejected => "ERR_PEER_REJECTED",
            CoreError::Timeout => "ERR_TIMEOUT",
            CoreError::NotInitialized => "ERR_INIT",
            CoreError::InvalidArgument(_) => "ERR_INVALID_ARG",
            CoreError::TlsFingerprint => "ERR_TLS_FINGERPRINT",
        }
    }
}

impl From<reqwest::Error> for CoreError {
    fn from(e: reqwest::Error) -> Self {
        if is_tls_cert_error(&e) {
            return CoreError::TlsFingerprint;
        }
        if e.is_timeout() {
            CoreError::Timeout
        } else if e.is_connect() {
            CoreError::Http(format!("connect failed: {e}"))
        } else {
            CoreError::Http(e.to_string())
        }
    }
}

/// 逐层遍历错误链，判断是否为证书校验失败。
///
/// reqwest 顶层错误只显示 "error sending request"，真正的 rustls
/// 错误在 `source()` 链深处，必须展开才能识别。
fn is_tls_cert_error(e: &reqwest::Error) -> bool {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(err) = cur {
        let text = err.to_string();
        if text.contains("fingerprint mismatch") || text.contains("invalid peer certificate") {
            return true;
        }
        cur = err.source();
    }
    false
}
