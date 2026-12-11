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
        }
    }
}

impl From<reqwest::Error> for CoreError {
    fn from(e: reqwest::Error) -> Self {
        if e.is_timeout() {
            CoreError::Timeout
        } else if e.is_connect() {
            CoreError::Http(format!("connect failed: {e}"))
        } else {
            CoreError::Http(e.to_string())
        }
    }
}
