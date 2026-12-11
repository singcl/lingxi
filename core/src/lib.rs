//! 灵犀核心库。
//!
//! 职责边界：
//! - `discovery`：UDP 组播设备发现
//! - `protocol`：HTTP 协议与文件传输（服务端 + 客户端）
//! - `ffi`：C ABI 导出层，供各端原生 UI 调用
//!
//! 本 crate **不依赖任何平台 API**，平台能力通过 `platform::Platform` 注入。

pub mod config;
pub mod discovery;
pub mod error;
pub mod event;
pub mod ffi;
pub mod platform;
pub mod protocol;
pub mod tls;
pub mod transfer;

pub use error::{CoreError, Result};

/// 核心库版本，与 `Cargo.toml` 保持一致。
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// 协议版本，用于与对端协商。
pub const PROTOCOL_VERSION: &str = "1.0";

/// 默认控制端口（TCP 与 UDP 共用）。
pub const DEFAULT_PORT: u16 = 53317;
