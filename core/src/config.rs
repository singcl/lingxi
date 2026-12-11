//! 运行配置。

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

use crate::DEFAULT_PORT;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Config {
    /// 设备显示名，默认取主机名。
    pub alias: String,
    /// 控制端口。
    pub port: u16,
    /// 接收文件保存目录。
    pub save_dir: PathBuf,
    /// 证书与密钥存放目录。
    #[serde(default = "default_cert_dir")]
    pub cert_dir: PathBuf,
    /// 设备唯一标识，首次启动生成后持久化。
    pub device_id: String,
    /// 是否自动接受来自任何设备的文件（默认 false，需用户确认）。
    #[serde(default)]
    pub auto_accept: bool,
}

impl Config {
    /// 用给定保存目录构造一份默认配置。
    pub fn with_save_dir(save_dir: impl Into<PathBuf>) -> Self {
        Self {
            alias: default_alias(),
            port: DEFAULT_PORT,
            save_dir: save_dir.into(),
            cert_dir: default_cert_dir(),
            device_id: uuid::Uuid::new_v4().to_string(),
            auto_accept: true,
        }
    }

    pub fn validate(&self) -> crate::Result<()> {
        if self.alias.trim().is_empty() {
            return Err(crate::CoreError::InvalidArgument("alias is empty".into()));
        }
        if self.port == 0 {
            return Err(crate::CoreError::InvalidArgument("port is zero".into()));
        }
        Ok(())
    }
}

fn default_alias() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "lingxi".to_string())
}

fn default_cert_dir() -> PathBuf {
    if let Ok(appdata) = std::env::var("APPDATA") {
        return PathBuf::from(appdata).join("Lingxi");
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".config").join("lingxi");
    }
    PathBuf::from(".lingxi")
}
