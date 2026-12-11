//! 事件模型：core → UI 的唯一通信载体，序列化后通过 FFI 回调推送。

use serde::{Deserialize, Serialize};

/// 一台被发现的对端设备。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Device {
    pub id: String,
    pub alias: String,
    pub ip: String,
    pub port: u16,
    /// 对端证书指纹（SHA-256 hex），用于连接时校验。
    #[serde(default)]
    pub fingerprint: String,
}

/// core 主动推送给 UI 的事件。
///
/// JSON 形状：`{"type":"device_found","device":{...}}`
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    /// core 启动完成，可以开始扫描。
    #[serde(rename_all = "camelCase")]
    CoreReady {
        version: String,
        device_id: String,
        alias: String,
        port: u16,
        fingerprint: String,
    },

    /// 发现一台新设备。
    #[serde(rename_all = "camelCase")]
    DeviceFound { device: Device },

    /// 设备心跳超时，从列表移除。
    #[serde(rename_all = "camelCase")]
    DeviceLost { id: String },

    /// 收到对端的发送请求，等待用户确认。
    #[serde(rename_all = "camelCase")]
    IncomingRequest {
        session_id: String,
        from: Device,
        files: Vec<FileBrief>,
        total_size: u64,
    },

    /// 传输进度。
    #[serde(rename_all = "camelCase")]
    Progress {
        session_id: String,
        file_id: String,
        direction: Direction,
        sent: u64,
        total: u64,
    },

    /// 会话级进度（跨文件累计），用于总进度条。
    #[serde(rename_all = "camelCase")]
    SessionProgress {
        session_id: String,
        direction: Direction,
        sent: u64,
        total: u64,
    },

    /// 单个文件落盘完成。
    #[serde(rename_all = "camelCase")]
    FileDone {
        session_id: String,
        file_id: String,
        path: String,
    },

    /// 整个会话结束。
    #[serde(rename_all = "camelCase")]
    SessionDone {
        session_id: String,
        direction: Direction,
        files: usize,
        bytes: u64,
    },

    /// 错误事件。
    #[serde(rename_all = "camelCase")]
    Error {
        code: String,
        message: String,
        session_id: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Send,
    Receive,
}

/// 文件清单中的单项，供 UI 展示。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileBrief {
    pub id: String,
    pub name: String,
    pub size: u64,
}

impl Event {
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| {
            r#"{"type":"error","code":"ERR_SERIALIZE","message":"event serialize failed"}"#
                .to_string()
        })
    }
}
