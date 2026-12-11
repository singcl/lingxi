//! 平台能力抽象。桌面端提供默认实现，移动端由各端注入。

use std::net::IpAddr;
use std::path::PathBuf;

/// 组播锁守卫。Android 必须持有 `MulticastLock` 才能收到组播包；
/// 其他平台返回空实现即可。
pub struct MulticastGuard {
    _release: Option<Box<dyn FnOnce() + Send>>,
}

impl MulticastGuard {
    pub fn noop() -> Self {
        Self { _release: None }
    }

    pub fn new(release: impl FnOnce() + Send + 'static) -> Self {
        Self {
            _release: Some(Box::new(release)),
        }
    }
}

impl Drop for MulticastGuard {
    fn drop(&mut self) {
        if let Some(f) = self._release.take() {
            f();
        }
    }
}

/// 由各端实现并注入的能力集合。
pub trait Platform: Send + Sync {
    /// 获取组播接收锁。
    fn acquire_multicast(&self) -> MulticastGuard {
        MulticastGuard::noop()
    }

    /// 默认保存目录。
    fn default_save_dir(&self) -> PathBuf;

    /// 本机可用局域网 IPv4 地址（需过滤虚拟网卡）。
    fn local_ipv4(&self) -> Vec<IpAddr> {
        Vec::new()
    }

    /// 发送系统通知。
    fn notify(&self, _title: &str, _body: &str) {}
}

/// 桌面通用实现。
pub struct DesktopPlatform;

impl Platform for DesktopPlatform {
    fn default_save_dir(&self) -> PathBuf {
        dirs_download()
    }
}

fn dirs_download() -> PathBuf {
    if let Ok(p) = std::env::var("USERPROFILE") {
        return PathBuf::from(p).join("Downloads");
    }
    if let Ok(p) = std::env::var("HOME") {
        return PathBuf::from(p).join("Downloads");
    }
    PathBuf::from(".")
}
