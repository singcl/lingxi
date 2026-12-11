//! UDP 组播设备发现。
//!
//! 流程：
//! 1. 绑定 UDP 端口并加入组播组 `224.0.0.167`
//! 2. 每 2s 广播一次 `Announce`
//! 3. 收到对端 `Announce` 后登记设备并推送 `DeviceFound`
//! 4. 15s 未收到心跳则标记 `DeviceLost`

use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket as TokioUdp;
use tokio::sync::{mpsc, RwLock};

use crate::config::Config;
use crate::error::Result;
use crate::event::{Device, Event};

pub const MULTICAST_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 167);
pub const ANNOUNCE_INTERVAL: Duration = Duration::from_secs(2);
pub const DEVICE_TTL: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Announce {
    pub alias: String,
    pub device_id: String,
    pub port: u16,
    pub protocol: String,
    /// 本机证书指纹（SHA-256 hex），供对端建立连接时校验。
    #[serde(default)]
    pub fingerprint: String,
    #[serde(default)]
    pub announce: bool,
}

#[derive(Debug, Clone)]
pub struct DeviceEntry {
    pub device: Device,
    pub last_seen: Instant,
}

pub type DeviceMap = Arc<RwLock<HashMap<String, DeviceEntry>>>;

/// 绑定 UDP 端口并尝试加入组播组。
pub fn bind_udp(port: u16) -> Result<UdpSocket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    sock.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)).into())?;

    if let Err(e) = sock.join_multicast_v4(&MULTICAST_V4, &Ipv4Addr::UNSPECIFIED) {
        // 组播不可用时仍允许启动，后续可退化为手动输入 IP。
        tracing::warn!("join multicast failed: {e}");
    }
    sock.set_multicast_loop_v4(true)?;
    sock.set_multicast_ttl_v4(1)?;
    sock.set_nonblocking(true)?;

    Ok(sock.into())
}

/// 启动发现服务，三个后台任务：广播、接收、过期清理。
pub async fn start(
    cfg: &Config,
    fingerprint: &str,
    events: mpsc::UnboundedSender<Event>,
    devices: DeviceMap,
) -> Result<()> {
    let std_sock = bind_udp(cfg.port)?;
    let sock = Arc::new(TokioUdp::from_std(std_sock)?);
    let group: SocketAddr = SocketAddr::new(IpAddr::V4(MULTICAST_V4), cfg.port);

    // 广播任务
    let ann_sock = sock.clone();
    let alias = cfg.alias.clone();
    let device_id = cfg.device_id.clone();
    let fingerprint = fingerprint.to_string();
    let port = cfg.port;
    tokio::spawn(async move {
        let payload = match serde_json::to_vec(&Announce {
            alias,
            device_id,
            port,
            protocol: "https".to_string(),
            fingerprint,
            announce: true,
        }) {
            Ok(v) => v,
            Err(e) => {
                tracing::error!("serialize announce failed: {e}");
                return;
            }
        };
        loop {
            if let Err(e) = ann_sock.send_to(&payload, group).await {
                tracing::debug!("announce send failed: {e}");
            }
            tokio::time::sleep(ANNOUNCE_INTERVAL).await;
        }
    });

    // 接收任务
    let recv_sock = sock.clone();
    let my_id = cfg.device_id.clone();
    let ev = events.clone();
    let devs = devices.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 8192];
        loop {
            match recv_sock.recv_from(&mut buf).await {
                Ok((n, from)) => {
                    let parsed: Announce = match serde_json::from_slice(&buf[..n]) {
                        Ok(v) => v,
                        Err(e) => {
                            tracing::debug!("bad announce from {from}: {e}");
                            continue;
                        }
                    };
                    if parsed.device_id == my_id {
                        continue;
                    }
                    let dev = Device {
                        id: parsed.device_id.clone(),
                        alias: parsed.alias,
                        ip: from.ip().to_string(),
                        port: parsed.port,
                        fingerprint: parsed.fingerprint,
                    };
                    let is_new = {
                        let mut map = devs.write().await;
                        let new = !map.contains_key(&dev.id);
                        map.insert(
                            dev.id.clone(),
                            DeviceEntry {
                                device: dev.clone(),
                                last_seen: Instant::now(),
                            },
                        );
                        new
                    };
                    if is_new {
                        let _ = ev.send(Event::DeviceFound { device: dev });
                    }
                }
                Err(e) => tracing::warn!("discovery recv error: {e}"),
            }
        }
    });

    // 清理任务
    let devs2 = devices.clone();
    let ev2 = events.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            let now = Instant::now();
            let mut expired = Vec::new();
            {
                let mut map = devs2.write().await;
                let ids: Vec<String> = map
                    .iter()
                    .filter(|(_, e)| now.duration_since(e.last_seen) > DEVICE_TTL)
                    .map(|(k, _)| k.clone())
                    .collect();
                for id in ids {
                    map.remove(&id);
                    expired.push(id);
                }
            }
            for id in expired {
                let _ = ev2.send(Event::DeviceLost { id });
            }
        }
    });

    Ok(())
}

/// 在指定端口扫描一段时间，返回发现的设备列表（供 CLI 与测试使用）。
pub async fn discover_once(port: u16, duration: Duration) -> Result<Vec<Device>> {
    let cfg = Config {
        alias: "scanner".to_string(),
        port,
        save_dir: std::env::temp_dir(),
        cert_dir: std::env::temp_dir().join("lingxi-scanner-certs"),
        device_id: uuid::Uuid::new_v4().to_string(),
        auto_accept: false,
    };
    let identity = crate::tls::load_or_create(&cfg.cert_dir)?;
    let fingerprint = crate::tls::to_hex(&identity.fingerprint);

    let (tx, _rx) = mpsc::unbounded_channel();
    let devices: DeviceMap = Arc::new(RwLock::new(HashMap::new()));
    start(&cfg, &fingerprint, tx, devices.clone()).await?;
    tokio::time::sleep(duration).await;

    let map = devices.read().await;
    Ok(map.values().map(|e| e.device.clone()).collect())
}
