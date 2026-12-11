//! 灵犀命令行工具：用于开发调试与端到端验证。

use clap::{Parser, Subcommand};
use lingxi_core::config::Config;
use lingxi_core::discovery;
use lingxi_core::protocol;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, RwLock};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(name = "lingxi", version, about = "灵犀：局域网文件直传")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// 启动服务，等待接收文件
    Serve {
        /// 接收文件保存目录
        #[arg(long, default_value = "./received")]
        dir: PathBuf,
        /// 覆盖默认端口
        #[arg(long)]
        port: Option<u16>,
        /// 设备显示名
        #[arg(long)]
        alias: Option<String>,
    },
    /// 扫描局域网内的设备
    Discover {
        /// 扫描时长（秒）
        #[arg(long, default_value_t = 3)]
        seconds: u64,
        #[arg(long)]
        port: Option<u16>,
    },
    /// 发送文件或目录到指定设备（目录会递归展开）
    Send {
        /// 目标地址，形如 192.168.1.8 或 192.168.1.8:53317
        target: String,
        /// 一个或多个文件/目录路径
        #[arg(required = true, num_args = 1..)]
        paths: Vec<PathBuf>,
        #[arg(long, default_value_t = lingxi_core::DEFAULT_PORT)]
        port: u16,
        /// 对端证书指纹（64 位 hex），不传则为 TOFU 信任首次连接
        #[arg(long)]
        fingerprint: Option<String>,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .try_init();

    let cli = Cli::parse();

    match cli.cmd {
        Cmd::Serve { dir, port, alias } => {
            let mut cfg = Config::with_save_dir(dir);
            if let Some(p) = port {
                cfg.port = p;
            }
            if let Some(a) = alias {
                cfg.alias = a;
            }

            let (tx, mut rx) = mpsc::unbounded_channel::<lingxi_core::event::Event>();
            tokio::spawn(async move {
                while let Some(ev) = rx.recv().await {
                    println!("{}", ev.to_json());
                }
            });

            let devices = Arc::new(RwLock::new(HashMap::new()));
            println!("lingxi serving, alias={}", cfg.alias);
            protocol::serve(cfg, tx, devices).await?;
        }
        Cmd::Discover { seconds, port } => {
            let port = port.unwrap_or(lingxi_core::DEFAULT_PORT);
            println!("scanning for {seconds}s on port {port} ...");
            let devices = discovery::discover_once(port, Duration::from_secs(seconds)).await?;
            if devices.is_empty() {
                println!("no device found");
            }
            for d in devices {
                let fp = if d.fingerprint.len() >= 16 {
                    &d.fingerprint[..16]
                } else {
                    d.fingerprint.as_str()
                };
                println!("{}\t{}:{}\t{}\t{}", d.alias, d.ip, d.port, fp, d.id);
            }
        }
        Cmd::Send {
            target,
            paths,
            port,
            fingerprint,
        } => {
            let addr_str = if target.contains(':') {
                target.clone()
            } else {
                format!("{target}:{port}")
            };
            let addr: SocketAddr = addr_str.parse()?;

            let expected = match fingerprint {
                Some(hex) => Some(lingxi_core::tls::from_hex(&hex)?),
                None => {
                    println!("warning: no --fingerprint given, trusting peer certificate (TOFU)");
                    None
                }
            };

            let (tx, mut rx) = mpsc::unbounded_channel::<lingxi_core::event::Event>();
            tokio::spawn(async move {
                while let Some(ev) = rx.recv().await {
                    println!("{}", ev.to_json());
                }
            });

            println!("sending {} item(s) -> {}", paths.len(), addr);
            protocol::send_paths(addr, &paths, expected, tx).await?;
            println!("done");
        }
    }

    Ok(())
}
