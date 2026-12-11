//! 端到端集成测试：起服务 → 发文件 → 校验落盘内容。

use lingxi_core::config::Config;
use lingxi_core::discovery::DeviceMap;
use lingxi_core::protocol;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, RwLock};

/// 借系统分配一个空闲 TCP 端口后立即释放，用于测试。
fn pick_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind probe");
    let port = listener.local_addr().expect("local addr").port();
    drop(listener);
    port
}

#[tokio::test]
async fn send_and_receive_file() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let recv_dir = tmp.path().join("recv");
    let src = tmp.path().join("hello.txt");
    tokio::fs::write(&src, b"hello lingxi")
        .await
        .expect("write src");

    let port = pick_port();
    let (tx, _rx) = mpsc::unbounded_channel();
    let devices: DeviceMap = Arc::new(RwLock::new(HashMap::new()));
    let cfg = Config {
        alias: "test".to_string(),
        port,
        save_dir: recv_dir.clone(),
        device_id: "test-device".to_string(),
        auto_accept: true,
    };

    tokio::spawn(async move {
        let _ = protocol::serve(cfg, tx, devices).await;
    });

    // 等待监听就绪
    tokio::time::sleep(Duration::from_millis(600)).await;

    let (stx, _srx) = mpsc::unbounded_channel();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
    protocol::send_file(addr, &src, stx)
        .await
        .expect("send file");

    let dest = recv_dir.join("hello.txt");
    let content = tokio::fs::read(&dest).await.expect("read dest");
    assert_eq!(content, b"hello lingxi");
}

#[test]
fn sanitize_rejects_traversal_and_reserved() {
    use lingxi_core::protocol::sanitize_file_name;

    assert!(sanitize_file_name("../../etc/passwd").is_ok());
    assert_eq!(
        sanitize_file_name("../../etc/passwd").expect("ok"),
        "passwd"
    );
    assert!(sanitize_file_name("CON").is_err());
    assert!(sanitize_file_name("com1.txt").is_err());
    assert!(sanitize_file_name("").is_err());
    assert!(sanitize_file_name("..").is_err());
    assert_eq!(sanitize_file_name("a:b*c?.txt").expect("ok"), "abc.txt");
}
