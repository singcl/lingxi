# lingxi（灵犀）

[![CI](https://github.com/singcl/lingxi/actions/workflows/ci.yml/badge.svg)](https://github.com/singcl/lingxi/actions/workflows/ci.yml)

局域网内设备直传文件：无账号、无服务器、不经过云端。

> 工程名 `lingxi`，中文名「灵犀」——心有灵犀一点通。

## 状态

M1 骨架阶段：核心库可编译，CLI 可完成「发现 → 传输」闭环。UI 端尚未接入。

## 结构

```
core/         lingxi_core：发现、协议、传输、C ABI，零平台依赖
cli/          lingxi_cli：命令行调试工具（bin 名 lingxi）
contracts/    JSON Schema、错误码、事件样例（单一事实源）
xtask/        统一开发命令入口
docs/         开发方案、工程规范
```

## 快速验证

两个终端，同一个 WiFi：

```bash
# 终端 A：起服务，接收目录 ./received
cargo run -p lingxi_cli -- serve --dir ./received

# 终端 B：扫描设备
cargo run -p lingxi_cli -- discover --seconds 3

# 终端 B：发送（可多文件 / 目录，目录递归展开并保留相对结构）
cargo run -p lingxi_cli -- send 127.0.0.1 ./Cargo.toml
cargo run -p lingxi_cli -- send 127.0.0.1 ./docs ./Cargo.toml
```

同机自测时用 `127.0.0.1`，跨设备时用扫描到的 IP。

## 门禁

```bash
cargo run -p xtask -- check      # fmt + clippy + test
```

## 当前实现说明

- 传输层为 **TLS 1.2/1.3**（rustls + ring），证书首次启动自动生成并持久化到配置目录，指纹随 UDP announce 广播。
- 指纹校验采用 **TOFU**：`send --fingerprint <64位hex>` 严格比对，不传则接受任意自签证书（首次连接用）。
- 指纹不匹配返回 `ERR_TLS_FINGERPRINT`，连接直接中止。
- `auto_accept` 默认 `true`（骨架阶段免去确认交互），正式版默认改为 `false` 并要求用户确认。
- C 头文件由 cbindgen 生成，需先 `cargo install cbindgen`。

## 协议

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/lingxi/v1/info` | 设备信息 |
| POST | `/api/lingxi/v1/prepare-upload` | 提交文件清单（含 `relativePath`，决定接收端落盘位置），换取 sessionId 与令牌 |
| POST | `/api/lingxi/v1/upload?sessionId=&fileId=&token=` | 流式上传单个文件 |

发现：UDP 组播 `224.0.0.167:53317`，2s 心跳，15s 过期，报文携带证书指纹。

连接：HTTPS，自签证书 + SHA-256 指纹固定（TOFU）。

详见 [docs/开发方案.md](docs/开发方案.md) 与 [docs/工程规范.md](docs/工程规范.md)。
