# PierWave Agent

PierWave 节点 Agent：反向连接主控，把下发的期望状态收敛到本机（Xray / realm / nftables / 隧道）。

PierWave node agent. It connects back to the master over WebSocket and converges the
desired state onto the machine (Xray, realm, nftables, tunnels).

## 与主控的关系 / Relationship with the master

- 协议来自 `pierwave-proto`，按 tag 固定（当前 `proto-v0.1.0`，`PROTOCOL_VERSION = 30`）。
- 通用工具（私有文件权限、发布验签、错误类型）来自 `pierwave-common`，按 tag 固定。
- 本仓库独立发版，版本号与主控不同；主控按 `protocol_version` 做特性门禁。
- The wire protocol and shared helpers are pinned by git tags. This repository
  releases on its own schedule; the master gates features by `protocol_version`.

## 构建 / Build

```bash
cargo build --release
```

静态构建（发布用）：`cross build --release --target x86_64-unknown-linux-musl`。

## 测试 / Test

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

## 安装 / Install

主控面板的「一键安装」会下发带 token 的安装命令；也可以手动运行：

```bash
curl -fsSL https://github.com/jacob-bytes/pierwave-agent/releases/latest/download/install.sh | sudo bash -s -- --token <TOKEN> --master <MASTER_URL>
```

## 发布 / Release

tag 使用 `v*`，发布说明必须以 `feat:` / `fix:` / `docs:` / `chore:` / `refactor:` / `perf:` / `test:` 开头。
发布产物附带 `SHA256SUMS-<target>` 与 Ed25519 签名，公钥与主控一致。
