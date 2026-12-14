# letmeaccess

[![CI](https://github.com/OXeu/letmeaccess/actions/workflows/ci.yml/badge.svg)](https://github.com/OXeu/letmeaccess/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/letmeaccess.svg)](https://crates.io/crates/letmeaccess)
[![codecov](https://codecov.io/gh/OXeu/letmeaccess/graph/badge.svg?token=BMR17CE3LY)](https://codecov.io/gh/OXeu/letmeaccess)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

轻量级 SSH 跳板网关：YAML 配置、公钥鉴权、本机 Unix 套接字 CLI，无需数据库。

[English](README.md) | 简体中文

许可证：MIT · Rust：1.98.1+ · 平台：Unix

```text
ssh -p 2222 alice:demo@gateway
  └─▶ letmeaccessd   在 YAML 中校验 alice 的公钥
        └─▶ demo.example.org   用网关密钥登录，并校验固定的 host_key
```

## 特性

- **无需数据库**：单个 `letmeaccess.yaml`（`0600`），原子写入。
- **仅公钥鉴权**：按 `用户名:目标` 路由登录，固定上游主机公钥。
- **实时管理**：通过 `0600` Unix 套接字管理用户、公钥、目标和会话（支持 `--json`）。
- **即时撤销**：移除公钥或目标、重载配置后，受影响的会话立即断开。
- **完整 SSH 转发**：支持 shell/PTY、exec、SFTP 和 `-L` 端口转发，拒绝 X11 与 agent 转发。

> 帮助和运行时提示默认为英文。使用 `--lang zh` 或设置 `LETMEACCESS_LANG=zh` 可切换为简体中文。两个程序也会读取 `LC_ALL`、`LC_MESSAGES` 和 `LANG`。

## 快速开始

需要 Rust 1.98.1+。

**1. 安装并启动**

```sh
cargo install --locked letmeaccess   # 同时安装 `letmeaccess` 和 `letmeaccessd`
mkdir -p -m 700 "$HOME/.letmeaccess" && cd "$HOME/.letmeaccess"
letmeaccess init
letmeaccessd --config letmeaccess.yaml &
```

也可以在源码目录构建：`cargo build --locked --release --bins`，再把 `target/release` 加入 `PATH`。

**2. 在目标主机上信任网关**

```sh
letmeaccess gateway-key | head -n 1
```

将这一行（第一行公钥 `ssh-ed25519 ...`，不是第二行的 `SHA256:` 指纹）追加到目标账户的 `~/.ssh/authorized_keys`。

**3. 添加目标和用户，然后连接**

```sh
# demo-host.pub 是已核实的目标主机公钥
letmeaccess targets add demo --host demo.example.org --user remote --host-key-file demo-host.pub
letmeaccess targets test demo
letmeaccess keys add alice --label 笔记本 --key-file ~/.ssh/id_ed25519.pub
ssh -p 2222 alice:demo@127.0.0.1
```

## 常用命令

全局选项包括 `--json`、`--lang <en|zh>`（`LETMEACCESS_LANG`）和 `--socket <路径>`（`LETMEACCESS_SOCK`，默认 `./letmeaccess.sock`）。

| 任务 | 命令 |
| --- | --- |
| 查看网关状态 | `letmeaccess status` |
| 查看网关公钥 | `letmeaccess gateway-key` |
| 列出 / 添加 / 测试 / 移除目标 | `letmeaccess targets list \| add \| test \| remove` |
| 列出 / 添加 / 移除用户公钥 | `letmeaccess keys list \| add \| remove` |
| 核验授权（退出码 0 允许，1 拒绝，2 出错） | `letmeaccess verify alice --key-file alice.pub --target demo` |
| 列出 / 断开会话 | `letmeaccess sessions list` · `sessions kick <会话ID>` |
| 校验并应用修改 | `letmeaccess validate && letmeaccess reload` |

## 文档

以下文档为英文：

- [CLI 与守护进程参考](docs/cli.md)：全部命令、选项和退出码
- [配置指南](docs/configuration.md)：YAML 字段与校验规则
- [运维](docs/operations.md)：安全模型、日志与排错

## 许可证

[MIT](LICENSE)
