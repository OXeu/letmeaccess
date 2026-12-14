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
  └─▶ letmeaccessd   校验 alice 的公钥和对 demo 的访问权限
        └─▶ demo.example.org   用网关密钥登录，并校验固定的 host_key
```

## 特性

- **无需数据库**：单个 `letmeaccess.yaml`（`0600`），原子写入。
- **仅公钥鉴权**：按 `用户名:目标` 路由登录，固定上游主机公钥。
- **默认拒绝访问**。每个用户只能访问明确授权的目标。
- **实时管理**：通过 `0600` Unix 套接字管理用户、公钥、目标和会话（支持 `--json`）。
- **即时撤销**：移除公钥或目标、重载配置后，受影响的会话立即断开。
- **完整 SSH 转发**：支持 shell/PTY、exec、SFTP 和 `-L` 端口转发，拒绝 X11 与 agent 转发。

> 帮助和运行时提示默认为英文。使用 `--lang zh` 或设置 `LETMEACCESS_LANG=zh` 可切换为简体中文。两个程序也会读取 `LC_ALL`、`LC_MESSAGES` 和 `LANG`。

## 快速开始

需要 Rust 1.98.1+。

**1. 安装并启动**

```sh
cargo install --locked letmeaccess   # 同时安装 `letmeaccess` 和 `letmeaccessd`
letmeaccess init
letmeaccessd &
```

普通用户的默认配置文件为 `$HOME/.letmeaccess/letmeaccess.yaml`，root 用户的为 `/etc/letmeaccess/letmeaccess.yaml`。

也可以在源码目录运行 `cargo build --locked --release --bins`，再把 `target/release` 加入 `PATH`。

**作为服务运行**（可选）

在使用 systemd 的系统上，可用以下命令替换 `letmeaccess init` 和 `letmeaccessd &`。首次启动时，服务会自动创建缺失的配置文件。

```sh
letmeaccess service install   # 普通用户默认安装为用户服务
```

root 默认安装为系统服务。如果使用 `sudo letmeaccess service install`，后续的 `letmeaccess` 命令也要加上 `sudo`。

**2. 在目标主机上信任网关**

```sh
letmeaccess gateway-key | head -n 1
```

将这一行（第一行公钥 `ssh-ed25519 ...`，不是第二行的 `SHA256:` 指纹）追加到目标账户的 `~/.ssh/authorized_keys`。

**3. 添加目标和用户，授权后连接**

```sh
# demo-host.pub 是已核实的目标主机公钥
letmeaccess targets add demo --host demo.example.org --user remote --host-key-file demo-host.pub
letmeaccess targets test demo
letmeaccess keys add alice --label 笔记本 --key-file ~/.ssh/id_ed25519.pub
letmeaccess access grant alice demo
# letmeaccess access grant alice demo --user ops   # 可选，指定远程登录账户
ssh -p 2222 alice:demo@127.0.0.1
```

## 典型场景：把局域网设备分享给 GitHub 朋友

1. 让网关监听所有 IPv4 接口，并在防火墙中放行 TCP 端口 `2222`。网关需要有公网 IP，或由路由器将公网端口 `2222` 转发到网关的 `2222` 端口。

   ```sh
   letmeaccess service install --listen 0.0.0.0:2222
   ```

2. 添加局域网设备。确认前，**通过设备控制台或其他可信渠道核对显示的 SHA256 指纹**。使用自己的 SSH 凭据登录 `ubuntu` 账户，安装网关公钥。

   ```sh
   letmeaccess targets add lab --host 192.168.1.50 --user ubuntu --fetch-host-key --install-gateway-key
   ```

3. 导入 Bob 的 GitHub 公钥，授予两小时的访问权限。授权到期时，现有会话会自动断开。

   ```sh
   letmeaccess share lab --github bob --expires 2h
   ```

4. 将 `<PUBLIC_IP>` 替换为你的公网 IP，把下面的命令发给 Bob 执行。

   ```sh
   ssh -p 2222 bob:lab@<PUBLIC_IP>
   ```

5. 如需提前结束访问，运行 `letmeaccess access revoke bob lab`。

## 常用命令

全局选项包括 `--json`、`--lang <en|zh>`（`LETMEACCESS_LANG`）和 `--socket <路径>`（`LETMEACCESS_SOCK`）。root 用户的默认套接字路径为 `/run/letmeaccess/letmeaccess.sock`。普通用户默认使用 `$XDG_RUNTIME_DIR/letmeaccess.sock`，未设置 `XDG_RUNTIME_DIR` 时使用 `$HOME/.letmeaccess/letmeaccess.sock`。

| 任务 | 命令 |
| --- | --- |
| 查看网关状态 | `letmeaccess status` |
| 安装为 systemd 服务 | `letmeaccess service install` |
| 查看网关公钥 | `letmeaccess gateway-key` |
| 将目标分享给 GitHub 用户 | `letmeaccess share lab --github bob --expires 2h` |
| 列出 / 添加 / 测试 / 移除目标 | `letmeaccess targets list \| add \| test \| remove` |
| 添加目标并获取主机公钥 | `letmeaccess targets add lab --host 192.168.1.50 --user ubuntu --fetch-host-key` |
| 列出 / 添加 / 移除用户公钥 | `letmeaccess keys list \| add \| remove` |
| 导入 GitHub 公钥 | `letmeaccess keys add bob --github bob` |
| 授予 / 撤销目标访问权限 | `letmeaccess access grant alice demo` · `letmeaccess access revoke alice demo` |
| 授予临时访问权限 | `letmeaccess access grant bob lab --expires 2h` |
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
