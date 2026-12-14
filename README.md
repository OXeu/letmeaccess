# letmeaccess

[![CI](https://github.com/OXeu/letmeaccess/actions/workflows/ci.yml/badge.svg)](https://github.com/OXeu/letmeaccess/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/letmeaccess.svg)](https://crates.io/crates/letmeaccess)
[![codecov](https://codecov.io/gh/OXeu/letmeaccess/graph/badge.svg?token=BMR17CE3LY)](https://codecov.io/gh/OXeu/letmeaccess)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Lightweight SSH bastion gateway with YAML config, public-key auth, and a local Unix-socket CLI. No database required.

English | [简体中文](README.zh-CN.md)

License: MIT · Rust: 1.98.1+ · Platform: Unix

```text
ssh -p 2222 alice:demo@gateway
  └─▶ letmeaccessd   checks alice's key and access to demo
        └─▶ demo.example.org   logs in with the gateway key, verifies the pinned host_key
```

## Highlights

- **Zero database**: one `letmeaccess.yaml` (`0600`), written atomically.
- **Public-key only**: `user:target` login routing with pinned upstream host keys.
- **Target access is denied by default.** Grant each user access to specific targets.
- **Live control**: manage users, keys, targets, and sessions over a `0600` Unix socket (`--json` supported).
- **Instant revocation**: removing a key or target, or reloading, disconnects affected sessions.
- **Full SSH relay**: shell/PTY, exec, SFTP, and `-L` forwarding. X11 and agent forwarding are rejected.

> Help and runtime messages default to English. Use `--lang zh` or `LETMEACCESS_LANG=zh` for Simplified Chinese. Both programs also honor `LC_ALL`, `LC_MESSAGES`, and `LANG`.

## Quickstart

Requires Rust 1.98.1+.

**1. Install and start**

```sh
cargo install --locked letmeaccess   # installs `letmeaccess` and `letmeaccessd`
letmeaccess init
letmeaccessd &
```

The default config is `$HOME/.letmeaccess/letmeaccess.yaml` for regular users and `/etc/letmeaccess/letmeaccess.yaml` for root.

To build from a checkout, run `cargo build --locked --release --bins`, then add `target/release` to your `PATH`.

**Run as a service** (optional)

On systemd hosts, you can replace `letmeaccess init` and `letmeaccessd &` with a single command. The service creates a missing config on first start.

```sh
letmeaccess service install   # User service when run as a non-root user
```

Root defaults to a system service. If you use `sudo letmeaccess service install`, run the following `letmeaccess` commands with `sudo` too.

**2. Trust the gateway on your target host**

```sh
letmeaccess gateway-key | head -n 1
```

Append that line (`ssh-ed25519 ...`, not the `SHA256:` fingerprint on line 2) to `~/.ssh/authorized_keys` of the target account.

**3. Add a target and a user, grant access, then connect**

```sh
# demo-host.pub = the target's verified SSH host public key
letmeaccess targets add demo --host demo.example.org --user remote --host-key-file demo-host.pub
letmeaccess targets test demo
letmeaccess keys add alice --label laptop --key-file ~/.ssh/id_ed25519.pub
letmeaccess access grant alice demo
# letmeaccess access grant alice demo --user ops   # Optional remote account override
ssh -p 2222 alice:demo@127.0.0.1
```

## Common commands

Global flags include `--json`, `--lang <en|zh>` (`LETMEACCESS_LANG`), and `--socket <path>` (`LETMEACCESS_SOCK`). The socket defaults to `/run/letmeaccess/letmeaccess.sock` for root. Other users get `$XDG_RUNTIME_DIR/letmeaccess.sock` or, if unset, `$HOME/.letmeaccess/letmeaccess.sock`.

| Task | Command |
| --- | --- |
| Gateway status | `letmeaccess status` |
| Install as systemd service | `letmeaccess service install` |
| Gateway public key | `letmeaccess gateway-key` |
| List / add / test / remove targets | `letmeaccess targets list \| add \| test \| remove` |
| List / add / remove user keys | `letmeaccess keys list \| add \| remove` |
| Grant / revoke target access | `letmeaccess access grant alice demo` · `letmeaccess access revoke alice demo` |
| Check access (exit 0 allow, 1 deny, 2 error) | `letmeaccess verify alice --key-file alice.pub --target demo` |
| List / kick sessions | `letmeaccess sessions list` · `sessions kick <id>` |
| Validate, then apply edits | `letmeaccess validate && letmeaccess reload` |

## Documentation

- [CLI and daemon reference](docs/cli.md): every command, flag, and exit code
- [Configuration guide](docs/configuration.md): YAML schema and validation rules
- [Operations](docs/operations.md): security model, logging, troubleshooting

## License

[MIT](LICENSE)
