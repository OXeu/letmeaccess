# Operations

Security model, logging, limits, and troubleshooting. Back to the [README](../README.md).

## Security model

- **Public-key auth only**: password login is disabled.
- **Host-key pinning**: the target must present exactly the configured `host_key`. Certificates are rejected.
- **Restricted forwarding**: shell/PTY, exec, subsystems (SFTP), and `-L` are relayed. X11 and agent forwarding are rejected.
- **Instant revocation**: removing or changing a key or target disconnects matching sessions.
- **Least privilege**: config and control socket default to `0600`, key directories to `0700`.

## Running under systemd

Choose one scope. Installation enables and starts the service by default. The daemon creates its config on first start if it's missing.

| Task | User service (non-root) | System service |
| --- | --- | --- |
| Install | `letmeaccess service install` | `sudo letmeaccess service install` |
| Check status | `systemctl --user status letmeaccess` | `systemctl status letmeaccess` |
| Reload config | `systemctl --user reload letmeaccess` | `sudo systemctl reload letmeaccess` |
| View logs | `journalctl --user -u letmeaccess` | `sudo journalctl -u letmeaccess` |
| Uninstall | `letmeaccess service uninstall` | `sudo letmeaccess service uninstall` |

Reload sends `SIGHUP` to `letmeaccessd`. To keep a user service running after logout, run `loginctl enable-linger <user>` for that account.

To run a system service under a dedicated account, install it with `sudo letmeaccess service install --system --run-as letmeaccess`. The account must already exist and have access to the daemon's files. See [service options](cli.md#systemd-service).

## Logging

`letmeaccessd` writes JSON logs to stderr. Set the level with `RUST_LOG` (default `letmeaccess=info`).

```sh
RUST_LOG=letmeaccess=debug letmeaccessd
```

## Limits

| Limit | Value |
| --- | --- |
| Connect to target | 15 s |
| Idle SSH client | 1 hour |
| Delay after failed login | 1 s |
| Control request timeout | 10 s |
| Max control message | 1 MiB |

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| Cannot reach the control socket | Check that `letmeaccessd` is running. Verify `--socket` or `LETMEACCESS_SOCK` and file permissions. |
| Target host key mismatch | Confirm the key change with the target's admin, update `host_key`, then `letmeaccess validate && letmeaccess reload`. |
| Target rejects public-key auth | Check the target `username`. Make sure line 1 of `letmeaccess gateway-key` is in that account's `authorized_keys`. |
| `ssh alice:demo@...` is rejected | Run `letmeaccess verify alice --key-file alice.pub --target demo` to see the reason. |
| Key generation fails at startup | Check that the daemon can write to the key directory. It automatically generates missing Ed25519 keys in-process without `ssh-keygen`. |
