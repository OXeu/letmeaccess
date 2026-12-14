# Operations

Security model, logging, limits, and troubleshooting. Back to the [README](../README.md).

## Security model

- **Public-key auth only**: password login is disabled.
- **Target access is denied by default.** For `ssh alice:demo@gateway`, Alice needs a valid key and a grant for `demo` or `"*"` in `users.alice.targets`. Users with no grants cannot reach any target.
- **Remote account.** The gateway uses `targets.demo.username` unless Alice's grant overrides it, for example with `{ target: demo, username: ops }`. An exact grant takes precedence over `"*"`.
- **Host-key pinning**: the target must present exactly the configured `host_key`. Certificates are rejected.
- **Restricted forwarding**: shell/PTY, exec, subsystems (SFTP), and `-L` are relayed. X11 and agent forwarding are rejected.
- **Instant revocation.** Revoking access with `letmeaccess access revoke`, changing the remote username, or removing or changing a key or target immediately disconnects only affected sessions. After manual YAML edits, run `letmeaccess reload` or send `SIGHUP` for the same effect.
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
| Permission denied for a valid key | Check `letmeaccess access list <user>`, then run `letmeaccess verify alice --key-file alice.pub --target demo` for the affected user and target. |
| Target rejects public-key auth | Check the remote username reported by `verify --target`. Make sure line 1 of `letmeaccess gateway-key` is in that account's `authorized_keys`. |
| Key generation fails at startup | Check that the daemon can write to the key directory. It automatically generates missing Ed25519 keys in-process without `ssh-keygen`. |
