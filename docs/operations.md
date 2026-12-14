# Operations

Security model, logging, limits, and troubleshooting. Back to the [README](../README.md).

## Security model

- **Public-key authentication.** The gateway accepts only public keys. When installing the gateway key on a target, your local `ssh` client may prompt for that account's password.
- **Target access is denied by default.** For `ssh alice:demo@gateway`, Alice needs a valid key and a grant for `demo` or `"*"` in `users.alice.targets`. Users with no grants cannot reach any target.
- **Remote account.** The gateway uses `targets.demo.username` unless Alice's grant overrides it, for example with `{ target: demo, username: ops }`. An exact grant takes precedence over `"*"`.
- **Host-key pinning.** The target must present exactly the configured `host_key`. Certificates are rejected. Before accepting a fetched key, verify its SHA256 fingerprint through the target console or with its administrator over a trusted channel. Use `--yes` only after independent verification.
- **GitHub imports.** `keys add --github` and `share` fetch public keys over HTTPS from GitHub by default. Confirm the GitHub account with your friend. Use a separate gateway username for each person because imported keys can use all of that user's grants.
- **Restricted forwarding**: shell/PTY, exec, subsystems (SFTP), and `-L` are relayed. X11 and agent forwarding are rejected.
- **Instant revocation.** Revoking access with `letmeaccess access revoke`, changing the remote username, or removing or changing a key or target immediately disconnects only affected sessions. After manual YAML edits, run `letmeaccess reload` or send `SIGHUP` for the same effect.
- **Least privilege**: config and control socket default to `0600`, key directories to `0700`.

## Temporary access

Use `letmeaccess share lab --github bob --expires 2h` or `letmeaccess access grant bob lab --expires 2h`. The daemon schedules disconnection at the exact grant expiry time, without polling. At that deadline it disconnects affected sessions and denies new logins. An expired exact grant still takes precedence over `"*"`.

Revoke access promptly when it's no longer needed. Before running `letmeaccess access revoke bob lab`, check `letmeaccess access list bob`. If Bob also has a valid `"*"` grant, removing the exact grant lets him reach `lab` through the wildcard again.

Expiry and revocation leave imported keys registered. GitHub imports are a snapshot. Remove unwanted keys with `letmeaccess keys remove <user> <id-or-fingerprint>`.

## Exposing the gateway

The default listener, `127.0.0.1:2222`, accepts local connections only. To listen on all IPv4 interfaces, use `--listen 0.0.0.0:PORT` with the chosen TCP port.

```sh
letmeaccess service install --listen 0.0.0.0:2222
letmeaccess status
```

For a standalone daemon, run `letmeaccessd --listen 0.0.0.0:2222`. Restart a running daemon after changing the listen address. Check the active address with `letmeaccess status`.

Allow inbound TCP traffic on the gateway port in the firewall, limiting source addresses where possible. For internet access, the gateway needs a public IP or a router forwarding the public port to the gateway's LAN address and listening port. Give your friend the public address and external port. The LAN target's SSH port can stay private.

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
| `share` warns about a loopback-only listener, or SSH works only locally | Check `letmeaccess status`. [Expose the gateway](#exposing-the-gateway), restart it, and verify the firewall and router rules. |
| Target host key mismatch | Confirm the key change with the target's admin, update `host_key`, then `letmeaccess validate && letmeaccess reload`. |
| Permission denied for a valid key | Check `letmeaccess access list <user>`, then run `letmeaccess verify alice --key-file alice.pub --target demo` for the affected user and target. |
| Session disconnected and login denied after a grant expired | Check `letmeaccess access list bob` for an expired exact grant, even if `*` is present. If access is still needed, renew with `letmeaccess access grant bob lab --expires 2h`. Repeat any intended `--user` override. |
| Target rejects public-key auth | Check the remote username reported by `verify --target`. Make sure line 1 of `letmeaccess gateway-key` is in that account's `authorized_keys`. |
| Key generation fails at startup | Check that the daemon can write to the key directory. It automatically generates missing Ed25519 keys in-process without `ssh-keygen`. |
