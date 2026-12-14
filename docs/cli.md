# CLI and daemon reference

Every `letmeaccess` command and `letmeaccessd` option. Back to the [README](../README.md).

## Language

Both programs support English (`en`, the default) and Simplified Chinese (`zh`). They use the first non-empty setting in this order, falling back to English.

`--lang` > `LETMEACCESS_LANG` > `LC_ALL` > `LC_MESSAGES` > `LANG` > `en`

## `letmeaccess` global options

| Option | Meaning |
| --- | --- |
| `-s, --socket <path>` | Control socket. Env `LETMEACCESS_SOCK`. See [default paths](#default-paths). |
| `--json` | Print machine-readable JSON. |
| `--lang <en\|zh>` | Set the language for help and runtime messages. Env `LETMEACCESS_LANG`. |
| `-h, --help` | Show help. |

## Default paths

`letmeaccess init`, `letmeaccess validate`, and `letmeaccessd` share the same default config path. The CLI and the generated YAML use the same default socket.

| Account | Config | Control socket |
| --- | --- | --- |
| Root | `/etc/letmeaccess/letmeaccess.yaml` | `/run/letmeaccess/letmeaccess.sock` |
| Other users | `$HOME/.letmeaccess/letmeaccess.yaml` | `$XDG_RUNTIME_DIR/letmeaccess.sock`, falling back to `$HOME/.letmeaccess/letmeaccess.sock` if `XDG_RUNTIME_DIR` is unset |

## Offline commands

Neither command needs a running daemon. Both use the [default config path](#default-paths) unless you pass `--config`.

| Command | Notes |
| --- | --- |
| `init [--config <path>] [--listen <host:port>] [--force]` | Creates a `0600` config. The default listen address is `127.0.0.1:2222`. Refuses to overwrite without `--force`. |
| `validate [--config <path>]` | Checks the YAML and prints user, key, and target counts. |

## Systemd service

The default scope is system for root and user for everyone else.

| Command | Action |
| --- | --- |
| `letmeaccess service unit` | Print the generated unit without installing it. |
| `letmeaccess service install` | Write `<name>.service` with mode `0644`, then run `systemctl daemon-reload` and `systemctl enable --now <name>.service`. |
| `letmeaccess service uninstall` | Disable and stop the service, remove the unit file, then run `systemctl daemon-reload`. |

User services use `systemctl --user` for all steps.

| Flag | Commands | Effect |
| --- | --- | --- |
| `--user` | All | Select the user service manager. Mutually exclusive with `--system`. |
| `--system` | All | Select the system service manager. |
| `--name <name>` | All | Set the unit name without the `.service` suffix. Default `letmeaccess`. |
| `--config <path>` | `unit`, `install` | Set the daemon's config path. |
| `--listen <host:port>` | `unit`, `install` | Override the YAML listen address. |
| `--binary <path>` | `unit`, `install` | Set the path to the `letmeaccessd` executable. |
| `--run-as <user>` | `unit`, `install` | Run the daemon as this account. Valid only with `--system`. |
| `--socket <path>` (global) | `unit`, `install` | Write the specified control socket path into the unit. |
| `--unit-dir <path>` | `install`, `uninstall` | Override the unit directory. Defaults to `/etc/systemd/system` for system units and `~/.config/systemd/user` for user units. |
| `--no-enable` | `install` | Skip enabling the service. |
| `--no-start` | `install` | Skip starting the service immediately. |
| `--no-systemctl` | `install`, `uninstall` | Only write or remove the unit file. Skip all `systemctl` calls. |
| `--json` (global) | All | Print the result as JSON. |

The unit starts `letmeaccessd --config <cfg> --socket <sock> [--listen <host:port>] --init-if-missing`. Its `ExecReload` sends `SIGHUP`. System units use `NoNewPrivileges`, `PrivateTmp`, `ProtectSystem=strict`, and `ReadWritePaths` for writable directories. `RuntimeDirectory=letmeaccess` creates `/run/letmeaccess`.

## Online commands

These talk to `letmeaccessd` over the control socket.

| Command | Alias | Notes |
| --- | --- | --- |
| `status` | | Version, listen address, counts, active sessions. |
| `gateway-key` | | Gateway public key (line 1) and fingerprint (line 2). |
| `reload` | | Re-read the YAML. An invalid file keeps the old config. |
| `users` | | Lists each user's key count and target grants. JSON includes `target_count` and `targets` per user. |
| `keys list [user]` | `key ls` | List keys, optionally for one user. |
| `keys add <user> --label <name> (--key <pubkey> \| --key-file <path\|->) [--id <id>]` | | `--id` is auto-generated if omitted. |
| `keys remove <user> <id-or-fingerprint>` | `key rm` | |
| `targets list` | `target ls` | |
| `targets add <slug> --host <host> [--port <n>] [--user <name>] (--host-key <pubkey> \| --host-key-file <path\|->)` | | Defaults: port `22`, user `root`. |
| `targets remove <slug>` | `target rm` | Leaves user grants intact. |
| `targets test <slug>` | | Logs in to the target with the gateway key. |
| `verify <user> (--key <pubkey> \| --key-file <path\|->) [--target <slug>]` | `check` | Checks the key. With `--target`, also checks the grant (exit `1` if denied) and reports the remote username (`remote_username` in JSON). |
| `sessions list` | `session ls` | Shows the remote username for each session (`remote_username` in JSON). |
| `sessions kick (<session-id> \| --user <user> \| --target <slug>)` | | Disconnects matching sessions. |

`-` as a file path reads a one-line OpenSSH public key from stdin.

### `access` commands

Target access is denied by default. A registered key alone grants no access.

| Command | Alias | Notes |
| --- | --- | --- |
| `letmeaccess access list [user]` | `access ls` | Lists grants for all users or one user. |
| `letmeaccess access grant <user> <target>... [--user <remote-user>]` | `access add` | Creates the user if needed. Re-granting updates the remote username override. |
| `letmeaccess access revoke <user> <target>...` | `access rm` | Fails if the user does not exist or any listed grant is missing. |

Quote `'*'` in the shell to grant all targets. An exact grant takes precedence over `'*'`. If you revoke the exact grant while `'*'` remains, the wildcard still allows access.

`--user` overrides the remote login account for the specified targets. Without an override, the gateway uses the target's configured username.

```sh
letmeaccess access grant alice demo staging
letmeaccess access grant alice prod --user ops
letmeaccess access revoke alice staging
```

Revoking access or changing the effective remote username immediately disconnects only affected sessions.

With `--json`, each grant in `users` or `access list` includes `target` and, if set, the `remote_username` override. In `verify --target` and `sessions list`, `remote_username` is the effective login account.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success (`verify`: authorized). |
| `1` | `verify` denied access. |
| `2` | Error, such as bad arguments, an unreachable daemon, an invalid config, or a failed service command. |

## `letmeaccessd` options

| Option | Env | Meaning |
| --- | --- | --- |
| `--config <path>` | `LETMEACCESS_CONFIG` | YAML config. See [default paths](#default-paths). |
| `--socket <path>` | `LETMEACCESS_SOCK` | Overrides `socket` in the YAML. See [default paths](#default-paths) for the generated value. |
| `--listen <addr>` | `LETMEACCESS_LISTEN` | Overrides `listen` in the YAML. |
| `--lang <en\|zh>` | `LETMEACCESS_LANG` | Set the language for help and runtime messages. |
| `--init-if-missing` | | Create a default config if the file does not exist. |
| `-h, --help` · `-V, --version` | | |

## Signals

| Signal | Effect |
| --- | --- |
| `SIGHUP` | Reload the config. An invalid file keeps the old one. |
| `SIGINT`, `SIGTERM` | Graceful shutdown. Active sessions are disconnected. |
