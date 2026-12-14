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
| `users` | | Lists each user's key count, grants, and expiries. JSON includes `target_count` and `targets` per user. |
| `share <target> --github <GH_USER> [--as <username>] [--user <remote-user>] [--expires <duration>]` | | [Share a target](#sharing-a-target) and print an SSH command to send. |
| `keys list [user]` | `key ls` | List keys, optionally for one user. |
| `keys add <user> [--label <name>] (--key <pubkey> \| --key-file <path\|-> \| --github <GH_USER>) [--id <id>]` | | [Register one or more keys](#importing-user-keys). |
| `keys remove <user> <id-or-fingerprint>` | `key rm` | |
| `targets list` | `target ls` | |
| `targets add <slug> --host <host> [--port <n>] [--user <name>] (--host-key <key> \| --host-key-file <path\|-> \| --fetch-host-key) [-y\|--yes] [--install-gateway-key]` | | [Pin a host key and optionally install the gateway key](#setting-up-a-target). |
| `targets install-key <slug>` | | Install the gateway client public key on an existing target. |
| `targets remove <slug>` | `target rm` | Leaves user grants intact. |
| `targets test <slug>` | | Logs in to the target with the gateway key. |
| `verify <user> (--key <pubkey> \| --key-file <path\|->) [--target <slug>]` | `check` | Checks one key. With `--target`, also checks the grant (exit `1` if denied) and reports the remote account and grant expiry. |
| `sessions list` | `session ls` | Shows the remote account and grant expiry for each session. |
| `sessions kick (<session-id> \| --user <user> \| --target <slug>)` | | Disconnects matching sessions. |

Use `-` as a file path to read from stdin.

### Importing user keys

`letmeaccess keys add` accepts exactly one of `--key`, `--key-file`, or `--github`. Repeating an import skips already registered keys.

| Flag | Effect |
| --- | --- |
| `--key <pubkey>` | Supply one OpenSSH public key inline. |
| `--key-file <path\|->` | Read one or more OpenSSH public keys, one per line, from a file or stdin. |
| `--github <GH_USER>` | Use `curl` to fetch every public key from `https://github.com/<GH_USER>.keys`. |
| `--label <name>` | Label the imported keys. GitHub imports default to `github:<GH_USER>`. |
| `--id <id>` | Set an ID for a single key only. Otherwise IDs are generated automatically. |

Both `keys add --github` and `share` require `curl`. Set `LETMEACCESS_GITHUB_BASE_URL` to override `https://github.com` for GitHub Enterprise or testing. The CLI appends `/<GH_USER>.keys` to the base URL.

```sh
letmeaccess keys add bob --github bob
letmeaccess --json keys add alice --label work --key-file work.pub
```

With `--json`, a single newly added key is a key object. A multi-key import returns `{"added":[...],"skipped":N}`. The array contains the new key objects and `skipped` counts duplicates. For example, importing the same two keys again returns `{"added":[],"skipped":2}`.

### Setting up a target

`letmeaccess targets add` requires exactly one host key source. The host key identifies the server. The gateway client key lets the gateway sign in to that server.

| Flag | Effect |
| --- | --- |
| `--host <host>` | Required target hostname or IP address. |
| `--port <n>` | Target SSH port, default `22`. |
| `--user <name>` | Target login account, default `root`. |
| `--host-key <key>` | Supply a host public key or `ssh-keyscan` / `known_hosts` output inline. |
| `--host-key-file <path\|->` | Read the same formats from a file or stdin. |
| `--fetch-host-key` | Connect to the target, show its SHA256 fingerprint, and ask for confirmation (`[y/N]`). |
| `-y`, `--yes` | Accept the fetched key without prompting. Required for non-interactive fetching. |
| `--install-gateway-key` | Install the gateway client public key after adding the target. |

For `ssh-keyscan` and `known_hosts` input, the CLI ignores the host column and prefers Ed25519. Supply only lines for the intended host. **Verify the fingerprint out of band** with the target administrator or console before accepting a fetched key, including before using `--yes`.

```sh
letmeaccess targets add lab --host 192.168.1.50 --user ubuntu --fetch-host-key
letmeaccess targets install-key lab
letmeaccess targets test lab
```

Both `--install-gateway-key` and `targets install-key <slug>` run local `ssh` with the target's host key pinned. You authenticate to the target account with your own credentials, SSH agent, or a password prompt. The command appends the gateway public key to that account's `~/.ssh/authorized_keys` only if missing.

### Sharing a target

`letmeaccess share lab --github bob --expires 2h` imports Bob's GitHub keys, grants access to `lab`, and prints an SSH command to send to Bob. It warns if the daemon listens only on loopback. See [exposing the gateway](operations.md#exposing-the-gateway) for remote access.

| Flag | Effect |
| --- | --- |
| `--github <GH_USER>` | Required GitHub account to import keys from. |
| `--as <username>` | Gateway username to receive the keys and grant. Defaults to the GitHub username. Use this flag if the GitHub name fails the [gateway username rules](configuration.md#validation-rules). |
| `--user <remote-user>` | Override the login account on the target. The gateway key must be authorized for that account. |
| `--expires <duration>` | Limit the grant using the [duration syntax](#access-commands) below. |

### `access` commands

Target access is denied by default. A registered key alone grants no access.

| Command | Alias | Notes |
| --- | --- | --- |
| `letmeaccess access list [user]` | `access ls` | Lists grants and expiries for all users or one user. |
| `letmeaccess access grant <user> <target>... [--user <remote-user>] [--expires <duration>\|never]` | `access add` | Creates the user if needed. Re-granting replaces both the remote account override and the expiry. |
| `letmeaccess access revoke <user> <target>...` | `access rm` | Fails if the user does not exist or any listed grant is missing. |

Quote `'*'` in the shell to grant all targets. An exact grant takes precedence over `'*'` **even after expiry**. An expired exact grant denies access. Revoking that grant lets a valid wildcard apply again.

`--user` overrides the remote login account for the specified targets. Without an override, the gateway uses the target's configured username.

`--expires` takes a positive duration measured from the time of the grant. Use whole numbers with `s` for seconds (`30s`), `m` for minutes (`30m`), `h` for hours (`2h`), `d` for days (`7d`), or `w` for weeks (`1w`). Combine units without spaces, as in `1h30m`. Omit `--expires` or use `--expires never` for a grant with no expiry.

```sh
letmeaccess access grant alice demo staging
letmeaccess access grant alice prod --user ops --expires 1h30m
letmeaccess access grant alice prod --user ops --expires never
letmeaccess access revoke alice staging
```

When a grant expires, the gateway automatically disconnects affected sessions and denies new logins. Revoking access or changing the effective remote username also immediately disconnects affected sessions.

With `--json`, `expires_at` is an absolute Unix timestamp in seconds. Permanent grants omit this field.

| Command | JSON output |
| --- | --- |
| `access list`, `access grant`, `access revoke` | Array of grants, e.g. `[{"username":"alice","target":"prod","remote_username":"ops","expires_at":1893456000}]`. The account override is optional. |
| `users` | Array of users. Each user's `targets` array contains grant objects, e.g. `{"target":"prod","remote_username":"ops","expires_at":1893456000}`. |
| `verify --target` | One result object with `authorized`, the effective `remote_username` and the grant's `expires_at` when applicable. |
| `sessions list` | Array of session objects with the effective `remote_username` and `expires_at` for temporary access. |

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
