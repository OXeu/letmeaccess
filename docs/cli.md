# CLI and daemon reference

Every `letmeaccess` command and `letmeaccessd` option. Back to the [README](../README.md).

## Language

Both programs support English (`en`, the default) and Simplified Chinese (`zh`). They use the first non-empty setting in this order, falling back to English.

`--lang` > `LETMEACCESS_LANG` > `LC_ALL` > `LC_MESSAGES` > `LANG` > `en`

## `letmeaccess` global options

| Option | Meaning |
| --- | --- |
| `-s, --socket <path>` | Control socket. Env `LETMEACCESS_SOCK`, default `./letmeaccess.sock`. |
| `--json` | Print machine-readable JSON. |
| `--lang <en\|zh>` | Set the language for help and runtime messages. Env `LETMEACCESS_LANG`. |
| `-h, --help` | Show help. |

## Offline commands

These do not need a running daemon.

| Command | Notes |
| --- | --- |
| `init [--config <path>] [--listen <host:port>] [--force]` | Creates a `0600` config. Defaults: `./letmeaccess.yaml`, `127.0.0.1:2222`. Refuses to overwrite without `--force`. |
| `validate [--config <path>]` | Checks the YAML and prints user, key, and target counts. |

## Online commands

These talk to `letmeaccessd` over the control socket.

| Command | Alias | Notes |
| --- | --- | --- |
| `status` | | Version, listen address, counts, active sessions. |
| `gateway-key` | | Gateway public key (line 1) and fingerprint (line 2). |
| `reload` | | Re-read the YAML. An invalid file keeps the old config. |
| `users` | | Users and their key counts. |
| `keys list [user]` | `key ls` | List keys, optionally for one user. |
| `keys add <user> --label <name> (--key <pubkey> \| --key-file <path\|->) [--id <id>]` | | `--id` is auto-generated if omitted. |
| `keys remove <user> <id-or-fingerprint>` | `key rm` | |
| `targets list` | `target ls` | |
| `targets add <slug> --host <host> [--port <n>] [--user <name>] (--host-key <pubkey> \| --host-key-file <path\|->)` | | Defaults: port `22`, user `root`. |
| `targets remove <slug>` | `target rm` | |
| `targets test <slug>` | | Logs in to the target with the gateway key. |
| `verify <user> (--key <pubkey> \| --key-file <path\|->) [--target <slug>]` | `check` | Dry-run of an access decision. |
| `sessions list` | `session ls` | |
| `sessions kick (<session-id> \| --user <user> \| --target <slug>)` | | Disconnects matching sessions. |

`-` as a file path reads a one-line OpenSSH public key from stdin.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success (`verify`: authorized). |
| `1` | `verify` denied access. |
| `2` | Error: bad arguments, daemon unreachable, invalid config. |

## `letmeaccessd` options

| Option | Env | Meaning |
| --- | --- | --- |
| `--config <path>` | `LETMEACCESS_CONFIG` | YAML config. Default `letmeaccess.yaml`. |
| `--socket <path>` | `LETMEACCESS_SOCK` | Overrides `socket` in the YAML. |
| `--listen <addr>` | `LETMEACCESS_LISTEN` | Overrides `listen` in the YAML. |
| `--lang <en\|zh>` | `LETMEACCESS_LANG` | Set the language for help and runtime messages. |
| `--init-if-missing` | | Create a default config if the file does not exist. |
| `-h, --help` · `-V, --version` | | |

## Signals

| Signal | Effect |
| --- | --- |
| `SIGHUP` | Reload the config. An invalid file keeps the old one. |
| `SIGINT`, `SIGTERM` | Graceful shutdown. Active sessions are disconnected. |
