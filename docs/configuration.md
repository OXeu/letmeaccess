# Configuration

Schema and rules for `letmeaccess.yaml`. Back to the [README](../README.md).

By default, `letmeaccess init`, `letmeaccess validate`, and `letmeaccessd` use `/etc/letmeaccess/letmeaccess.yaml` for root and `$HOME/.letmeaccess/letmeaccess.yaml` for other users.

## Example

```yaml
version: 1
listen: 127.0.0.1:2222
host_key: keys/ssh-host-ed25519      # gateway server key, auto-generated
client_key: keys/ssh-client-ed25519  # key used to log in to targets, auto-generated
socket: /run/letmeaccess/letmeaccess.sock  # root's default
socket_mode: "0600"
users:
  alice:
    keys:
      - id: key-1a2b3c4d5e6f         # optional
        label: laptop
        public_key: ssh-ed25519 AAAA...
targets:
  demo:
    host: demo.example.org
    port: 22                         # optional, default 22
    username: remote                 # optional, default root
    host_key: ssh-ed25519 AAAA...    # the target's verified host key
```

`letmeaccess init` writes a starter file with empty `users` and `targets` and the absolute socket path for the current user.

## Top-level fields

| Field | Default | Notes |
| --- | --- | --- |
| `version` | `1` | Must be `1`. |
| `listen` | `127.0.0.1:2222` | `host:port` or `[::1]:port`. |
| `host_key` | `keys/ssh-host-ed25519` | Gateway's SSH host private key. |
| `client_key` | `keys/ssh-client-ed25519` | Private key for logging in to targets. Must be unencrypted. |
| `socket` | `/run/letmeaccess/letmeaccess.sock` for root, `$XDG_RUNTIME_DIR/letmeaccess.sock` for other users | If `XDG_RUNTIME_DIR` is unset, non-root users default to `$HOME/.letmeaccess/letmeaccess.sock`. |
| `socket_mode` | `"0600"` | Octal `0000`–`0777`. Other-write is rejected. |
| `users` | empty | Map of username to `keys`. |
| `targets` | empty | Map of slug to target. |

- Relative paths in YAML resolve from the config file's directory, including a relative `socket` path.
- At startup, `letmeaccessd` automatically generates missing Ed25519 keys in-process. No `ssh-keygen` is needed.
- Unknown fields and duplicate names are rejected.

## Validation rules

| Item | Rule |
| --- | --- |
| Username | 3–40 chars, starts with a letter, then letters, digits, `.`, `_`, `-`. |
| Key `label` | 1–80 chars, no control characters. |
| Key `id` | Optional, non-empty, unique per user. Default `key-` plus 12 hex chars of the fingerprint. |
| Target slug | 1–63 chars, lowercase letters or digits at both ends, `-`, `_`, `.` allowed inside. |
| Target `host` | Domain name or IP address. No scheme, port, path, or spaces. |
| Target `port` | 1–65535. |
| Target `username` | 1–64 chars, no whitespace or control characters. |
| `public_key`, `host_key` | One-line OpenSSH public key. Comments are dropped. |

## Editing and reloading

```sh
letmeaccess validate && letmeaccess reload   # or: kill -HUP <pid>
```

- **Safe**: an invalid file is rejected and the previous config stays active.
- **Atomic**: CLI changes (`keys`, `targets`) are saved as a `0600` file via rename.
- **Revocation**: sessions whose key or target changed are disconnected on reload.
- **Restart needed**: changes to `listen`, `host_key`, `client_key`, `socket`, or `socket_mode` apply only after restarting `letmeaccessd`.
