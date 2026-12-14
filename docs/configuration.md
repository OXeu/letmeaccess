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
      - demo                         # use demo's configured username
      - { target: prod, username: ops, expires_at: 1893456000 }
      # - "*"                        # grant all targets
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
| `users` | empty | Maps each gateway username to its keys and target grants. |
| `targets` | empty | Map of slug to target. |

- Relative paths in YAML resolve from the config file's directory, including a relative `socket` path.
- At startup, `letmeaccessd` automatically generates missing Ed25519 keys in-process. No `ssh-keygen` is needed.
- Unknown fields and duplicate names are rejected.

## User keys and target grants

Both lists are optional and default to `[]`.

| Field | Meaning |
| --- | --- |
| `users.<name>.keys` | Public keys that authenticate the user. |
| `users.<name>.targets` | Targets the user may access. An empty list denies access to every target, even with a valid key. |

Use a slug such as `demo` or the quoted wildcard `"*"` for a grant with no expiry or account override. The object form of `users.<name>.targets[]` accepts these fields.

| Field | Meaning |
| --- | --- |
| `target` | Required target slug or `"*"` for all targets. |
| `username` | Optional remote login account. Defaults to `targets.<slug>.username`. |
| `expires_at` | Optional positive integer giving the expiry in seconds since the Unix epoch. Omit for permanent access. The example expires at 00:00 UTC on 1 January 2030. |

An exact grant takes precedence over `"*"` **even after it expires**. At expiry the gateway disconnects active sessions for that grant and denies new logins. For example, if Alice also has a permanent `"*"` grant, she loses access to `prod` at the deadline. Removing the expired `prod` entry makes the wildcard apply again.

You can grant access before defining a target, as with `prod` above. `letmeaccess targets remove` leaves grants in place, so they apply again if you reuse the slug. The CLI keeps a user entry as long as it has any keys or grants.

## Validation rules

| Item | Rule |
| --- | --- |
| Username | 3–40 chars, starts with a letter, then letters, digits, `.`, `_`, `-`. |
| Key `label` | 1–80 chars, no control characters. |
| Key `id` | Optional, non-empty, unique per user. Default `key-` plus 12 hex chars of the fingerprint. |
| User target grant | Use a valid target slug or `"*"`. The target need not exist yet. Duplicate targets for the same user are rejected, even across shorthand and object forms. |
| Target slug | 1–63 chars, lowercase letters or digits at both ends, `-`, `_`, `.` allowed inside. |
| Target `host` | Domain name or IP address. No scheme, port, path, or spaces. |
| Target `port` | 1–65535. |
| Target `username` or grant override | 1–64 chars, no whitespace or control characters. |
| `public_key`, `host_key` | One-line OpenSSH public key. Comments are dropped. |

## Editing and reloading

```sh
letmeaccess validate && letmeaccess reload   # or: kill -HUP <pid>
```

- **Safe**: an invalid file is rejected and the previous config stays active.
- **Atomic writes.** The CLI saves `keys`, `access`, and `targets` changes by renaming a `0600` file.
- **Revocation.** Reloading immediately disconnects only sessions affected by key or target changes, loss of access, or a change in remote username.
- **Restart needed**: changes to `listen`, `host_key`, `client_key`, `socket`, or `socket_mode` apply only after restarting `letmeaccessd`.
