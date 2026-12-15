use std::os::unix::fs::{MetadataExt, PermissionsExt};

use russh::{MethodKind, MethodSet, keys::HashAlg};

use super::*;
use crate::i18n::{Locale, t, with_locale};
use crate::keys::GatewayKeys;

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(".cache/agent-work/letmeaccess-tests")
            .join(Uuid::new_v4().to_string());
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn config(&self) -> PathBuf {
        self.0.join("gateway.yaml")
    }

    fn load(&self, yaml: &str) -> Result<LoadedConfig> {
        fs::write(self.config(), yaml)?;
        load_config(&self.config())
    }

    async fn keys(&self) -> GatewayKeys {
        GatewayKeys::load_or_create(
            &self.0.join("keys/ssh-host-ed25519"),
            &self.0.join("keys/ssh-client-ed25519"),
        )
        .await
        .unwrap()
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn default_paths_are_absolute() {
    assert!(default_socket_path().is_absolute());
    assert!(default_config_path().is_absolute());
}

#[test]
fn minimal_config_and_sample_resolve_paths() {
    let dir = Directory::new();
    let config = dir.load("{}").unwrap();
    assert_eq!(config.path, dir.config());
    assert_eq!(config.listen, "127.0.0.1:2222");
    assert_eq!(config.host_key, dir.0.join("keys/ssh-host-ed25519"));
    assert_eq!(config.client_key, dir.0.join("keys/ssh-client-ed25519"));
    assert_eq!(config.socket, default_socket_path());
    assert!(config.socket.is_absolute());
    assert_eq!(config.socket_mode, 0o600);
    assert!(config.users.is_empty() && config.targets.is_empty());

    let socket = Path::new("控制 #1: ssh.sock");
    let sample = sample_config_yaml("[::1]:2222", socket);
    assert!(sample.contains('#'));
    let config = dir.load(&sample).unwrap();
    assert_eq!(config.listen, "[::1]:2222");
    assert_eq!(config.host_key, dir.0.join("keys/ssh-host-ed25519"));
    assert_eq!(config.client_key, dir.0.join("keys/ssh-client-ed25519"));
    assert_eq!(config.socket, dir.0.join(socket));
    assert_eq!(
        serde_yaml_ng::from_str::<serde_yaml_ng::Value>(&sample).unwrap()["version"],
        1
    );
}

#[test]
fn config_errors_include_file_and_rejected_entry() {
    let dir = Directory::new();
    for locale in [Locale::En, Locale::Zh] {
        with_locale(locale, || check_rejected_entries(&dir));
    }
    for listen in [
        "localhost",
        ":22",
        "::1:22",
        "bad host:2222",
        "host:0",
        "host:65536",
        "host:+22",
    ] {
        assert!(
            dir.load(&format!("listen: '{listen}'")).is_err(),
            "{listen}"
        );
    }
}

fn check_rejected_entries(dir: &Directory) {
    for (yaml, detail) in [
        (
            "version: 2",
            t("version", "不支持配置版本 2，请设置 version 为 1"),
        ),
        ("unknown: true", "unknown"),
        ("socket_mode: '0666'", t("socket", "套接字")),
        ("socket: ''", "socket"),
        ("users: {dev: {keys: []}, dev: {keys: []}}", "dev"),
        (
            "targets: {local: {host: localhost, host_key: ''}, local: {host: localhost, host_key: ''}}",
            t("duplicate", "重复"),
        ),
        ("users: {dev: {keys: [], unknown: true}}", "dev"),
        (
            "users: {dev: {keys: [{label: a, public_key: b, unknown: true}]}}",
            "dev",
        ),
        (
            "users: {dev: {targets: [demo, {target: demo, username: ops}]}}",
            "demo",
        ),
        ("users: {dev: {targets: ['*', '*']}}", "*"),
        ("users: {dev: {targets: ['dev*']}}", "dev"),
        (
            "users: {dev: {targets: [{target: demo, username: 'a b'}]}}",
            "dev",
        ),
        (
            "users: {dev: {targets: [{target: demo, user: ops}]}}",
            "dev",
        ),
        ("users: {ab: {keys: []}}", "ab"),
        (
            "users: {dev: {keys: [{label: ' ', public_key: ''}]}}",
            "dev",
        ),
        (
            "users: {dev: {keys: [{label: 工作, public_key: ''}]}}",
            "dev",
        ),
        (
            "targets: {test: {host: localhost, host_key: '', unknown: true}}",
            "test",
        ),
        ("targets: {Bad: {host: localhost, host_key: ''}}", "Bad"),
        (
            "targets: {test: {host: localhost, port: 0, host_key: ''}}",
            "test",
        ),
        (
            "targets: {test: {host: localhost, port: 65536, host_key: ''}}",
            "test",
        ),
        ("targets: {test: {host: 'bad host', host_key: ''}}", "test"),
        (
            "targets: {test: {host: localhost, username: ' ', host_key: ''}}",
            "test",
        ),
        ("targets: {test: {host: localhost, host_key: ''}}", "test"),
    ] {
        let message = dir.load(yaml).unwrap_err().to_string();
        assert!(
            message.contains(dir.config().to_str().unwrap()),
            "{message}"
        );
        assert!(message.contains(detail), "{message}");
    }
}

#[test]
fn user_grants_round_trip_in_canonical_form_without_keys_or_target_definitions() {
    let dir = Directory::new();
    let config = dir
        .load(
            "
version: 1
users:
  alice:
    targets: [demo, {target: prod, username: ops}, '*', {target: extra}]
  bob: {}
",
        )
        .unwrap();
    let alice = &config.users["alice"];
    assert!(alice.keys.is_empty());
    assert_eq!(alice.targets["demo"], LoadedGrant::default());
    assert_eq!(alice.targets["prod"].username.as_deref(), Some("ops"));
    assert_eq!(alice.targets["*"], LoadedGrant::default());
    assert!(config.users["bob"].is_empty());
    save_loaded_config_atomic(&config.path, &config).unwrap();
    let saved = fs::read_to_string(&config.path).unwrap();
    assert_eq!(saved, serde_yaml_ng::to_string(&config.to_yaml()).unwrap());
    let yaml: serde_json::Value = serde_yaml_ng::from_str(&saved).unwrap();
    assert_eq!(yaml["version"], 1);
    assert_eq!(
        yaml["users"]["alice"]["targets"],
        serde_json::json!([
            "*", "demo", "extra", {"target": "prod", "username": "ops"}
        ])
    );
    assert!(yaml["users"]["bob"].get("targets").is_none());
    assert_eq!(load_config(&config.path).unwrap().users, config.users);
}

#[tokio::test]
async fn gateway_generates_and_reuses_private_keys() {
    let dir = Directory::new();
    let keys = dir.keys().await;
    let config = keys.server_config();
    assert_eq!(
        config.methods,
        MethodSet::from(&[MethodKind::PublicKey][..])
    );
    assert_eq!(config.auth_rejection_time.as_secs(), 1);
    assert_eq!(config.auth_rejection_time_initial, Some(Duration::ZERO));
    assert!(config.nodelay);
    assert_eq!(config.channel_buffer_size, 32);
    assert_eq!(config.window_size, 4 * 1024 * 1024);
    assert_eq!(config.maximum_packet_size, 32768);
    assert_eq!(
        config.preferred.cipher.first(),
        Some(&russh::cipher::AES_128_GCM)
    );
    assert_eq!(config.inactivity_timeout.unwrap().as_secs(), 3600);
    assert_eq!(
        fs::metadata(dir.0.join("keys")).unwrap().mode() & 0o777,
        0o700
    );
    let key_files = fs::read_dir(dir.0.join("keys")).unwrap();
    assert_eq!(key_files.count(), 2);
    for name in ["ssh-host-ed25519", "ssh-client-ed25519"] {
        let path = dir.0.join("keys").join(name);
        assert_eq!(fs::metadata(path).unwrap().mode() & 0o777, 0o600);
    }
    let client = keys.client_private_key();
    assert_ne!(
        client.public_key().key_data(),
        config.keys[0].public_key().key_data()
    );
    assert_eq!(keys.client_algorithm, "ssh-ed25519");
    assert_eq!(
        keys.client_fingerprint,
        client.public_key().fingerprint(HashAlg::Sha256).to_string()
    );
    assert_eq!(keys.client_public_key, dir.keys().await.client_public_key);
}

#[tokio::test]
async fn loaded_config_round_trips_without_losing_key_identity() {
    let dir = Directory::new();
    let keys = dir.keys().await;
    let public_key = &keys.client_public_key;
    let host_key = keys.server_config().keys[0]
        .public_key()
        .to_openssh()
        .unwrap();
    let yaml = format!(
        "listen: localhost:2222
socket_mode: '0640'
users:
  dev:
    keys:
      - label: ' 工作 '
        public_key: {public_key} 工作
        created_at: 1700000000
      - label: 备用
        id: backup
        public_key: {host_key}
  ops:
    keys:
      - label: 工作
        public_key: {public_key}
targets:
  local:
    host: ::1
    host_key: {host_key}
"
    );
    let config = dir.load(&yaml).unwrap();
    let key = &config.users["dev"].keys[0];
    assert_eq!(key.id, config.users["ops"].keys[0].id);
    assert_eq!(key.id.len(), 16);
    assert!(
        key.id
            .strip_prefix("key-")
            .unwrap()
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
    );
    assert_eq!(key.fingerprint, keys.client_fingerprint);
    assert_eq!(
        &key.key_data,
        keys.client_private_key().public_key().key_data()
    );
    assert_eq!(key.label, "工作");
    assert_eq!(key.created_at, Some(1700000000));
    assert_eq!(config.users["dev"].keys[1].id, "backup");
    let target = &config.targets["local"];
    assert_eq!(target.username, "root");
    assert_eq!(target.port, 22);
    assert_eq!(target.parsed_host_key.to_openssh().unwrap(), host_key);
    let client = &target.client_config;
    assert_eq!(client.preferred.key.as_ref(), &[Algorithm::Ed25519]);
    assert!(client.nodelay);
    assert_eq!(client.channel_buffer_size, 32);
    assert_eq!(client.window_size, 4 * 1024 * 1024);
    assert_eq!(client.maximum_packet_size, 32768);
    assert_eq!(
        client.preferred.cipher.first(),
        Some(&russh::cipher::AES_128_GCM)
    );
    assert_eq!(client.keepalive_interval, Some(Duration::from_secs(30)));
    assert_eq!(client.keepalive_max, 3);
    assert_eq!(client.inactivity_timeout, Some(Duration::from_secs(3600)));
    assert_eq!(config.socket_mode, 0o640);
    save_loaded_config_atomic(&config.path, &config).unwrap();
    assert_eq!(
        fs::read_to_string(&config.path).unwrap(),
        serde_yaml_ng::to_string(&config.to_yaml()).unwrap()
    );
    let reloaded = load_config(&config.path).unwrap();
    assert_eq!(config.users, reloaded.users);
    assert_eq!(config.targets, reloaded.targets);
    assert_eq!(config.socket_mode, reloaded.socket_mode);
    assert_eq!(config.host_key, reloaded.host_key);
    assert_eq!(config.client_key, reloaded.client_key);
    assert_eq!(config.socket, reloaded.socket);
    assert_eq!(config.listen, reloaded.listen);

    let duplicate_id = yaml.replace("id: backup", &format!("id: {}", key.id));
    let message = dir.load(&duplicate_id).unwrap_err().to_string();
    assert!(
        message.contains("dev") && message.contains(&key.id),
        "{message}"
    );
    let duplicate_key = yaml.replace(&host_key, &format!("{public_key} 备用"));
    let message = dir.load(&duplicate_key).unwrap_err().to_string();
    assert!(
        message.contains("dev") && message.contains(&key.fingerprint),
        "{message}"
    );
}

#[test]
fn atomic_create_preserves_existing_file_and_error_kind() {
    let dir = Directory::new();
    let path = dir.config();
    write_file_atomic(&path, b"original", false).unwrap();
    let err = write_file_atomic(&path, b"replacement", false).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read(&path).unwrap(), b"original");
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
}

#[test]
fn atomic_save_replaces_file_and_cleans_up_after_rename_failure() {
    let dir = Directory::new();
    let path = dir.0.join("nested/gateway.yaml");
    let config = default_config("localhost:2222", Path::new("gateway.sock"));
    save_config_atomic(&path, &config).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    let old = fs::File::open(&path).unwrap();
    save_config_atomic(&path, &config).unwrap();
    let new = fs::metadata(&path).unwrap();
    assert_ne!(old.metadata().unwrap().ino(), new.ino());
    assert_eq!(new.mode() & 0o777, 0o600);
    assert!(save_config_atomic(path.parent().unwrap(), &config).is_err());
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
    assert_eq!(load_config(&path).unwrap().listen, "localhost:2222");
}

#[test]
fn expired_exact_grants_shadow_wildcards_and_expiry_round_trips() {
    let dir = Directory::new();
    let config = dir
        .load(
            "
users:
  alice:
    targets: [demo, {target: lab, expires_at: 10}, {target: '*', username: ops, expires_at: 20}]
targets:
  lab:
    host: localhost
    host_key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XFSqti
",
        )
        .unwrap();
    let mut alice = (*config.users["alice"]).clone();
    let lab = &config.targets["lab"];
    assert_eq!(
        alice.resolve_access(lab, 9),
        Ok(ResolvedAccess {
            remote_username: "root",
            expires_at: Some(10)
        })
    );
    assert_eq!(
        alice.resolve_access(lab, 10),
        Err(AccessDenial::Expired(10))
    );
    alice.targets.remove("lab");
    assert_eq!(
        alice.resolve_access(lab, 10),
        Ok(ResolvedAccess {
            remote_username: "ops",
            expires_at: Some(20)
        })
    );
    assert_eq!(
        alice.resolve_access(lab, 20),
        Err(AccessDenial::Expired(20))
    );
    alice.targets.remove("*");
    assert_eq!(alice.resolve_access(lab, 10), Err(AccessDenial::NotGranted));
    save_loaded_config_atomic(&config.path, &config).unwrap();
    assert_eq!(load_config(&config.path).unwrap().users, config.users);
    let yaml = serde_json::to_value(config.to_yaml()).unwrap();
    assert_eq!(
        yaml["users"]["alice"]["targets"],
        serde_json::json!([
            {"target":"*", "username":"ops", "expires_at":20}, "demo", {"target":"lab", "expires_at":10}
        ])
    );
    for bad in ["-1", "0", "1.5", "tomorrow"] {
        assert!(
            dir.load(&format!(
                "users: {{alice: {{targets: [{{target: lab, expires_at: {bad}}}]}}}}"
            ))
            .is_err()
        );
    }
}

#[tokio::test]
async fn yaml_writer_preserves_special_scalars_and_string_types() {
    let dir = Directory::new();
    let public_key = dir.keys().await.client_public_key;
    let mut yaml = default_config("[::1]:2222", Path::new("s: # sock\n\t\\\""));
    let labels = [
        "null",
        "TRUE",
        "0x20",
        "001",
        "1e3",
        "*",
        "---",
        "a: b",
        "\\\"#tag",
        "内\u{2028}行\u{2029}尾",
        "[1,2]",
        "!!str",
        "💻",
        ".nan",
    ];
    for (i, label) in labels.iter().enumerate() {
        yaml.users.insert(
            format!("dev{i}"),
            UserConfig {
                keys: vec![KeyConfig {
                    label: label.to_string(),
                    id: Some(format!(" {label} ")),
                    public_key: public_key.clone(),
                    created_at: Some(-1),
                }],
                targets: vec![
                    TargetGrantConfig::Target("123".into()),
                    TargetGrantConfig::Detailed {
                        target: "null".into(),
                        username: Some("#ops".into()),
                        expires_at: Some(i64::MAX),
                    },
                ],
            },
        );
    }
    yaml.targets.insert(
        "null".into(),
        TargetConfig {
            host: "::".into(),
            port: 22,
            username: "false".into(),
            host_key: public_key,
        },
    );
    let path = dir.config();
    // JSON uses the same string escaping for input except for YAML line breaks.
    fs::write(
        &path,
        serde_json::to_string(&yaml)
            .unwrap()
            .replace('\u{2028}', "\\u2028")
            .replace('\u{2029}', "\\u2029"),
    )
    .unwrap();
    let loaded = load_config(&path).unwrap();
    save_loaded_config_atomic(&path, &loaded).unwrap();
    let bytes = fs::read(&path).unwrap();
    let parsed: YamlConfig = serde_yaml_ng::from_slice(&bytes).unwrap();
    assert_eq!(
        serde_json::to_value(&parsed.users).unwrap(),
        serde_json::to_value(&yaml.users).unwrap()
    );
    assert_eq!(
        serde_json::to_value(&parsed.targets).unwrap(),
        serde_json::to_value(&yaml.targets).unwrap()
    );
    assert_eq!(parsed.listen, yaml.listen);
    assert_eq!(parsed.socket, loaded.socket);
    assert_eq!(load_config(&path).unwrap().users, loaded.users);
}
