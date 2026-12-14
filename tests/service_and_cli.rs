mod support;

use std::{
    fs,
    os::unix::{fs::PermissionsExt, net::UnixListener},
    path::Path,
    process::Output,
};

use letmeaccess::{
    config::{KeyConfig, UserConfig, YamlConfig},
    protocol::{GatewayKeyView, KeyView, StatusView, TargetView, UserSummary, VerifyResult},
};
use russh::keys::{HashAlg, PublicKey};
use tokio::process::Command;

use support::{CONFIG, Fixture, check_code, free_address, run};

fn assert_error(output: &Output, path: &Path) {
    assert!(!output.status.success());
    assert!(output.stdout.is_empty(), "错误信息应写入标准错误输出");
    let message = std::str::from_utf8(&output.stderr).unwrap();
    assert!(!message.trim().is_empty());
    assert!(
        message.contains(path.to_str().unwrap()),
        "错误未包含完整路径，{message}"
    );
}

fn c_locale(command: &mut Command) -> &mut Command {
    command
        .env_remove("LETMEACCESS_LANG")
        .env("LC_ALL", "C")
        .env_remove("LC_MESSAGES")
        .env("LANG", "C")
}

#[tokio::test]
async fn cli_and_daemon_help_follow_language_flag_and_environment() {
    let test = Fixture::new();
    let address = free_address();
    for (args, lang, heading) in [
        (&["--help"][..], None, "Usage:"),
        (&["--lang", "zh", "--help"], None, "用法"),
        (&["--help"], Some("zh"), "用法"),
        (&["--lang", "en", "--help"], Some("zh"), "Usage:"),
    ] {
        for mut command in [test.cli(&[]), test.daemon(address)] {
            c_locale(&mut command).args(args);
            if let Some(lang) = lang {
                command.env("LETMEACCESS_LANG", lang);
            }
            let output = run(&mut command).await;
            check_code(&output, 0);
            let help = std::str::from_utf8(&output.stdout).unwrap();
            assert!(help.contains(heading), "{command:?}\n{help}");
        }
    }
}

#[tokio::test]
async fn missing_socket_error_follows_language_flag() {
    let test = Fixture::new();
    let output = run(c_locale(&mut test.cli(&["status"]))).await;
    assert_error(&output, &test.socket);
    let message = std::str::from_utf8(&output.stderr).unwrap();
    assert!(message.contains("letmeaccessd"), "{message}");
    assert!(
        !message.chars().any(|ch| ('一'..='鿿').contains(&ch)),
        "{message}"
    );

    let output = run(c_locale(&mut test.cli(&["--lang", "zh", "status"]))).await;
    assert_error(&output, &test.socket);
    let message = std::str::from_utf8(&output.stderr).unwrap();
    assert!(message.contains("套接字"), "{message}");
}

#[tokio::test]
async fn offline_init_validate_and_unavailable_socket() {
    let test = Fixture::new();
    test.init().await;
    let config = test.dir.join(CONFIG);
    assert_eq!(
        fs::metadata(&config).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let original = fs::read(&config).unwrap();
    let duplicate = run(&mut test.cli(&["init", "--config", CONFIG])).await;
    assert!(!duplicate.status.success());
    assert_eq!(fs::read(&config).unwrap(), original);

    let mut yaml: YamlConfig = serde_yaml_ng::from_slice(&original).unwrap();
    assert_eq!(yaml.socket, test.socket);
    yaml.users.insert(
        "alice".into(),
        UserConfig {
            keys: vec![KeyConfig {
                id: None,
                label: "开发机".into(),
                public_key: test.keygen("alice").await,
                created_at: None,
            }],
        },
    );
    fs::write(&config, serde_yaml_ng::to_string(&yaml).unwrap()).unwrap();
    let summary: serde_json::Value = test.json(&["validate", "--config", CONFIG]).await;
    assert_eq!(summary["config_path"], config.to_str().unwrap());
    assert_eq!(summary["user_count"], 1);
    assert_eq!(summary["key_count"], 1);
    assert_eq!(summary["target_count"], 0);

    let unavailable = run(&mut test.cli(&["status"])).await;
    assert_error(&unavailable, &test.socket);
    let invalid = b"users: [";
    fs::write(&config, invalid).unwrap();
    let validation = run(&mut test.cli(&["validate", "--config", CONFIG])).await;
    assert_error(&validation, &config);
}

#[tokio::test]
async fn stale_socket_is_replaced_and_active_socket_is_preserved() {
    let test = Fixture::new();
    test.init().await;
    drop(UnixListener::bind(&test.socket).expect("创建待清理的 Unix 控制套接字"));
    assert!(test.socket.exists());
    let daemon = test.start().await;
    let status: StatusView = test.json(&["status"]).await;
    assert_eq!(status.socket_mode, "0600");
    assert_eq!(
        fs::metadata(&test.socket).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // 第二个进程使用不同的 TCP 端口，确保拒绝启动的原因是控制套接字已被占用。
    let other = free_address();
    assert_ne!(other.to_string(), status.listen);
    let duplicate = run(&mut test.daemon(other)).await;
    assert_error(&duplicate, &test.socket);
    let current: StatusView = test.json(&["status"]).await;
    assert_eq!(current.pid, status.pid);
    test.stop(daemon).await;
    assert_error(&run(&mut test.cli(&["status"])).await, &test.socket);
}

async fn verify(test: &Fixture, file: &str, code: i32) -> VerifyResult {
    let output = run(&mut test.cli(&[
        "verify",
        "alice",
        "--key-file",
        file,
        "--target",
        "demo",
        "--json",
    ]))
    .await;
    check_code(&output, code);
    let result: VerifyResult = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result.username, "alice");
    assert_eq!(result.target.as_deref(), Some("demo"));
    assert_eq!(result.authorized, code == 0);
    if !result.authorized {
        assert!(result.reason.as_deref().is_some_and(|s| !s.is_empty()));
    }
    result
}

#[tokio::test]
async fn cli_persists_keys_and_targets_and_distinguishes_verify_exit_codes() {
    let test = Fixture::new();
    test.init().await;
    let daemon = test.start().await;
    let status: StatusView = test.json(&["status"]).await;
    assert_eq!(status.config_path, test.dir.join(CONFIG).to_str().unwrap());
    assert_eq!(
        (status.user_count, status.key_count, status.target_count),
        (0, 0, 0)
    );
    let gateway: GatewayKeyView = test.json(&["gateway-key"]).await;
    let public = PublicKey::from_openssh(&gateway.public_key).unwrap();
    assert_eq!(
        gateway.fingerprint,
        public.fingerprint(HashAlg::Sha256).to_string()
    );
    assert_eq!(status.gateway_key_fingerprint, gateway.fingerprint);

    let alice = test.keygen("alice").await;
    let host_key = test.keygen("host").await;
    let key = test.add_key().await;
    assert_eq!(key.username, "alice");
    assert_eq!(key.label, "开发机");
    assert_eq!(key.public_key, alice);
    assert!(!key.id.is_empty());
    let keys: Vec<KeyView> = test.json(&["keys", "list", "alice"]).await;
    assert_eq!(keys, std::slice::from_ref(&key));
    let users: Vec<UserSummary> = test.json(&["users"]).await;
    assert_eq!(
        users,
        [UserSummary {
            username: "alice".into(),
            key_count: 1
        }]
    );

    let target = test.add_target("demo", 22, &host_key).await;
    assert_eq!(target.slug, "demo");
    assert_eq!(target.username, "remote");
    assert_eq!(target.host_key, host_key);
    let targets: Vec<TargetView> = test.json(&["targets", "list"]).await;
    assert_eq!(targets, std::slice::from_ref(&target));
    let config = test.dir.join(CONFIG);
    let saved: YamlConfig = serde_yaml_ng::from_slice(&fs::read(&config).unwrap()).unwrap();
    assert_eq!(saved.users["alice"].keys[0].public_key, alice);
    assert_eq!(saved.targets["demo"].host_key, host_key);

    let allowed = verify(&test, "alice.pub", 0).await;
    assert_eq!(allowed.key_id.as_ref(), Some(&key.id));
    test.keygen("unregistered").await;
    verify(&test, "unregistered.pub", 1).await;
    let missing =
        run(&mut test.cli(&["verify", "alice", "--key-file", "missing.pub", "--json"])).await;
    check_code(&missing, 2);
    assert!(missing.stdout.is_empty());
    assert!(!missing.stderr.is_empty());

    let removed: KeyView = test.json(&["keys", "remove", "alice", &key.id]).await;
    assert_eq!(removed, key);
    verify(&test, "alice.pub", 1).await;
    let removed: TargetView = test.json(&["targets", "remove", "demo"]).await;
    assert_eq!(removed, target);
    assert!(
        test.json::<Vec<KeyView>>(&["keys", "list"])
            .await
            .is_empty()
    );
    assert!(
        test.json::<Vec<TargetView>>(&["targets", "list"])
            .await
            .is_empty()
    );
    let saved: YamlConfig = serde_yaml_ng::from_slice(&fs::read(config).unwrap()).unwrap();
    assert!(saved.users.values().all(|user| user.keys.is_empty()));
    assert!(saved.targets.is_empty());
    test.stop(daemon).await;
}

#[tokio::test]
async fn reload_applies_valid_yaml_and_preserves_last_valid_authorization_on_error() {
    let test = Fixture::new();
    test.init().await;
    let daemon = test.start().await;
    test.keygen("alice").await;
    test.add_key().await;
    test.add_target("demo", 22, &test.keygen("host").await)
        .await;
    let config = test.dir.join(CONFIG);
    let mut edited: YamlConfig = serde_yaml_ng::from_slice(&fs::read(&config).unwrap()).unwrap();
    edited.users.get_mut("alice").unwrap().keys[0].public_key = test.keygen("replacement").await;
    fs::write(&config, serde_yaml_ng::to_string(&edited).unwrap()).unwrap();
    verify(&test, "alice.pub", 0).await;
    let status: StatusView = test.json(&["reload"]).await;
    assert_eq!(status.key_count, 1);
    verify(&test, "alice.pub", 1).await;
    verify(&test, "replacement.pub", 0).await;

    edited.users.clear();
    edited.targets.get_mut("demo").unwrap().port = 0;
    let invalid = serde_yaml_ng::to_string(&edited).unwrap();
    fs::write(&config, &invalid).unwrap();
    let failure = run(&mut test.cli(&["reload", "--json"])).await;
    assert_error(&failure, &config);
    assert_eq!(fs::read_to_string(&config).unwrap(), invalid);
    verify(&test, "replacement.pub", 0).await;
    verify(&test, "alice.pub", 1).await;
    test.stop(daemon).await;
}
