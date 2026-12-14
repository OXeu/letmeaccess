mod support;

use std::{
    fs,
    os::unix::{fs::PermissionsExt, net::UnixListener},
    path::Path,
    process::Output,
};

use letmeaccess::{
    config::{KeyConfig, UserConfig, YamlConfig},
    protocol::{
        AccessGrantView, GatewayKeyView, KeyView, StatusView, TargetView, UserSummary, VerifyResult,
    },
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
            ..UserConfig::default()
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
            key_count: 1,
            target_count: 0,
            targets: vec![],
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

    let denied = verify(&test, "alice.pub", 1).await;
    assert_eq!(denied.remote_username, None);
    assert_eq!(
        denied.reason.as_deref(),
        Some(letmeaccess::i18n::t(
            "User alice is not authorized to access target demo",
            "用户 alice 无权访问目标 demo"
        ))
    );
    let timed: Vec<AccessGrantView> = test
        .json(&["access", "grant", "alice", "demo", "--expires", "1h30m"])
        .await;
    assert!(timed[0].expires_at.is_some());
    assert_eq!(
        verify(&test, "alice.pub", 0).await.expires_at,
        timed[0].expires_at
    );
    let grants = test.grant("demo").await;
    let allowed = verify(&test, "alice.pub", 0).await;
    assert_eq!(allowed.expires_at, None);
    assert_eq!(allowed.remote_username.as_deref(), Some("remote"));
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
    assert_eq!(
        test.json::<Vec<AccessGrantView>>(&["access", "list", "alice"])
            .await,
        grants
    );
    assert_eq!(
        test.json::<Vec<AccessGrantView>>(&["access", "rm", "alice", "demo"])
            .await,
        grants
    );
    assert!(test.json::<Vec<UserSummary>>(&["users"]).await.is_empty());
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
    test.grant("demo").await;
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

#[tokio::test]
async fn system_unit_uses_explicit_paths_and_prints_raw_text() {
    let test = Fixture::new();
    let output = run(test.command(env!("CARGO_BIN_EXE_letmeaccess")).args([
        "service",
        "unit",
        "--system",
        "--binary",
        "/usr/local/bin/letmeaccessd",
        "--config",
        "/etc/x.yaml",
        "--socket",
        "/run/x/s.sock",
    ]))
    .await;
    check_code(&output, 0);
    let text = std::str::from_utf8(&output.stdout).unwrap();
    assert!(text.starts_with("[Unit]\n"));
    assert!(text.contains("ExecStart=/usr/local/bin/letmeaccessd --config /etc/x.yaml --socket /run/x/s.sock --init-if-missing\n"), "{text}");
    assert!(text.contains("ReadWritePaths=/etc /run/x\n"), "{text}");
    assert!(text.ends_with("WantedBy=multi-user.target\n"));
}

#[tokio::test]
async fn service_scope_and_socket_environment_control_unit_defaults() {
    let test = Fixture::new();
    let preview = |scope| {
        let mut cmd = test.command(env!("CARGO_BIN_EXE_letmeaccess"));
        cmd.env("HOME", "/home/example")
            .env("XDG_RUNTIME_DIR", "/run/user/1000")
            .env("XDG_CONFIG_HOME", "/home/example/custom")
            .args([
                "service",
                "unit",
                scope,
                "--binary",
                "/bin/letmeaccessd",
                "--json",
            ]);
        cmd
    };
    let system = run(&mut preview("--system")).await;
    check_code(&system, 0);
    let unit: serde_json::Value = serde_json::from_slice(&system.stdout).unwrap();
    assert_eq!(unit["scope"], "system");
    assert_eq!(unit["unit_path"], "/etc/systemd/system/letmeaccess.service");
    assert!(unit["content"].as_str().unwrap().contains(
        "--config /etc/letmeaccess/letmeaccess.yaml --socket /run/letmeaccess/letmeaccess.sock "
    ));

    let user = run(&mut preview("--user")).await;
    check_code(&user, 0);
    let unit: serde_json::Value = serde_json::from_slice(&user.stdout).unwrap();
    assert_eq!(unit["scope"], "user");
    assert_eq!(unit["service_name"], "letmeaccess");
    assert_eq!(
        unit["unit_path"],
        "/home/example/custom/systemd/user/letmeaccess.service"
    );
    assert!(unit["content"].as_str().unwrap().contains(
        "--config /home/example/.letmeaccess/letmeaccess.yaml --socket /run/user/1000/letmeaccess.sock "
    ));

    let fallback = run(preview("--user")
        .env("XDG_RUNTIME_DIR", "relative")
        .env("XDG_CONFIG_HOME", ""))
    .await;
    check_code(&fallback, 0);
    let unit: serde_json::Value = serde_json::from_slice(&fallback.stdout).unwrap();
    assert_eq!(
        unit["unit_path"],
        "/home/example/.config/systemd/user/letmeaccess.service"
    );
    assert!(
        unit["content"]
            .as_str()
            .unwrap()
            .contains("--socket /home/example/.letmeaccess/letmeaccess.sock ")
    );

    let overridden = run(preview("--system").env("LETMEACCESS_SOCK", "custom.sock")).await;
    check_code(&overridden, 0);
    let unit: serde_json::Value = serde_json::from_slice(&overridden.stdout).unwrap();
    let path = test.dir.join("custom.sock");
    assert!(
        unit["content"]
            .as_str()
            .unwrap()
            .contains(path.to_str().unwrap())
    );
}

#[tokio::test]
async fn install_and_uninstall_user_service_without_systemctl() {
    let test = Fixture::new();
    let dir = test.dir.to_str().unwrap();
    let path = test.dir.join("letmeaccess.service");
    let binary = env!("CARGO_BIN_EXE_letmeaccessd");
    let installed: serde_json::Value = test
        .json(&[
            "service",
            "install",
            "--user",
            "--no-systemctl",
            "--unit-dir",
            dir,
            "--binary",
            binary,
        ])
        .await;
    assert_eq!(installed["service_name"], "letmeaccess");
    assert_eq!(installed["scope"], "user");
    assert_eq!(installed["unit_path"], path.to_str().unwrap());
    assert_eq!(installed["binary"], binary);
    assert_eq!(
        installed["config_path"],
        letmeaccess::config::user_config_path().to_str().unwrap()
    );
    assert_eq!(installed["socket_path"], test.socket.to_str().unwrap());
    assert_eq!(installed["enabled"], false);
    assert_eq!(installed["started"], false);
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o644
    );
    assert!(
        fs::read_to_string(&path)
            .unwrap()
            .contains("WantedBy=default.target")
    );

    let removed: serde_json::Value = test
        .json(&[
            "service",
            "uninstall",
            "--user",
            "--no-systemctl",
            "--unit-dir",
            dir,
        ])
        .await;
    assert_eq!(
        removed,
        serde_json::json!({
            "service_name": "letmeaccess", "scope": "user", "unit_path": path,
        })
    );
    assert!(!path.exists());
}

#[tokio::test]
async fn service_systemctl_order_and_failures() {
    let test = Fixture::new();
    let stub = test.dir.join("systemctl");
    let log = test.dir.join("calls");
    fs::write(
        &stub,
        r#"#!/bin/sh
echo "$*" >> calls
if [ "$2" = disable ] || [ "$2" = "$FAIL_ACTION" ]; then
    echo "stub failure" >&2
    exit 1
fi
"#,
    )
    .unwrap();
    fs::set_permissions(&stub, fs::Permissions::from_mode(0o700)).unwrap();
    let command = |action| {
        let mut cmd = test.cli(&["service", action, "--user", "--unit-dir", ".", "--json"]);
        cmd.env("PATH", &test.dir).env_remove("FAIL_ACTION");
        if action == "install" {
            cmd.args(["--binary", env!("CARGO_BIN_EXE_letmeaccessd")]);
        }
        cmd
    };
    for (flags, next, enabled, started) in [
        (
            &[][..],
            "--user enable --now letmeaccess.service\n",
            true,
            true,
        ),
        (
            &["--no-start"],
            "--user enable letmeaccess.service\n",
            true,
            false,
        ),
        (
            &["--no-enable"],
            "--user start letmeaccess.service\n",
            false,
            true,
        ),
        (&["--no-start", "--no-enable"], "", false, false),
    ] {
        let output = run(command("install").args(flags)).await;
        check_code(&output, 0);
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["enabled"], enabled);
        assert_eq!(result["started"], started);
        assert_eq!(
            fs::read_to_string(&log).unwrap(),
            format!("--user daemon-reload\n{next}")
        );
        fs::remove_file(&log).unwrap();
    }
    let output = run(command("install").env("FAIL_ACTION", "enable")).await;
    check_code(&output, 2);
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(
        error.contains("stub failure") && error.contains("--no-systemctl"),
        "{error}"
    );
    fs::remove_file(&log).unwrap();

    let output = run(&mut command("uninstall")).await;
    check_code(&output, 0);
    assert_eq!(
        fs::read_to_string(&log).unwrap(),
        "--user disable --now letmeaccess.service\n--user daemon-reload\n"
    );
    assert!(!test.dir.join("letmeaccess.service").exists());

    fs::remove_file(stub).unwrap();
    for (lang, hint) in [("en", "Cannot run systemctl"), ("zh", "无法运行 systemctl")] {
        let output = run(command("install").args(["--lang", lang])).await;
        check_code(&output, 2);
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(
            error.contains(hint) && error.contains("--no-systemctl"),
            "{error}"
        );
    }
}

#[tokio::test]
async fn github_and_key_file_imports_are_idempotent_and_share_uses_existing_keys() {
    let test = Fixture::new();
    test.init().await;
    let daemon = test.start().await;
    let first = test.keygen("first").await;
    let second = test.keygen("second").await;
    let github = support::Github::start(&first, &second);
    let import = ["keys", "add", "bob", "--github", "bob", "--json"];
    let failed = github
        .run(
            &test,
            &["keys", "add", "bob", "--github", "missing", "--json"],
        )
        .await;
    check_code(&failed, 2);
    assert!(failed.stdout.is_empty());
    assert!(String::from_utf8_lossy(&failed.stderr).contains("GitHub"));
    let missing = github
        .run(&test, &["share", "lab", "--github", "bob", "--json"])
        .await;
    check_code(&missing, 2);
    assert!(String::from_utf8_lossy(&missing.stderr).contains("targets add lab"));
    let keys: Vec<KeyView> = test.json(&["keys", "list", "bob"]).await;
    assert!(keys.is_empty());

    for (added, skipped) in [(2, 0), (0, 2)] {
        let result = github.run(&test, &import).await;
        check_code(&result, 0);
        let result: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        let keys = result["added"].as_array().unwrap();
        assert_eq!(keys.len(), added);
        assert!(keys.iter().all(|key| key["label"] == "github:bob"));
        assert_eq!(result["skipped"], skipped);
    }
    fs::write(
        test.dir.join("both.pub"),
        format!("# comment\n{first}\n\n{second}\n"),
    )
    .unwrap();
    let file = [
        "keys",
        "add",
        "dev",
        "--key-file",
        "both.pub",
        "--label",
        "laptop",
    ];
    let rejected = run(test.cli(&file).args(["--id", "one"])).await;
    check_code(&rejected, 2);
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("--id"));
    let imported: serde_json::Value = test.json(&file).await;
    assert_eq!(imported["added"].as_array().unwrap().len(), 2);
    let repeated: serde_json::Value = test.json(&file).await;
    assert_eq!(repeated, serde_json::json!({"added":[], "skipped":2}));

    let host = test.keygen("host").await;
    fs::write(
        test.dir.join("known_hosts"),
        format!("# banner\n[127.0.0.1]:2022 {host}\n"),
    )
    .unwrap();
    let target: TargetView = test
        .json(&[
            "targets",
            "add",
            "lab",
            "--host",
            "127.0.0.1",
            "--port",
            "2022",
            "--host-key-file",
            "known_hosts",
        ])
        .await;
    assert_eq!(target.host_key, host);
    let output = github
        .run(
            &test,
            &[
                "share",
                "lab",
                "--github",
                "bob",
                "--expires",
                "3s",
                "--json",
            ],
        )
        .await;
    check_code(&output, 0);
    let share: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(share["username"], "bob");
    assert_eq!(share["github_user"], "bob");
    assert_eq!(share["target"], "lab");
    assert_eq!(share["added_keys"], 0);
    assert_eq!(share["skipped_keys"], 2);
    assert_eq!(share["loopback_warning"], true);
    let status: StatusView = test.json(&["status"]).await;
    let port = status
        .listen
        .parse::<std::net::SocketAddr>()
        .unwrap()
        .port();
    assert_eq!(
        share["ssh_command"],
        format!("ssh -p {port} bob:lab@<PUBLIC_HOST>")
    );
    let grants: Vec<AccessGrantView> = test.json(&["access", "list", "bob"]).await;
    assert_eq!(
        Some(share["expires_at"].as_i64().unwrap()),
        grants[0].expires_at
    );
    let output = github
        .run(
            &test,
            &[
                "share",
                "lab",
                "--github",
                "bob",
                "--as",
                "bobby",
                "--user",
                "ops",
                "--expires",
                "30m",
            ],
        )
        .await;
    check_code(&output, 0);
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("ops") && text.contains(" UTC"));
    assert!(text.contains(&format!("ssh -p {port} bobby:lab@<PUBLIC_HOST>")));
    assert!(text.contains(&format!(
        "letmeaccess service install --listen 0.0.0.0:{port}"
    )));
    test.stop(daemon).await;
}
