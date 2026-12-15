use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;

use clap::error::ErrorKind;
use uuid::Uuid;

use super::args::{Access, Action, Cli, Service, Targets};
use super::{commands, format, offline, service};
use crate::config::load_config;
use crate::i18n::{Locale, t, with_locale};
use crate::keys::GatewayKeys;
use crate::state::GatewayState;

fn parse(args: &[&str]) -> clap::error::Result<Cli> {
    Cli::parse_args(
        std::iter::once("letmeaccess")
            .chain(args.iter().copied())
            .map(Into::into),
    )
}

#[test]
fn help_uses_the_current_locale() {
    for (locale, heading) in [(Locale::En, "Usage:"), (Locale::Zh, "用法")] {
        with_locale(locale, || {
            for args in [
                &["--help"][..],
                &["service", "--help"],
                &["service", "install", "--help"],
            ] {
                let error = parse(args).err().unwrap();
                assert_eq!(error.kind(), ErrorKind::DisplayHelp);
                let help = error.to_string();
                assert!(help.contains(heading), "{help}");
                if args.len() == 2 {
                    assert!(
                        help.contains(t("Print the systemd unit", "打印生成的 systemd 服务配置")),
                        "{help}"
                    );
                }
                if args.len() == 3 {
                    assert!(
                        help.contains(t(
                            "Path to the letmeaccessd executable",
                            "letmeaccessd 可执行文件路径"
                        )),
                        "{help}"
                    );
                }
            }
        });
    }
}

#[test]
fn access_parses_patterns_aliases_and_localized_help() {
    for locale in [Locale::En, Locale::Zh] {
        with_locale(locale, || {
            for (args, detail) in [
                (
                    &["access", "--help"][..],
                    t("Manage user access", "管理用户的目标访问权限"),
                ),
                (
                    &["access", "list", "--help"],
                    t("List access grants", "列出目标授权"),
                ),
                (
                    &["access", "grant", "--help"],
                    t("--user <REMOTE_USER>", "--user <远端用户>"),
                ),
                (
                    &["access", "revoke", "--help"],
                    t("Target slugs or '*'", "目标标识，或使用 '*'"),
                ),
            ] {
                let help = parse(args).err().unwrap();
                assert_eq!(help.kind(), ErrorKind::DisplayHelp);
                assert!(help.to_string().contains(detail), "{help}");
            }
        });
    }
    let parsed = parse(&[
        "access", "add", "alice", "demo", "*", "--user", "ops", "--json",
    ])
    .unwrap();
    assert!(parsed.json);
    let Action::Access(Access::Grant {
        username,
        targets,
        user,
        ..
    }) = parsed.command
    else {
        panic!("expected access grant");
    };
    assert_eq!(username, "alice");
    assert_eq!(targets, ["demo", "*"]);
    assert_eq!(user.as_deref(), Some("ops"));
    parse(&["access", "list"]).unwrap();
    parse(&["access", "ls", "alice"]).unwrap();
    parse(&["access", "rm", "alice", "demo", "*"]).unwrap();
    for action in ["grant", "revoke"] {
        assert_eq!(
            parse(&["access", action, "alice"]).err().unwrap().kind(),
            ErrorKind::MissingRequiredArgument
        );
        assert!(parse(&["access", action, "alice", "demo", "bad*"]).is_err());
    }
    assert!(parse(&["access", "grant", "alice", "demo", "--user", "a b"]).is_err());
}

#[test]
fn aliases_and_global_options_work_after_subcommands() {
    let args = parse(&[
        "target",
        "add",
        "local",
        "--host",
        "localhost",
        "--host-key-file",
        "-",
        "-s",
        "gateway.sock",
        "--json",
    ])
    .unwrap();
    assert!(args.json);
    assert_eq!(args.socket, Path::new("gateway.sock"));
    let Action::Targets(Targets::Add {
        port, user, input, ..
    }) = args.command
    else {
        panic!("应解析为添加目标");
    };
    assert_eq!(port, 22);
    assert_eq!(user, "root");
    assert_eq!(input.host_key_file.as_deref(), Some(Path::new("-")));
    for args in [
        &["key", "ls", "dev"][..],
        &["key", "rm", "dev", "local"],
        &["check", "dev", "--key-file", "-"],
        &["session", "ls"],
        &["session", "kick", "--user", "dev"],
        &["session", "kick", "--target", "local"],
    ] {
        parse(args).unwrap();
    }
}

#[test]
fn key_sources_and_session_selectors_are_required_and_exclusive() {
    for args in [
        &["verify", "dev"][..],
        &["keys", "add", "dev", "--label", "本机"],
        &["targets", "add", "local", "--host", "localhost"],
        &["sessions", "kick"],
    ] {
        assert_eq!(
            parse(args).err().unwrap().kind(),
            ErrorKind::MissingRequiredArgument
        );
    }
    for args in [
        &["verify", "dev", "--key", "", "--key-file", "-"][..],
        &[
            "targets",
            "add",
            "local",
            "--host",
            "localhost",
            "--host-key",
            "",
            "--host-key-file",
            "-",
        ],
        &["sessions", "kick", "--target", "local", "--user", "dev"],
    ] {
        assert_eq!(
            parse(args).err().unwrap().kind(),
            ErrorKind::ArgumentConflict
        );
    }
}

#[test]
fn invalid_init_options_do_not_create_the_config_directory() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(".cache/agent-work")
        .join(format!("cli-{}", Uuid::new_v4()));
    let path = dir.join("gateway.yaml");
    let invalid_utf8 = Path::new(std::ffi::OsStr::from_bytes(b"\xff"));
    for (socket, listen) in [
        (Path::new("gateway.sock"), "localhost:0"),
        (Path::new(""), "localhost:2222"),
        (Path::new("bad\0socket"), "localhost:2222"),
        (invalid_utf8, "localhost:2222"),
    ] {
        for (locale, hint) in [
            (Locale::En, "Check the values of --listen and --socket"),
            (Locale::Zh, "请检查 --listen 和 --socket 的值"),
        ] {
            let error =
                with_locale(locale, || offline::init(&path, socket, listen, true)).unwrap_err();
            assert!(format!("{error:#}").contains(hint), "{error:#}");
        }
        assert!(!dir.exists());
    }
}

#[tokio::test]
async fn offline_config_preserves_existing_files_and_reports_real_counts() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(".cache/agent-work")
        .join(format!("cli-{}", Uuid::new_v4()));
    let path = dir.join("gateway.yaml");
    let socket = Path::new("gateway.sock");
    let listen = "127.0.0.1:2222";
    offline::init(&path, socket, listen, false).unwrap();
    let original = fs::read(&path).unwrap();
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    for (locale, hint) in [
        (
            Locale::En,
            "File already exists. Use --config to specify another path or --force to overwrite it",
        ),
        (
            Locale::Zh,
            "文件已存在。请使用 --config 指定其他路径，或使用 --force 覆盖",
        ),
    ] {
        let duplicate =
            with_locale(locale, || offline::init(&path, socket, "[::1]:2222", false)).unwrap_err();
        assert!(format!("{duplicate:#}").contains(hint), "{duplicate:#}");
    }
    assert_eq!(fs::read(&path).unwrap(), original);
    assert!(offline::init(&path, socket, "localhost:0", true).is_err());
    assert_eq!(fs::read(&path).unwrap(), original);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    offline::init(&path, socket, "[::1]:2222", true).unwrap();
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let loaded = load_config(&path).unwrap();
    assert_eq!(loaded.listen, "[::1]:2222");
    assert_eq!(loaded.socket, dir.join(socket));
    let keys = GatewayKeys::load_or_create(&loaded.host_key, &loaded.client_key)
        .await
        .unwrap();
    let state = GatewayState::new(path.clone(), loaded, Arc::new(keys));
    let key = state.gateway_key();
    let denied = state.verify("dev", &key.public_key, None).unwrap();
    let entry = state
        .add_key("dev", "本机", &key.public_key, None)
        .await
        .unwrap();
    let target = state
        .add_target("local", "::1", 22, "root", &key.public_key)
        .await
        .unwrap();
    let grants = state
        .grant_access("dev", &["local".into()], Some("ops"), None)
        .await
        .unwrap();
    state
        .grant_access("dev", &["demo".into()], None, None)
        .await
        .unwrap();
    let public = russh::keys::PublicKey::from_openssh(&key.public_key).unwrap();
    let login = state.resolve_login("dev:local", &public).unwrap();
    let _guard = state.register_session(login, None);
    let session = &state.list_sessions()[0];
    let allowed = state.verify("dev", &key.public_key, Some("local")).unwrap();
    for (locale, authorized, rejected, added) in [
        (Locale::En, "Authorized", "Denied", "Added target"),
        (Locale::Zh, "已授权", "拒绝访问", "已添加目标"),
    ] {
        with_locale(locale, || {
            assert!(format::verify(&denied).starts_with(rejected));
            let remote = t(" (as ops)", "（远端用户 ops）");
            assert_eq!(format::access(&grants[0]), format!("dev  local{remote}"));
            assert_eq!(format::access(&state.list_access(None)[0]), "dev  demo");
            assert!(format::session(session).contains(&format!("dev:local{remote}")));
            assert_eq!(
                format::user(&state.list_users()[0]),
                t(
                    "dev  1 keys  2 targets: demo, local (as ops)",
                    "dev  1 个公钥  2 个目标：demo、local（远端用户 ops）",
                )
            );
            assert_eq!(
                format::verify(&allowed),
                format!(
                    "{authorized}  dev:local{remote}  {}  本机  {}",
                    entry.id, key.fingerprint
                )
            );
            let prefix = t("Added target  ", "已添加目标  ");
            assert_eq!(
                format!("{prefix}{}", format::target(&target)),
                format!(
                    "{added}  local  root@[::1]:22  {}\n{}",
                    target.host_key_fingerprint, target.host_key
                )
            );
        });
    }
    let expiry = crate::state::now() + 3600;
    let timed = state
        .grant_access("dev", &["local".into()], Some("ops"), Some(expiry))
        .await
        .unwrap();
    let verified = state.verify("dev", &key.public_key, Some("local")).unwrap();
    for locale in [Locale::En, Locale::Zh] {
        with_locale(locale, || {
            let until = format!("{} {}", t("until", "至"), format::utc(expiry));
            for line in [
                format::access(&timed[0]),
                format::verify(&verified),
                format::session(&state.list_sessions()[0]),
                format::user(&state.list_users()[0]),
            ] {
                assert!(line.contains(&until), "{line}");
            }
        });
    }
    assert!(format::gateway_key(&key).contains(&key.public_key));
    let summary = offline::validate(&path).unwrap();
    assert_eq!(
        (summary.user_count, summary.key_count, summary.target_count),
        (1, 1, 1)
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn service_options_validate_scope_name_and_listen() {
    let cli = parse(&["service", "unit", "--user"]).unwrap();
    let Action::Service(Service::Unit(unit)) = cli.command else {
        panic!("expected service unit");
    };
    assert!(unit.service.scope.user);
    assert_eq!(unit.service.name, "letmeaccess");
    for args in [
        &["service", "unit", "--user", "--system"][..],
        &["service", "install", "--system", "--user"],
        &["service", "uninstall", "--user", "--system"],
        &["service", "unit", "--run-as", "gateway", "--user"],
    ] {
        assert_eq!(
            parse(args).err().unwrap().kind(),
            ErrorKind::ArgumentConflict
        );
    }
    for name in ["", "../path", "_bad", "a/b", "a b", "中文", &"a".repeat(65)] {
        assert!(
            parse(&["service", "unit", "--name", name]).is_err(),
            "{name}"
        );
    }
    parse(&["service", "unit", "--name", &"a".repeat(64)]).unwrap();
    parse(&["service", "uninstall", "--name", "9_A.b-c"]).unwrap();
    assert!(parse(&["service", "install", "--listen", "localhost:0"]).is_err());
    assert!(
        parse(&[
            "service",
            "unit",
            "--system",
            "--run-as",
            "user\nType=oneshot"
        ])
        .is_err()
    );
}

fn rendered(args: &[&str]) -> String {
    let cli = parse(args).unwrap();
    let Action::Service(Service::Unit(unit)) = cli.command else {
        panic!("expected service unit");
    };
    let socket = cli.socket_explicit.then_some(cli.socket.as_path());
    let spec = service::UnitSpec::resolve(unit, socket, Some("/units".into()), false).unwrap();
    service::render_unit(&spec)
}

#[test]
fn service_unit_renders_user_and_system_settings() {
    let user = rendered(&[
        "service",
        "unit",
        "--user",
        "--binary",
        "/opt/with spaces/letmeaccessd",
        "--config",
        "/etc/percent%/gateway.yaml",
        "--socket",
        "/run/letmeaccess/test.sock",
        "--listen",
        "localhost:2222",
    ]);
    assert!(
        user.contains(concat!(
            "ExecStart=\"/opt/with spaces/letmeaccessd\" --config /etc/percent%%/gateway.yaml ",
            "--socket /run/letmeaccess/test.sock --listen localhost:2222 --init-if-missing\n"
        )),
        "{user}"
    );
    assert!(user.contains("ExecReload=/bin/kill -HUP $MAINPID\n"));
    assert!(user.ends_with("WantedBy=default.target\n"));
    for setting in [
        "RuntimeDirectory",
        "ProtectSystem",
        "ReadWritePaths",
        "User=",
    ] {
        assert!(!user.contains(setting), "{user}");
    }

    let system = rendered(&[
        "--socket",
        "/run/letmeaccess/test.sock",
        "service",
        "unit",
        "--system",
        "--binary",
        "/bin/letmeaccessd",
        "--run-as",
        "gateway",
    ]);
    for line in [
        "ExecStart=/bin/letmeaccessd --config /etc/letmeaccess/letmeaccess.yaml --socket /run/letmeaccess/test.sock --init-if-missing",
        "ExecReload=/bin/kill -HUP $MAINPID",
        "User=gateway",
        "RuntimeDirectory=letmeaccess",
        "RuntimeDirectoryMode=0700",
        "NoNewPrivileges=true",
        "PrivateTmp=true",
        "ProtectSystem=strict",
        "ConfigurationDirectory=letmeaccess",
        "ConfigurationDirectoryMode=0700",
        "WantedBy=multi-user.target",
    ] {
        assert!(system.lines().any(|l| l == line), "{line}\n{system}");
    }
    assert!(!system.contains("ReadWritePaths"), "{system}");
    let custom = rendered(&[
        "service",
        "unit",
        "--system",
        "--binary",
        r#"/bin/a"b\c$var%d"#,
        "--config",
        "/etc/my gateway/x.yaml",
        "--socket",
        "/run/letmeaccess2/s.sock",
    ]);
    assert!(
        custom.contains(r#"ExecStart="/bin/a\"b\\c$$var%%d" "#),
        "{custom}"
    );
    assert!(custom.contains(r#"ReadWritePaths="/etc/my gateway" /run/letmeaccess2"#));
    assert!(!custom.contains("RuntimeDirectory"));
    assert!(!custom.contains("ConfigurationDirectory"));
}

#[test]
fn service_file_only_install_replaces_and_uninstall_removes_unit() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(".cache/agent-work")
        .join(format!("service-{}", Uuid::new_v4()));
    let unit = dir.join("example.service");
    let dir_arg = dir.to_str().unwrap();
    let install = [
        "service",
        "install",
        "--user",
        "--name",
        "example",
        "--no-systemctl",
        "--unit-dir",
        dir_arg,
        "--binary",
        "/opt/gateway/letmeaccessd",
        "--config",
        "/home/test/x.yaml",
        "--socket",
        "/home/test/s.sock",
    ];
    for _ in 0..2 {
        assert_eq!(
            commands::execute(parse(&install).unwrap()).unwrap(),
            std::process::ExitCode::SUCCESS
        );
        assert_eq!(
            fs::metadata(&unit).unwrap().permissions().mode() & 0o777,
            0o644
        );
        let text = fs::read_to_string(&unit).unwrap();
        assert!(text.contains("ExecStart=/opt/gateway/letmeaccessd --config /home/test/x.yaml --socket /home/test/s.sock --init-if-missing"));
        assert!(text.contains("WantedBy=default.target"));
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    }
    let remove = [
        "service",
        "uninstall",
        "--user",
        "--name",
        "example",
        "--no-systemctl",
        "--unit-dir",
        dir_arg,
    ];
    assert_eq!(
        commands::execute(parse(&remove).unwrap()).unwrap(),
        std::process::ExitCode::SUCCESS
    );
    assert!(!unit.exists());
    let error = commands::execute(parse(&remove).unwrap()).unwrap_err();
    assert!(error.to_string().contains(unit.to_str().unwrap()));
    fs::remove_dir(dir).unwrap();
}

#[test]
fn system_service_changes_without_root_mention_sudo() {
    if crate::config::is_root() {
        return;
    }
    for args in [
        &[
            "service",
            "install",
            "--system",
            "--binary",
            "/bin/letmeaccessd",
        ][..],
        &["service", "uninstall", "--system"],
    ] {
        let error = commands::execute(parse(args).unwrap())
            .unwrap_err()
            .to_string();
        assert!(error.contains("sudo"), "{error}");
    }
}

#[test]
fn sharing_import_and_install_arguments_and_help_are_localized() {
    for locale in [Locale::En, Locale::Zh] {
        with_locale(locale, || {
            for (args, detail, options) in [
                (
                    &["keys", "add", "--help"][..],
                    t("GitHub account", "GitHub 用户账号"),
                    &["--github"][..],
                ),
                (
                    &["targets", "add", "--help"],
                    t("Trust the fetched host key", "信任获取的主机公钥"),
                    &["--fetch-host-key", "--yes", "--install-gateway-key"],
                ),
                (
                    &["targets", "install-key", "--help"],
                    t("Install the gateway public key", "安装到目标主机"),
                    &[],
                ),
                (
                    &["access", "grant", "--help"],
                    t("Grant duration", "授权时长"),
                    &["--expires"],
                ),
                (
                    &["share", "--help"],
                    t("share access to a target", "分享目标访问权限"),
                    &["--github", "--as", "--user", "--expires"],
                ),
            ] {
                let help = parse(args).err().unwrap();
                assert_eq!(help.kind(), ErrorKind::DisplayHelp);
                let text = help.to_string();
                assert!(text.contains(detail), "{text}");
                for flag in options {
                    assert!(text.contains(flag), "{text}");
                }
            }
        });
    }
    for args in [
        &["keys", "add", "bob", "--github", "Bob-42"][..],
        &["keys", "add", "bob", "--github", "bob", "--label", "Bob"],
        &["targets", "install-key", "lab"],
        &[
            "targets",
            "add",
            "lab",
            "--host",
            "localhost",
            "--fetch-host-key",
            "--yes",
            "--install-gateway-key",
        ],
        &[
            "targets",
            "add",
            "lab",
            "--host",
            "localhost",
            "--fetch-host-key",
            "-y",
        ],
        &["access", "grant", "bob", "lab", "--expires", "never"],
        &["access", "grant", "bob", "lab", "--expires", "1h30m"],
        &[
            "share",
            "lab",
            "--github",
            "Bob",
            "--as",
            "bob",
            "--user",
            "ops",
            "--expires",
            "3s",
        ],
    ] {
        parse(args).unwrap();
    }
    for args in [
        &["keys", "add", "bob", "--key", "key"][..],
        &["keys", "add", "bob", "--key-file", "-"],
        &["keys", "add", "bob", "--github", "bob", "--key", "key"],
        &["verify", "bob", "--github", "bob"],
        &[
            "targets",
            "add",
            "lab",
            "--host",
            "localhost",
            "--host-key",
            "key",
            "--fetch-host-key",
        ],
        &["access", "grant", "bob", "lab", "--expires", "0s"],
        &["share", "lab"],
        &["share", "lab", "--github", "bad--user"],
        &[
            "share",
            "lab",
            "--github",
            "bob",
            "--expires",
            "9223372036854775807s",
        ],
    ] {
        assert!(parse(args).is_err(), "{args:?}");
    }
    let err = commands::execute(parse(&["share", "lab", "--github", "42"]).unwrap()).unwrap_err();
    assert!(err.to_string().contains("--as"));
}

#[test]
fn listen_and_utc_formatting_handle_loopback_and_leap_days() {
    for host in [
        "127.0.0.1",
        "127.12.34.56",
        "[::1]",
        "localhost",
        "LOCALHOST",
    ] {
        assert_eq!(
            commands::listen_port(&format!("{host}:2222")).unwrap(),
            (2222, true)
        );
    }
    for host in ["0.0.0.0", "[::]", "host.example.com"] {
        assert_eq!(
            commands::listen_port(&format!("{host}:22")).unwrap(),
            (22, false)
        );
    }
    assert_eq!(format::utc(0), "1970-01-01 00:00 UTC");
    assert_eq!(format::utc(951782400), "2000-02-29 00:00 UTC");
    assert_eq!(format::utc(1797256800), "2026-12-14 14:00 UTC");
}

#[test]
fn argument_errors_and_parse_result_cover_all_clap_error_kinds() {
    for locale in [Locale::En, Locale::Zh] {
        with_locale(locale, || {
            for args in [
                &["service", "unit", "--user", "--system"][..],
                &["keys", "add", "alice"],
                &["unknown-cmd"],
                &["status", "--nope"],
                &["service", "install", "--listen", "localhost:0"],
                &["--lang", "fr", "status"],
            ] {
                let err = parse(args).err().unwrap();
                let msg = super::argument_error(&err);
                assert!(msg.contains("--help"), "{args:?}: {msg}");
            }
            assert_eq!(
                super::parse_result(parse(&["unknown-cmd"]).err().unwrap()),
                std::process::ExitCode::from(2)
            );
            assert_eq!(
                super::parse_result(parse(&["keys"]).err().unwrap()),
                std::process::ExitCode::from(2)
            );
        });
    }
}

#[test]
fn format_renders_status_keys_targets_tests_verify_sessions_and_kicked() {
    use crate::protocol::{
        KeyView, SessionView, StatusView, TargetTestResult, TargetView, VerifyResult,
    };

    let status = StatusView {
        version: "0.3.1".into(),
        pid: 42,
        listen: "127.0.0.1:2222".into(),
        config_path: "/etc/letmeaccess/letmeaccess.yaml".into(),
        socket_path: "/run/letmeaccess/letmeaccess.sock".into(),
        socket_mode: "0600".into(),
        gateway_key_fingerprint: "SHA256:abc".into(),
        user_count: 1,
        key_count: 2,
        target_count: 3,
        active_sessions: 4,
        loaded_at: 1,
    };
    let key = KeyView {
        id: "k1".into(),
        username: "alice".into(),
        label: "laptop".into(),
        algorithm: "ssh-ed25519".into(),
        fingerprint: "SHA256:key".into(),
        public_key: "ssh-ed25519 AAAA".into(),
        created_at: Some(1),
    };
    let ipv4_target = TargetView {
        slug: "lab".into(),
        host: "127.0.0.1".into(),
        port: 22,
        username: "ops".into(),
        host_key_fingerprint: "SHA256:host".into(),
        host_key: "ssh-ed25519 AAAA".into(),
    };
    let ipv6_target = TargetView {
        slug: "v6".into(),
        host: "::1".into(),
        port: 2222,
        username: "ops".into(),
        host_key_fingerprint: "SHA256:v6".into(),
        host_key: "ssh-ed25519 AAAA".into(),
    };
    let test_ok = TargetTestResult {
        slug: "lab".into(),
        reachable: true,
        host_key_fingerprint: Some("SHA256:host".into()),
        duration_ms: 12,
        message: "ok".into(),
    };
    let test_fail = TargetTestResult {
        slug: "lab".into(),
        reachable: false,
        host_key_fingerprint: None,
        duration_ms: 5,
        message: "timeout".into(),
    };
    let verified = VerifyResult {
        authorized: true,
        username: "alice".into(),
        target: Some("lab".into()),
        remote_username: Some("ops".into()),
        expires_at: Some(1797256800),
        key_id: Some("k1".into()),
        label: Some("laptop".into()),
        fingerprint: Some("SHA256:key".into()),
        reason: None,
    };
    let denied = VerifyResult {
        authorized: false,
        username: "bob".into(),
        target: None,
        remote_username: None,
        expires_at: None,
        key_id: None,
        label: None,
        fingerprint: None,
        reason: Some("no key".into()),
    };
    let session_with_peer = SessionView {
        id: "s1".into(),
        username: "alice".into(),
        target: "lab".into(),
        remote_username: Some("ops".into()),
        expires_at: Some(1797256800),
        key_id: "k1".into(),
        peer_addr: Some("10.0.0.1:5000".into()),
        connected_at: 1,
    };
    let session_no_peer = SessionView {
        peer_addr: None,
        ..session_with_peer.clone()
    };

    for locale in [Locale::En, Locale::Zh] {
        with_locale(locale, || {
            assert!(format::status(&status).contains("SHA256:abc"));
            assert!(format::key(&key).contains("k1  laptop"));
            assert!(format::target(&ipv4_target).contains("ops@127.0.0.1:22"));
            assert!(format::target(&ipv6_target).contains("ops@[::1]:2222"));
            assert!(format::test(&test_ok).contains("SHA256:host"));
            assert!(!format::test(&test_fail).contains('\n'));
            assert!(format::verify(&verified).contains("alice:lab"));
            assert!(format::verify(&denied).contains("no key"));
            assert!(format::session(&session_with_peer).contains("10.0.0.1:5000"));
            assert!(!format::session(&session_no_peer).contains("10.0.0.1:5000"));
            assert!(!format::kicked(&[]).is_empty());
            let kicked_two = format::kicked(&["s1".into(), "s2".into()]);
            assert!(kicked_two.contains("s1\ns2"));
        });
    }
}

#[test]
fn service_resolve_rejects_invalid_run_as_paths_and_control_chars() {
    if !crate::config::is_root() {
        let cli = parse(&["service", "unit", "--run-as", "gateway"]).unwrap();
        let Action::Service(Service::Unit(unit)) = cli.command else {
            panic!("expected service unit");
        };
        assert!(service::UnitSpec::resolve(unit, None, Some("/units".into()), false).is_err());
    }

    for args in [
        &["service", "unit", "--user", "--config", "/"][..],
        &["service", "unit", "--user", "--socket", "/"],
        &[
            "service",
            "unit",
            "--user",
            "--config",
            "/tmp/bad\nname.yaml",
        ],
    ] {
        let cli = parse(args).unwrap();
        let Action::Service(Service::Unit(unit)) = cli.command else {
            panic!("expected service unit");
        };
        let socket = cli.socket_explicit.then_some(cli.socket.as_path());
        assert!(
            service::UnitSpec::resolve(unit, socket, Some("/units".into()), false).is_err(),
            "{args:?}"
        );
    }
}
