mod support;

use std::{net::SocketAddr, process::Stdio, sync::Arc, time::Duration};

use letmeaccess::protocol::{
    AccessGrantView, GatewayKeyView, KeyView, SessionView, StatusView, TargetTestResult, TargetView,
};
use russh::{
    Channel, ChannelId, MethodKind, MethodSet,
    keys::{PublicKey, load_secret_key},
    server::{self, Server, Session},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    process::{Child, ChildStdin, Command},
    task::JoinHandle,
    time::{sleep, timeout},
};

use support::{DEADLINE, Fixture, check_code, run};

#[derive(Clone)]
struct Upstream {
    gateway: PublicKey,
    username: String,
}

impl Server for Upstream {
    type Handler = Self;

    fn new_client(&mut self, _: Option<SocketAddr>) -> Self {
        self.clone()
    }
}

impl server::Handler for Upstream {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        username: &str,
        key: &PublicKey,
    ) -> Result<server::Auth, Self::Error> {
        if matches!(username, "remote" | "ops") && key.key_data() == self.gateway.key_data() {
            self.username = username.to_owned();
            Ok(server::Auth::Accept)
        } else {
            Ok(server::Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        _: Channel<server::Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        _: Channel<server::Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _: &str,
        _: u32,
        reply: server::ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        if host_to_connect == "127.0.0.1" && port_to_connect == 9999 {
            reply.accept().await;
        } else {
            reply.reject(russh::ChannelOpenFailure::ConnectFailed).await;
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.eof(channel)?;
        session.close(channel)
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        command: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if command != b"whoami" {
            return session.channel_failure(channel);
        }
        session.channel_success(channel)?;
        session.data(channel, format!("{}\n", self.username).into_bytes())?;
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _: &str,
        _: u32,
        _: u32,
        _: u32,
        _: u32,
        _: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        _: &str,
        _: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_failure(channel)
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.data(channel, data.to_vec())
    }
}

struct Gateway {
    test: Fixture,
    daemon: Child,
    upstream: JoinHandle<std::io::Result<()>>,
    port: u16,
    upstream_port: u16,
    key: KeyView,
}

impl Gateway {
    async fn start() -> Self {
        let test = Fixture::new();
        test.init().await;
        let daemon = test.start().await;
        let status: StatusView = test.json(&["status"]).await;
        let port = status.listen.parse::<SocketAddr>().unwrap().port();
        let client: GatewayKeyView = test.json(&["gateway-key"]).await;
        let mut server = Upstream {
            gateway: PublicKey::from_openssh(&client.public_key).unwrap(),
            username: String::new(),
        };
        let public = test.keygen("upstream").await;
        let config = Arc::new(server::Config {
            keys: vec![load_secret_key(test.dir.join("upstream"), None).unwrap()],
            methods: MethodSet::from(&[MethodKind::PublicKey][..]),
            ..Default::default()
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = listener.local_addr().unwrap().port();
        let upstream = tokio::spawn(async move { server.run_on_socket(config, &listener).await });

        test.keygen("alice").await;
        let key = test.add_key().await;
        let target = test.add_target("demo", upstream_port, &public).await;
        let probe: TargetTestResult = test.json(&["targets", "test", "demo"]).await;
        assert!(probe.reachable, "上游 SSH 认证失败，{}", probe.message);
        assert_eq!(probe.slug, target.slug);
        assert_eq!(
            probe.host_key_fingerprint,
            Some(target.host_key_fingerprint)
        );
        Self {
            test,
            daemon,
            upstream,
            port,
            upstream_port,
            key,
        }
    }

    fn ssh(&self, login: &str, identity: &str) -> Command {
        let mut command = self.test.command("ssh");
        command
            .env("LC_ALL", "C")
            .args([
                "-F",
                "none",
                "-T",
                "-o",
                "BatchMode=yes",
                "-o",
                "IdentitiesOnly=yes",
                "-o",
                "IdentityAgent=none",
                "-o",
                "StrictHostKeyChecking=accept-new",
                "-o",
                "GlobalKnownHostsFile=none",
                "-o",
                "UserKnownHostsFile=known_hosts",
                "-o",
                "ConnectTimeout=5",
                "-i",
                identity,
                "-p",
            ])
            .arg(self.port.to_string())
            .arg(format!("{login}@127.0.0.1"));
        command
    }

    async fn assert_denied(&self, login: &str, identity: &str) {
        let output = run(self.ssh(login, identity).arg("whoami")).await;
        check_code(&output, 255);
        assert!(output.stdout.is_empty());
        let message = String::from_utf8_lossy(&output.stderr);
        assert!(
            message.contains("Permission denied"),
            "SSH 未明确拒绝认证，{message}"
        );
    }

    async fn shell(&self, target: &str) -> (Child, ChildStdin, SessionView) {
        let session = self.shell_as("alice", target).await;
        assert_eq!(session.2.key_id, self.key.id);
        session
    }

    async fn shell_as(&self, username: &str, target: &str) -> (Child, ChildStdin, SessionView) {
        let mut child = self
            .ssh(&format!("{username}:{target}"), username)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        // 保持输入管道打开，避免等待子进程时发送 EOF，导致连接自行结束。
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(b"session-ready\n").await.unwrap();
        let mut lines = BufReader::new(child.stdout.as_mut().unwrap()).lines();
        timeout(DEADLINE, async {
            loop {
                let line = lines
                    .next_line()
                    .await
                    .unwrap()
                    .expect("收到上游回显前 SSH 已断开");
                if line == "session-ready" {
                    break;
                }
            }
        })
        .await
        .expect("等待上游 Shell 回显超时");
        let sessions: Vec<SessionView> = self.test.json(&["sessions", "list"]).await;
        let session = sessions.iter().find(|s| s.target == target).unwrap();
        assert!(!session.id.is_empty());
        assert_eq!(session.username, username);
        assert_eq!(session.target, target);
        assert!(child.try_wait().unwrap().is_none());
        (child, stdin, session.clone())
    }

    async fn assert_disconnected(&self, mut child: Child, id: &str) {
        let status = timeout(Duration::from_secs(5), child.wait())
            .await
            .expect("撤销会话后 SSH 未及时断开")
            .unwrap();
        assert!(!status.success(), "长连接应由网关中断");
        timeout(DEADLINE, async {
            while self
                .test
                .json::<Vec<SessionView>>(&["sessions", "list"])
                .await
                .iter()
                .any(|s| s.id == id)
            {
                sleep(Duration::from_millis(30)).await;
            }
        })
        .await
        .expect("已断开的会话仍在列表中");
    }

    async fn stop(self) {
        self.test.stop(self.daemon).await;
        self.upstream.abort();
        assert!(self.upstream.await.unwrap_err().is_cancelled());
    }
}

#[tokio::test]
async fn forwards_exec_and_rejects_unknown_keys_users_targets_and_wrong_host_keys() {
    let gateway = Gateway::start().await;
    gateway.assert_denied("alice:demo", "alice").await;
    gateway.test.grant("demo").await;
    let output = run(gateway.ssh("alice:demo", "alice").arg("whoami")).await;
    check_code(&output, 0);
    assert_eq!(output.stdout, b"remote\n");
    gateway.test.keygen("unknown").await;
    gateway.assert_denied("alice:demo", "unknown").await;
    gateway.assert_denied("bob:demo", "alice").await;
    gateway.assert_denied("alice:missing", "alice").await;

    let wrong = gateway.test.keygen("wrong-host").await;
    gateway
        .test
        .add_target("mismatch", gateway.upstream_port, &wrong)
        .await;
    let probe = run(&mut gateway.test.cli(&["targets", "test", "mismatch", "--json"])).await;
    assert!(!probe.status.success());
    let result: TargetTestResult = serde_json::from_slice(&probe.stdout).unwrap();
    assert_eq!(result.slug, "mismatch");
    assert!(!result.reachable);
    assert!(
        result.message.to_ascii_lowercase().contains("host key")
            || result.message.contains("主机公钥"),
        "{}",
        result.message
    );
    gateway.test.grant("mismatch").await;
    gateway.assert_denied("alice:mismatch", "alice").await;
    gateway.stop().await;
}

#[tokio::test]
async fn kick_disconnects_the_selected_session_and_allows_reconnect() {
    let gateway = Gateway::start().await;
    gateway.test.grant("demo").await;
    let (child, _stdin, session) = gateway.shell("demo").await;
    let kicked: Vec<String> = gateway.test.json(&["sessions", "kick", &session.id]).await;
    assert_eq!(kicked, std::slice::from_ref(&session.id));
    gateway.assert_disconnected(child, &session.id).await;
    let output = run(gateway.ssh("alice:demo", "alice").arg("whoami")).await;
    check_code(&output, 0);
    assert_eq!(output.stdout, b"remote\n");
    gateway.stop().await;
}

#[tokio::test]
async fn removing_the_login_key_disconnects_the_session_and_blocks_reconnect() {
    let gateway = Gateway::start().await;
    gateway.test.grant("demo").await;
    let (child, _stdin, session) = gateway.shell("demo").await;
    let removed: KeyView = gateway
        .test
        .json(&["keys", "remove", "alice", &session.key_id])
        .await;
    assert_eq!(removed, gateway.key);
    gateway.assert_disconnected(child, &session.id).await;
    gateway.assert_denied("alice:demo", "alice").await;
    gateway.stop().await;
}

#[tokio::test]
async fn wildcard_and_exact_grants_choose_the_upstream_login() {
    let gateway = Gateway::start().await;
    let test = &gateway.test;
    let _: Vec<AccessGrantView> = test
        .json(&["access", "grant", "alice", "*", "--user", "ops"])
        .await;
    let output = run(gateway.ssh("alice:demo", "alice").arg("whoami")).await;
    check_code(&output, 0);
    assert_eq!(output.stdout, b"ops\n");

    test.grant("demo").await;
    let output = run(gateway.ssh("alice:demo", "alice").arg("whoami")).await;
    check_code(&output, 0);
    assert_eq!(output.stdout, b"remote\n");
    gateway.stop().await;
}

#[tokio::test]
async fn changing_and_revoking_a_grant_disconnects_only_affected_ssh_sessions() {
    let gateway = Gateway::start().await;
    let test = &gateway.test;
    let host = std::fs::read_to_string(test.dir.join("upstream.pub")).unwrap();
    test.add_target("other", gateway.upstream_port, host.trim())
        .await;
    let grants: Vec<AccessGrantView> = test
        .json(&["access", "add", "alice", "demo", "other"])
        .await;
    assert_eq!(grants.len(), 2);

    let (mut survivor, mut input, other) = gateway.shell("other").await;
    let (first, _first_stdin, first_view) = gateway.shell("demo").await;
    assert_eq!(first_view.remote_username.as_deref(), Some("remote"));
    let updated: Vec<AccessGrantView> = test
        .json(&["access", "grant", "alice", "demo", "--user", "ops"])
        .await;
    gateway.assert_disconnected(first, &first_view.id).await;
    let (second, _second_stdin, second_view) = gateway.shell("demo").await;
    assert_eq!(second_view.remote_username.as_deref(), Some("ops"));
    let removed: Vec<AccessGrantView> = test.json(&["access", "revoke", "alice", "demo"]).await;
    assert_eq!(removed, updated);
    gateway.assert_disconnected(second, &second_view.id).await;
    gateway.assert_denied("alice:demo", "alice").await;

    let sessions: Vec<SessionView> = test.json(&["sessions", "list"]).await;
    assert_eq!(sessions, std::slice::from_ref(&other));
    input.write_all(b"still-connected\n").await.unwrap();
    let mut lines = BufReader::new(survivor.stdout.as_mut().unwrap()).lines();
    let reply = timeout(DEADLINE, lines.next_line()).await.unwrap().unwrap();
    assert_eq!(reply.as_deref(), Some("still-connected"));
    let _: Vec<AccessGrantView> = test.json(&["access", "revoke", "alice", "other"]).await;
    gateway.assert_disconnected(survivor, &other.id).await;
    gateway.stop().await;
}

#[tokio::test]
async fn fetch_share_and_expire_disconnects_real_ssh_and_denies_reconnect() {
    let gateway = Gateway::start().await;
    let test = &gateway.test;
    let port = gateway.upstream_port.to_string();
    let add = [
        "targets",
        "add",
        "lab",
        "--host",
        "127.0.0.1",
        "--port",
        &port,
        "--user",
        "remote",
        "--fetch-host-key",
        "--json",
    ];
    let unconfirmed = run(&mut test.cli(&add)).await;
    check_code(&unconfirmed, 2);
    assert!(unconfirmed.stdout.is_empty());
    let message = String::from_utf8_lossy(&unconfirmed.stderr);
    assert!(message.contains("--yes") && message.contains("SHA256:"));
    let added = run(test.cli(&add).arg("--yes")).await;
    check_code(&added, 0);
    let target: TargetView = serde_json::from_slice(&added.stdout).unwrap();
    let host = std::fs::read_to_string(test.dir.join("upstream.pub")).unwrap();
    assert_eq!(target.host_key, host.trim());
    let stderr = String::from_utf8_lossy(&added.stderr);
    for detail in ["127.0.0.1", "ssh-ed25519", &target.host_key_fingerprint] {
        assert!(stderr.contains(detail), "{stderr}");
    }

    let first = test.keygen("bob").await;
    let second = test.keygen("bob2").await;
    let github = support::Github::start(&first, &second);
    let output = github
        .run(
            test,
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
    assert_eq!(share["added_keys"], 2);
    assert_eq!(share["skipped_keys"], 0);
    let expires_at = share["expires_at"].as_i64().unwrap();
    let (child, _stdin, session) = gateway.shell_as("bob", "lab").await;
    assert_eq!(session.expires_at, Some(expires_at));
    assert_eq!(session.remote_username.as_deref(), Some("remote"));
    gateway.assert_disconnected(child, &session.id).await;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    assert!(now.as_secs() >= expires_at as u64);
    gateway.assert_denied("bob:lab", "bob").await;
    gateway.stop().await;
}

#[tokio::test]
async fn exec_and_pty_succeed_when_client_sends_rejected_env_vars() {
    let gateway = Gateway::start().await;
    gateway.test.grant("demo").await;

    let mut command = gateway.ssh("alice:demo", "alice");
    command.env("LANG", "en_US.UTF-8").env("LC_ALL", "C").args([
        "-o",
        "SendEnv=LANG",
        "-o",
        "SendEnv=LC_ALL",
        "whoami",
    ]);
    let output = run(&mut command).await;
    check_code(&output, 0);
    assert_eq!(output.stdout, b"remote\n");

    let mut pty_command = gateway.ssh("alice:demo", "alice");
    pty_command
        .env("LANG", "en_US.UTF-8")
        .env("LC_ALL", "C")
        .args([
            "-tt",
            "-o",
            "SendEnv=LANG",
            "-o",
            "SendEnv=LC_ALL",
            "whoami",
        ]);
    let pty_output = run(&mut pty_command).await;
    check_code(&pty_output, 0);
    assert_eq!(pty_output.stdout, b"remote\n");

    gateway.stop().await;
}

#[tokio::test]
async fn direct_tcpip_forwarding_and_x11_rejection() {
    let gateway = Gateway::start().await;
    gateway.test.grant("demo").await;

    let mut forward = gateway.ssh("alice:demo", "alice");
    forward
        .args(["-W", "127.0.0.1:9999"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = forward.spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(b"ping\n").await.unwrap();
    drop(stdin);
    let output = timeout(DEADLINE, child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    check_code(&output, 0);
    assert_eq!(output.stdout, b"ping\n");

    let rejected = run(gateway
        .ssh("alice:demo", "alice")
        .args(["-W", "127.0.0.1:1"]))
    .await;
    assert!(!rejected.status.success());

    let mut x11 = gateway.ssh("alice:demo", "alice");
    x11.env("DISPLAY", ":0").args([
        "-X",
        "-o",
        "ForwardX11=yes",
        "-o",
        "ForwardX11Trusted=no",
        "whoami",
    ]);
    let x11_output = run(&mut x11).await;
    check_code(&x11_output, 0);
    assert_eq!(x11_output.stdout, b"remote\n");

    gateway.stop().await;
}
