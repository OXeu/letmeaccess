use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, ensure};
use russh::{
    AlgorithmKind, Disconnect, client,
    keys::{PrivateKey, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
};
use tokio_util::sync::CancellationToken;

use crate::validation::{NormalizedKey, normalize_public_key};
use crate::{config::LoadedTarget, i18n::t, state::SessionId, tr_fmt};

struct HostKeyProbe(Arc<OnceLock<PublicKey>>);

impl client::Handler for HostKeyProbe {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let _ = self.0.set(key.public_key());
        Ok(false)
    }
}

/// Capture the offered host key without authenticating or trusting it.
pub async fn fetch_host_key(host: &str, port: u16) -> Result<NormalizedKey> {
    let probe = async {
        let stream = TcpStream::connect((host, port)).await?;
        probe_stream(stream).await
    };
    tokio::time::timeout(Duration::from_secs(10), probe).await
        .with_context(|| tr_fmt!(
            "Fetching the SSH host key from {host}:{port} timed out after 10 seconds",
            "获取 {host}:{port} 的 SSH 主机公钥超时（10 秒）"
        ))?
        .with_context(|| tr_fmt!(
            "Cannot fetch the SSH host key from {host}:{port}. Check the address and SSH service",
            "无法获取 {host}:{port} 的 SSH 主机公钥，请检查地址和 SSH 服务"
        ))
}

async fn probe_stream(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
) -> Result<NormalizedKey> {
    let offered = Arc::new(OnceLock::new());
    let result = client::connect_stream(
        Arc::new(client::Config::default()),
        stream,
        HostKeyProbe(offered.clone()),
    )
    .await;
    // Rejecting the offered key deliberately ends the handshake with UnknownKey.
    let Some(key) = offered.get() else {
        result?;
        anyhow::bail!(t("Server offered no host key", "服务器未提供主机公钥"));
    };
    normalize_public_key(&key.to_openssh()?).map_err(anyhow::Error::msg)
}

pub struct GuestVerifier {
    expected: PublicKey,
    on_disconnect: Option<CancellationToken>,
    session: Option<SessionId>,
}

impl Drop for GuestVerifier {
    fn drop(&mut self) {
        if let Some(token) = &self.on_disconnect {
            token.cancel();
        }
        if let Some(session) = &self.session {
            session.disconnect();
        }
    }
}

impl client::Handler for GuestVerifier {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(key.certificate().is_none() && key.public_key().key_data() == self.expected.key_data())
    }
}

pub async fn connect_loaded_target(
    private_key: Arc<PrivateKey>,
    target: &LoadedTarget,
    on_disconnect: Option<CancellationToken>,
) -> Result<(client::Handle<GuestVerifier>, String)> {
    connect_session(private_key, target, &target.username, on_disconnect, None).await
}

pub(crate) async fn connect_session(
    private_key: Arc<PrivateKey>,
    target: &LoadedTarget,
    username: &str,
    on_disconnect: Option<CancellationToken>,
    session: Option<SessionId>,
) -> Result<(client::Handle<GuestVerifier>, String)> {
    let host = target.host.as_str();
    let port = target.port;
    let address = tr_fmt!("{host} on port {port}", "主机 {host} 端口 {port}");
    tracing::debug!(event = "ssh_target_connect", host, port, username);
    let connect = async {
        let stream = TcpStream::connect((host, port))
            .await
            .map_err(|err| {
                anyhow!(tr_fmt!(
                    "Cannot connect to {address} over SSH. Check the target address and SSH service. {err}",
                    "无法连接 SSH {address}，请检查目标地址和 SSH 服务。{err}"
                ))
            })?;
        let _ = stream.set_nodelay(true);
        let verifier = GuestVerifier {
            expected: target.parsed_host_key.clone(),
            on_disconnect,
            session,
        };
        handshake(
            stream,
            private_key,
            verifier,
            target.client_config.clone(),
            target.host_key_fingerprint.clone(),
            &address,
            username,
        )
        .await
    };
    let result = tokio::time::timeout(Duration::from_secs(15), connect)
        .await
        .map_err(|_| {
            anyhow!(tr_fmt!(
                "SSH connection to {address} timed out after 15 seconds. Check the network and SSH service",
                "连接 SSH {address} 超时（15 秒），请检查网络和 SSH 服务"
            ))
        })??;
    tracing::debug!(event = "ssh_target_connected", host, port, username);
    Ok(result)
}

async fn handshake(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    private_key: Arc<PrivateKey>,
    verifier: GuestVerifier,
    config: Arc<client::Config>,
    fingerprint: String,
    address: &str,
    username: &str,
) -> Result<(client::Handle<GuestVerifier>, String)> {
    let mut guest = client::connect_stream(config, stream, verifier)
        .await
        .map_err(|err| match err {
            russh::Error::UnknownKey
            | russh::Error::NoCommonAlgo {
                kind: AlgorithmKind::Key,
                ..
            } => anyhow!(tr_fmt!(
                "SSH host key mismatch for {address}. Verify the target's identity and the configured host_key fingerprint {fingerprint}",
                "{address} 的主机公钥不匹配，请核实目标身份和配置的 host_key 指纹 {fingerprint}"
            )),
            _ => anyhow!(tr_fmt!(
                "SSH handshake with {address} failed. Check the SSH service. {err}",
                "与 SSH {address} 握手失败，请检查 SSH 服务。{err}"
            )),
        })?;
    let hash = if private_key.algorithm().is_rsa() {
        guest
            .best_supported_rsa_hash()
            .await
            .map_err(|err| {
                anyhow!(tr_fmt!(
                    "Cannot determine the RSA signature algorithm for {address}. Check the SSH service configuration. {err}",
                    "无法获取{address} 的 RSA 签名算法，请检查 SSH 服务配置。{err}"
                ))
            })?
            .flatten()
    } else {
        None
    };
    let result = guest
        .authenticate_publickey(username, PrivateKeyWithHashAlg::new(private_key, hash))
        .await
        .map_err(|err| {
            anyhow!(tr_fmt!(
                "SSH authentication to {address} was interrupted. Check account {username} and the SSH service. {err}",
                "{address} 的 SSH 认证中断，请检查账户 {username} 和 SSH 服务。{err}"
            ))
        })?;
    ensure!(
        result.success(),
        tr_fmt!(
            "The SSH server at {address} rejected public key authentication for {username}. Add the gateway's client public key to that account's authorized_keys",
            "{address} 拒绝了账户 {username} 的 SSH 公钥认证，请将网关客户端公钥添加到该账户的 authorized_keys"
        )
    );
    Ok((guest, fingerprint))
}

pub async fn test_target(private_key: Arc<PrivateKey>, target: &LoadedTarget) -> Result<String> {
    let (guest, fingerprint) = connect_loaded_target(private_key, target, None).await?;
    guest
        .disconnect(
            Disconnect::ByApplication,
            t("Connection test finished", "连接测试结束"),
            "",
        )
        .await
        .map_err(|err| {
            anyhow!(tr_fmt!(
                "Cannot close the SSH test connection to target {}. Check the target service. {err}",
                "无法断开目标 {} 的 SSH 测试连接，请检查目标服务。{err}",
                target.slug
            ))
        })?;
    Ok(fingerprint)
}

#[cfg(test)]
mod tests {
    use std::{fs, path::Path};

    use bytes::Bytes;
    use russh::{Channel, ChannelMsg, keys::HashAlg, server};
    use tokio::{io::duplex, sync::mpsc, time::timeout};
    use uuid::Uuid;

    use super::*;
    use crate::{channel::relay, keys::GatewayKeys};

    struct Endpoint {
        authorized: PublicKey,
        channels: mpsc::Sender<Channel<server::Msg>>,
    }

    impl server::Handler for Endpoint {
        type Error = russh::Error;

        async fn auth_publickey(
            &mut self,
            user: &str,
            key: &PublicKey,
        ) -> Result<server::Auth, Self::Error> {
            if user == "dev" && key.key_data() == self.authorized.key_data() {
                Ok(server::Auth::Accept)
            } else {
                Ok(server::Auth::reject())
            }
        }

        async fn channel_open_session(
            &mut self,
            channel: Channel<server::Msg>,
            reply: server::ChannelOpenHandle,
            _: &mut server::Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            self.channels
                .send(channel)
                .await
                .map_err(|_| russh::Error::SendError)
        }

        async fn channel_open_direct_tcpip(
            &mut self,
            channel: Channel<server::Msg>,
            _: &str,
            _: u32,
            _: &str,
            _: u32,
            reply: server::ChannelOpenHandle,
            session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            self.channel_open_session(channel, reply, session).await
        }

        async fn x11_request(
            &mut self,
            channel: russh::ChannelId,
            _: bool,
            _: &str,
            _: &str,
            _: u32,
            session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            session.channel_failure(channel)
        }
    }

    struct Connection {
        client: client::Handle<GuestVerifier>,
        server: server::RunningSession<Endpoint>,
        channels: mpsc::Receiver<Channel<server::Msg>>,
        disconnected: CancellationToken,
    }

    impl Connection {
        async fn open(
            &mut self,
            direct: bool,
        ) -> Result<(Channel<client::Msg>, Channel<server::Msg>)> {
            let source = if direct {
                self.client
                    .channel_open_direct_tcpip("localhost", 22, "127.0.0.1", 2222)
                    .await?
            } else {
                self.client.channel_open_session().await?
            };
            Ok((source, self.channels.recv().await.unwrap()))
        }
    }

    async fn keys() -> Result<GatewayKeys> {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(".cache/agent-work/letmeaccess-tests")
            .join(Uuid::new_v4().to_string());
        let keys = GatewayKeys::load_or_create(&dir.join("host"), &dir.join("client")).await?;
        fs::remove_dir_all(dir)?;
        Ok(keys)
    }

    async fn connect(keys: &GatewayKeys, expected: PublicKey, user: &str) -> Result<Connection> {
        let (left, right) = duplex(65536);
        let (sender, channels) = mpsc::channel(1);
        let private = keys.client_private_key();
        let endpoint = Endpoint {
            authorized: private.public_key().clone(),
            channels: sender,
        };
        let config = keys.server_config();
        let client_config = crate::config::client_config_for(&expected.algorithm());
        let fingerprint = expected.fingerprint(HashAlg::Sha256).to_string();
        let disconnected = CancellationToken::new();
        let verifier = GuestVerifier {
            expected,
            on_disconnect: Some(disconnected.clone()),
            session: None,
        };
        let (server, result) = tokio::join!(
            server::run_stream(config.clone(), left, endpoint),
            handshake(
                right,
                private,
                verifier,
                client_config,
                fingerprint,
                t("local SSH server", "本地 SSH 服务"),
                user
            ),
        );
        let (client, fingerprint) = result?;
        assert_eq!(
            fingerprint,
            config.keys[0]
                .public_key()
                .fingerprint(HashAlg::Sha256)
                .to_string()
        );
        Ok(Connection {
            client,
            server: server?,
            channels,
            disconnected,
        })
    }

    #[tokio::test]
    async fn fetches_offered_host_key_without_authentication() -> Result<()> {
        let keys = keys().await?;
        let config = keys.server_config();
        let expected = config.keys[0].public_key().clone();
        let (client, server) = duplex(65536);
        let endpoint = Endpoint {
            authorized: keys.client_private_key().public_key().clone(),
            channels: mpsc::channel(1).0,
        };
        let (_, fetched) = timeout(Duration::from_secs(3), async {
            tokio::join!(
                server::run_stream(config, server, endpoint),
                probe_stream(client)
            )
        })
        .await?;
        let fetched = fetched?;
        assert_eq!(fetched.key.key_data(), expected.key_data());
        assert_eq!(
            fetched.fingerprint,
            expected.fingerprint(HashAlg::Sha256).to_string()
        );
        Ok(())
    }

    #[tokio::test]
    async fn server_disconnect_cancels_an_idle_connection() -> Result<()> {
        let keys = keys().await?;
        let expected = keys.server_config().keys[0].public_key().clone();
        let connection = connect(&keys, expected, "dev").await?;
        assert!(!connection.disconnected.is_cancelled());
        connection
            .server
            .handle()
            .disconnect(
                Disconnect::ByApplication,
                t("Session ended", "会话已结束").into(),
                String::new(),
            )
            .await?;
        timeout(Duration::from_secs(5), connection.disconnected.cancelled()).await?;
        Ok(())
    }

    #[tokio::test]
    async fn rejects_host_certificate_even_when_the_public_key_matches() -> Result<()> {
        use russh::{client::Handler, keys::ssh_key::certificate};
        let keys = keys().await?;
        let expected = keys.server_config().keys[0].public_key().clone();
        let mut builder =
            certificate::Builder::new(Uuid::new_v4().into_bytes(), &expected, 0, u64::MAX)?;
        builder
            .cert_type(certificate::CertType::Host)?
            .valid_principal("localhost")?;
        let cert = builder.sign(keys.client_private_key().as_ref())?;
        let mut verifier = GuestVerifier {
            expected,
            on_disconnect: None,
            session: None,
        };
        let certificate = cert.into();
        assert!(!verifier.check_server_key(&certificate).await?);
        let mut probe = HostKeyProbe(Arc::new(OnceLock::new()));
        assert!(!probe.check_server_key(&certificate).await?);
        assert_eq!(
            probe.0.get().unwrap().key_data(),
            verifier.expected.key_data()
        );
        Ok(())
    }

    #[tokio::test]
    async fn distinguishes_wrong_host_key_and_rejected_login() -> Result<()> {
        let keys = keys().await?;
        let wrong = keys.client_private_key().public_key().clone();
        let message = connect(&keys, wrong, "dev")
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(
            message.contains(t("host key", "主机公钥不匹配")),
            "{message}"
        );
        let expected = keys.server_config().keys[0].public_key().clone();
        let message = connect(&keys, expected, "ops")
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(
            message.contains(t("rejected", "拒绝")) && message.contains("authorized_keys"),
            "{message}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn forwards_ssh_requests_responses_and_revocation() -> Result<()> {
        let keys = keys().await?;
        let expected = keys.server_config().keys[0].public_key().clone();
        let mut left = connect(&keys, expected.clone(), "dev").await?;
        let mut right = connect(&keys, expected, "dev").await?;
        timeout(Duration::from_secs(5), async {
            let (mut source, incoming) = left.open(false).await?;
            let (guest, mut target) = right.open(false).await?;
            let access = CancellationToken::new();
            let relay = tokio::spawn(relay(incoming, guest, left.server.handle(),
                Some(Bytes::from_static(t("Connected\r\n", "已连接\r\n").as_bytes())), access.clone()));

            source.request_x11(true, false, "MIT-MAGIC-COOKIE-1", "", 0).await?;
            assert!(matches!(source.wait().await, Some(ChannelMsg::Failure)));
            source.request_pty(true, "xterm", 80, 25, 0, 0, &[]).await?;
            assert!(matches!(target.wait().await, Some(ChannelMsg::RequestPty { col_width: 80, row_height: 25, .. })));
            source.request_shell(true).await?;
            assert!(matches!(target.wait().await, Some(ChannelMsg::RequestShell { .. })));
            assert!(matches!(source.wait().await, Some(ChannelMsg::Data { data }) if data == t("Connected\r\n", "已连接\r\n")));
            source.request_shell(true).await?;
            assert!(matches!(target.wait().await, Some(ChannelMsg::RequestShell { .. })));
            source.window_change(100, 30, 0, 0).await?;
            assert!(matches!(target.wait().await, Some(ChannelMsg::WindowChange { col_width: 100, row_height: 30, .. })));
            source.data_bytes("pwd\n").await?;
            assert!(matches!(target.wait().await, Some(ChannelMsg::Data { data }) if data == "pwd\n"));
            target.extended_data_bytes(1, "stderr").await?;
            assert!(matches!(source.wait().await, Some(ChannelMsg::ExtendedData { ext: 1, data }) if data == "stderr"));
            access.cancel();
            relay.await?;
            assert!(matches!(source.wait().await, None | Some(ChannelMsg::Close)));
            assert!(matches!(target.wait().await, None | Some(ChannelMsg::Close)));
            Ok::<(), anyhow::Error>(())
        }).await?
    }

    #[tokio::test]
    async fn client_close_half_closes_the_target_and_waits_for_responses() -> Result<()> {
        let keys = keys().await?;
        let expected = keys.server_config().keys[0].public_key().clone();
        let mut left = connect(&keys, expected.clone(), "dev").await?;
        let mut right = connect(&keys, expected, "dev").await?;
        timeout(Duration::from_secs(5), async {
            let (source, incoming) = left.open(true).await?;
            let (guest, mut target) = right.open(true).await?;
            let task = tokio::spawn(relay(
                incoming,
                guest,
                left.server.handle(),
                None,
                CancellationToken::new(),
            ));
            source.close().await?;
            assert!(matches!(target.wait().await, Some(ChannelMsg::Eof)));
            assert!(!task.is_finished());
            target.data_bytes("response").await?;
            target.close().await?;
            task.await?;
            Ok::<(), anyhow::Error>(())
        })
        .await?
    }

    #[tokio::test]
    async fn exec_subsystem_and_direct_channels_never_receive_a_banner() -> Result<()> {
        let keys = keys().await?;
        let expected = keys.server_config().keys[0].public_key().clone();
        let mut left = connect(&keys, expected.clone(), "dev").await?;
        let mut right = connect(&keys, expected, "dev").await?;
        timeout(Duration::from_secs(5), async {
            for kind in ["exec", "subsystem", "direct-tcpip"] {
                let direct = kind == "direct-tcpip";
                let (mut source, incoming) = left.open(direct).await?;
                let (guest, mut target) = right.open(direct).await?;
                let task = tokio::spawn(relay(
                    incoming, guest, left.server.handle(), (!direct).then(|| Bytes::from_static(t("Connected\r\n", "已连接\r\n").as_bytes())),
                    CancellationToken::new(),
                ));
                match kind {
                    "exec" => {
                        source.set_env(false, "LANG", "C").await?;
                        assert!(matches!(target.wait().await,
                            Some(ChannelMsg::SetEnv {variable_name, variable_value, ..})
                            if variable_name == "LANG" && variable_value == "C"));
                        source.exec(true, "pwd").await?;
                        assert!(matches!(target.wait().await, Some(ChannelMsg::Exec {command, ..}) if command == b"pwd"));
                        source.signal(russh::Sig::INT).await?;
                        assert!(matches!(target.wait().await, Some(ChannelMsg::Signal {signal: russh::Sig::INT})));
                    }
                    "subsystem" => {
                        source.request_subsystem(true, "sftp").await?;
                        assert!(matches!(target.wait().await, Some(ChannelMsg::RequestSubsystem {name, ..}) if name == "sftp"));
                    }
                    _ => {
                        source.data_bytes("SSH-2.0-OpenSSH\r\n").await?;
                        assert!(matches!(target.wait().await, Some(ChannelMsg::Data {data}) if data == "SSH-2.0-OpenSSH\r\n"));
                    }
                }
                source.eof().await?;
                assert!(matches!(target.wait().await, Some(ChannelMsg::Eof)));
                target.data_bytes(kind).await?;
                assert!(matches!(source.wait().await, Some(ChannelMsg::Data {data}) if data == kind));
                if kind == "exec" {
                    right.server.handle().exit_status_request(target.id(), 0).await.unwrap();
                    assert!(matches!(source.wait().await, Some(ChannelMsg::ExitStatus {exit_status: 0})));
                }
                target.close().await?;
                task.await?;
            }
            Ok::<(), anyhow::Error>(())
        }).await?
    }

    #[tokio::test]
    async fn channel_relay_forwards_signals_responses_and_rejects_direct_session_requests()
    -> Result<()> {
        let keys = keys().await?;
        let expected = keys.server_config().keys[0].public_key().clone();
        let mut left = connect(&keys, expected.clone(), "dev").await?;
        let mut right = connect(&keys, expected, "dev").await?;
        timeout(Duration::from_secs(5), async {
            let (mut source, incoming) = left.open(false).await?;
            let (guest, mut target) = right.open(false).await?;
            let task = tokio::spawn(relay(
                incoming,
                guest,
                left.server.handle(),
                Some(Bytes::from_static(b"Connected\r\n")),
                CancellationToken::new(),
            ));

            source.extended_data_bytes(1, "client-ext").await?;
            assert!(matches!(
                target.wait().await,
                Some(ChannelMsg::ExtendedData { ext: 1, data }) if data == "client-ext"
            ));

            source.exec(true, "ok").await?;
            assert!(matches!(
                target.wait().await,
                Some(ChannelMsg::Exec { command, .. }) if command == b"ok"
            ));
            right
                .server
                .handle()
                .channel_success(target.id())
                .await
                .unwrap();
            assert!(matches!(source.wait().await, Some(ChannelMsg::Success)));

            source.exec(true, "fail").await?;
            assert!(matches!(
                target.wait().await,
                Some(ChannelMsg::Exec { command, .. }) if command == b"fail"
            ));
            right
                .server
                .handle()
                .channel_failure(target.id())
                .await
                .unwrap();
            assert!(matches!(source.wait().await, Some(ChannelMsg::Failure)));

            right
                .server
                .handle()
                .xon_xoff_request(target.id(), true)
                .await
                .unwrap();
            assert!(matches!(
                source.wait().await,
                Some(ChannelMsg::XonXoff {
                    client_can_do: true
                })
            ));

            right
                .server
                .handle()
                .exit_signal_request(
                    target.id(),
                    russh::Sig::TERM,
                    true,
                    "killed".into(),
                    "en".into(),
                )
                .await
                .unwrap();
            assert!(matches!(
                source.wait().await,
                Some(ChannelMsg::ExitSignal {
                    signal_name: russh::Sig::TERM,
                    core_dumped: true,
                    ..
                })
            ));

            target.close().await?;
            task.await?;

            let (direct_source, direct_incoming) = left.open(true).await?;
            let (direct_guest, _direct_target) = right.open(true).await?;
            let direct_task = tokio::spawn(relay(
                direct_incoming,
                direct_guest,
                left.server.handle(),
                None,
                CancellationToken::new(),
            ));
            direct_source.request_shell(true).await?;
            direct_task.await?;
            Ok::<(), anyhow::Error>(())
        })
        .await?
    }
}
