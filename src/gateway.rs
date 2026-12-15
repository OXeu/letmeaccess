use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use russh::{
    Channel, ChannelId, ChannelOpenFailure, Disconnect, client,
    keys::{PrivateKey, PublicKey},
    server::{self, Auth, ChannelOpenHandle, Msg, Server, Session},
};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use crate::{
    channel,
    i18n::t,
    keys::GatewayKeys,
    state::{GatewayState, SessionGuard},
    upstream::{self, GuestVerifier},
};

struct Connection {
    guest: Arc<client::Handle<GuestVerifier>>,
    banner: Bytes,
    guard: SessionGuard,
}

pub struct SshGateway {
    state: GatewayState,
    key: Arc<PrivateKey>,
    shutdown: CancellationToken,
    peer: Option<SocketAddr>,
    connection: Option<Connection>,
}

impl SshGateway {
    pub fn new(state: GatewayState, keys: &GatewayKeys) -> anyhow::Result<Self> {
        Ok(Self {
            state,
            key: keys.client_private_key(),
            shutdown: CancellationToken::new(),
            peer: None,
            connection: None,
        })
    }

    pub async fn serve(
        &mut self,
        config: Arc<server::Config>,
        listener: &TcpListener,
        shutdown: impl Future<Output = ()>,
    ) -> std::io::Result<()> {
        self.state.set_listener(listener.local_addr()?.to_string());
        let state = self.state.clone();
        let stop = self.shutdown.clone();
        let running = self.run_on_socket(config, listener);
        let handle = running.handle();
        tokio::pin!(running);
        let serve = async {
            let result = tokio::select! {
                result = &mut running => result,
                _ = shutdown => {
                    stop.cancel();
                    handle.shutdown(t("Gateway shutting down", "网关正在停止").into());
                    running.await
                }
            };
            stop.cancel();
            result
        };
        let (result, ()) = tokio::join!(serve, state.run_expiry_watcher(stop.clone()));
        state.kick_sessions(None, None, None);
        result
    }

    fn open_channel(
        &self,
        incoming: Channel<Msg>,
        reply: ChannelOpenHandle,
        client: server::Handle,
        forward: Option<(String, u32, String, u32)>,
    ) {
        let Some(connection) = &self.connection else {
            // 丢弃未答复的 ChannelOpenHandle 时 russh 自动拒绝请求。
            return;
        };
        let token = connection.guard.token();
        let guest = connection.guest.clone();
        let direct_tcpip = forward.is_some();
        let banner = (!direct_tcpip).then(|| connection.banner.clone());
        tokio::spawn(async move {
            let open = async {
                match forward {
                    Some((host, port, origin, origin_port)) => {
                        guest
                            .channel_open_direct_tcpip(host, port, origin, origin_port)
                            .await
                    }
                    None => guest.channel_open_session().await,
                }
            };
            let remote = tokio::select! {
                biased;
                _ = token.cancelled() => {
                    reply.reject(ChannelOpenFailure::AdministrativelyProhibited).await;
                    return;
                }
                result = open => result,
            };
            if token.is_cancelled() {
                reply
                    .reject(ChannelOpenFailure::AdministrativelyProhibited)
                    .await;
                return;
            }
            match remote {
                Ok(remote) => {
                    reply.accept().await;
                    channel::relay(incoming, remote, client, banner, token).await;
                }
                Err(_) => {
                    tracing::warn!(event = "ssh_channel_open_failed", direct_tcpip);
                    reply.reject(ChannelOpenFailure::ConnectFailed).await;
                }
            }
        });
    }
}

impl Server for SshGateway {
    type Handler = Self;

    fn new_client(&mut self, peer: Option<SocketAddr>) -> Self {
        Self {
            state: self.state.clone(),
            key: self.key.clone(),
            shutdown: self.shutdown.clone(),
            peer,
            connection: None,
        }
    }

    fn handle_session_error(&mut self, _: russh::Error) {
        tracing::warn!(event = "ssh_session_failed");
    }
}

impl server::Handler for SshGateway {
    type Error = russh::Error;

    async fn auth_publickey_offered(
        &mut self,
        login: &str,
        key: &PublicKey,
    ) -> Result<Auth, Self::Error> {
        if self.state.is_authorized_key(login, key) {
            Ok(Auth::Accept)
        } else {
            tracing::info!(event = "ssh_auth_rejected");
            Ok(Auth::reject())
        }
    }

    async fn auth_publickey(
        &mut self,
        login: &str,
        public_key: &PublicKey,
    ) -> Result<Auth, Self::Error> {
        let Some(resolved) = self.state.resolve_login(login, public_key) else {
            tracing::info!(event = "ssh_auth_rejected");
            return Ok(Auth::reject());
        };
        // 先分配会话标识，握手成功并重新核对授权后才登记。
        let guard = self.state.prepare_session();
        let start = Instant::now();
        let result = tokio::select! {
            biased;
            _ = self.shutdown.cancelled() => return Ok(Auth::reject()),
            result = upstream::connect_session(
                self.key.clone(), &resolved.target, &resolved.remote_username, Some(guard.token()), Some(guard.session.clone()),
            ) => result,
        };
        let Ok((guest, fingerprint)) = result else {
            tracing::warn!(
                event = "ssh_upstream_failed",
                username = %resolved.username,
                target = %resolved.slug,
                duration_ms = start.elapsed().as_millis() as u64
            );
            return Ok(Auth::reject());
        };
        let slug = resolved.slug.clone();
        let username = resolved.username.clone();
        let remote_username = resolved.remote_username.clone();
        self.state
            .register_guard(&guard, resolved, self.peer, Some(public_key));
        if self.shutdown.is_cancelled() || guard.token().is_cancelled() {
            if guest
                .disconnect(
                    Disconnect::ByApplication,
                    t("Login authorization revoked", "登录授权已失效"),
                    "",
                )
                .await
                .is_err()
            {
                tracing::warn!(
                    event = "ssh_upstream_disconnect_failed",
                    username = %username,
                    target = %slug
                );
            }
            return Ok(Auth::reject());
        }
        tracing::info!(
            event = "ssh_connected",
            username = %username,
            target = %slug,
            remote_username = %remote_username
        );
        self.connection = Some(Connection {
            guest: Arc::new(guest),
            banner: Bytes::from(format!(
                "\r\nletmeaccess  Target: {slug}\r\nletmeaccess  Host key: {fingerprint}\r\n\r\n✓ Connected\r\n\r\n"
            )),
            guard,
        });
        Ok(Auth::Accept)
    }

    async fn auth_succeeded(&mut self, session: &mut Session) -> Result<(), Self::Error> {
        let Some(connection) = &self.connection else {
            return Err(russh::Error::NotAuthenticated);
        };
        // 即使客户端尚未打开通道，撤销授权也应断开整个 SSH 连接。
        connection.guard.attach_handle(session.handle());
        Ok(())
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.open_channel(channel, reply, session.handle(), None);
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        originator_address: &str,
        originator_port: u32,
        reply: ChannelOpenHandle,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.open_channel(
            channel,
            reply,
            session.handle(),
            Some((
                host_to_connect.to_owned(),
                port_to_connect,
                originator_address.to_owned(),
                originator_port,
            )),
        );
        Ok(())
    }

    async fn x11_request(
        &mut self,
        channel: ChannelId,
        _: bool,
        _: &str,
        _: &str,
        _: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_failure(channel)
    }
}
