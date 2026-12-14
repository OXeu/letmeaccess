use std::fmt;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::{io::BufReader, net::UnixStream, time::timeout};

use crate::i18n::t;
use crate::protocol::{
    AccessGrantView, ErrorCode, GatewayKeyView, KeyView, Request, Response, ResponseData,
    SessionView, StatusView, TargetTestResult, TargetView, UserSummary, VerifyResult, read_frame,
    write_frame,
};
use crate::tr_fmt;

#[derive(Debug)]
pub enum ClientError {
    Unavailable { socket: PathBuf, message: String },
    Protocol(String),
    Remote { code: ErrorCode, message: String },
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable { socket, message } => f.write_str(&tr_fmt!(
                "Cannot access control socket {}. {message}",
                "无法访问控制套接字 {}。{message}",
                socket.display()
            )),
            Self::Protocol(message) => f.write_str(&tr_fmt!(
                "{message}. Check that the client and gateway versions match",
                "{message}。请检查客户端和网关版本是否一致"
            )),
            Self::Remote { message, .. } => f.write_str(message),
        }
    }
}

impl std::error::Error for ClientError {}

#[derive(Clone)]
pub struct GatewayClient {
    socket_path: PathBuf,
    timeout: Duration,
}

macro_rules! rpc {
    ($client:expr, $request:expr, $pattern:pat $(if $guard:expr)? => $value:expr, $message:expr $(,)?) => {
        match $client.request($request).await? {
            $pattern $(if $guard)? => Ok($value),
            _ => Err($client.protocol_error($message)),
        }
    };
}

impl GatewayClient {
    pub fn new(socket_path: PathBuf) -> Self {
        Self {
            socket_path,
            timeout: Duration::from_secs(10),
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    fn unavailable(&self, cause: impl fmt::Display) -> ClientError {
        let mut message = tr_fmt!(
            "{cause}. Make sure letmeaccessd is running, check socket permissions, and specify the correct path with --socket or LETMEACCESS_SOCK",
            "{cause}。请确认 letmeaccessd 正在运行，检查套接字权限，并用 --socket 或 LETMEACCESS_SOCK 指定正确的路径"
        );
        let socket = match std::path::absolute(&self.socket_path) {
            Ok(path) => path,
            Err(error) => {
                message.push_str(&tr_fmt!(
                    ". Cannot resolve the absolute path. {error}",
                    "。无法解析绝对路径。{error}"
                ));
                self.socket_path.clone()
            }
        };
        ClientError::Unavailable { socket, message }
    }

    fn frame_error(&self, error: io::Error) -> ClientError {
        match error.kind() {
            ErrorKind::InvalidData | ErrorKind::UnexpectedEof => self.protocol_error(error),
            _ => self.unavailable(error),
        }
    }

    fn protocol_error(&self, detail: impl fmt::Display) -> ClientError {
        ClientError::Protocol(tr_fmt!(
            "Invalid message on control socket {}. {detail}",
            "控制套接字 {} 的消息有误。{detail}",
            self.socket_path.display()
        ))
    }

    async fn request(&self, request: Request) -> Result<ResponseData, ClientError> {
        let exchange = async {
            let mut stream = UnixStream::connect(&self.socket_path)
                .await
                .map_err(|err| self.unavailable(err))?;
            write_frame(&mut stream, &request)
                .await
                .map_err(|err| self.frame_error(err))?;
            match read_frame(&mut BufReader::new(stream))
                .await
                .map_err(|err| self.frame_error(err))?
            {
                Some(Response::Ok { data }) => Ok(data),
                Some(Response::Err { code, message }) => Err(ClientError::Remote { code, message }),
                None => Err(self.protocol_error(t(
                    "The gateway closed the connection without a response",
                    "网关关闭了连接，未返回响应",
                ))),
            }
        };
        timeout(self.timeout, exchange).await.map_err(|_| {
            self.unavailable(tr_fmt!(
                "Request timed out after {} seconds. The outcome is unknown",
                "请求超过 {} 秒，操作结果未知",
                self.timeout.as_secs_f64()
            ))
        })?
    }

    pub async fn status(&self) -> Result<StatusView, ClientError> {
        rpc!(
            self, Request::Status, ResponseData::Status(status) => status,
            t("Missing gateway status", "查询状态时未收到网关状态")
        )
    }

    pub async fn gateway_key(&self) -> Result<GatewayKeyView, ClientError> {
        rpc!(
            self, Request::GatewayKey, ResponseData::GatewayKey(key) => key,
            t("Missing gateway client public key", "未收到网关客户端公钥")
        )
    }

    pub async fn reload(&self) -> Result<StatusView, ClientError> {
        rpc!(
            self, Request::Reload, ResponseData::Status(status) => status,
            t("Missing gateway status after reload", "重新加载配置后未收到网关状态")
        )
    }

    pub async fn list_users(&self) -> Result<Vec<UserSummary>, ClientError> {
        rpc!(
            self, Request::ListUsers, ResponseData::Users { users } => users,
            t("Missing user list", "未收到用户列表")
        )
    }

    pub async fn list_keys(&self, username: Option<&str>) -> Result<Vec<KeyView>, ClientError> {
        let request = Request::ListKeys {
            username: username.map(str::to_owned),
        };
        rpc!(
            self, request, ResponseData::Keys { keys } => keys,
            t("Missing public key list", "未收到公钥列表")
        )
    }

    pub async fn add_key(
        &self,
        username: &str,
        label: &str,
        public_key: &str,
        id: Option<&str>,
    ) -> Result<KeyView, ClientError> {
        let request = Request::AddKey {
            username: username.into(),
            label: label.into(),
            public_key: public_key.into(),
            id: id.map(str::to_owned),
        };
        rpc!(
            self, request, ResponseData::Key { key } => key,
            t("The gateway did not return the new public key", "未收到添加的公钥")
        )
    }

    pub async fn remove_key(&self, username: &str, key: &str) -> Result<KeyView, ClientError> {
        let request = Request::RemoveKey {
            username: username.into(),
            key: key.into(),
        };
        rpc!(
            self, request, ResponseData::Key { key } => key,
            t("The gateway did not return the removed public key", "未收到移除的公钥")
        )
    }

    pub async fn list_access(
        &self,
        username: Option<&str>,
    ) -> Result<Vec<AccessGrantView>, ClientError> {
        let request = Request::ListAccess {
            username: username.map(str::to_owned),
        };
        rpc!(
            self, request, ResponseData::Access { grants } => grants,
            t("Missing access grants", "未收到目标授权列表")
        )
    }

    pub async fn grant_access(
        &self,
        username: &str,
        targets: &[String],
        remote_username: Option<&str>,
        expires_at: Option<i64>,
    ) -> Result<Vec<AccessGrantView>, ClientError> {
        let request = Request::GrantAccess {
            username: username.into(),
            targets: targets.to_vec(),
            remote_username: remote_username.map(str::to_owned),
            expires_at,
        };
        rpc!(
            self, request, ResponseData::Access { grants } => grants,
            t("The gateway did not return the updated grants", "未收到更新的目标授权")
        )
    }

    pub async fn revoke_access(
        &self,
        username: &str,
        targets: &[String],
    ) -> Result<Vec<AccessGrantView>, ClientError> {
        let request = Request::RevokeAccess {
            username: username.into(),
            targets: targets.to_vec(),
        };
        rpc!(
            self, request, ResponseData::Access { grants } => grants,
            t("The gateway did not return the revoked grants", "未收到撤销的目标授权")
        )
    }

    pub async fn list_targets(&self) -> Result<Vec<TargetView>, ClientError> {
        rpc!(
            self, Request::ListTargets, ResponseData::Targets { targets } => targets,
            t("Missing target list", "未收到目标列表")
        )
    }

    pub async fn add_target(
        &self,
        slug: &str,
        host: &str,
        port: u16,
        username: &str,
        host_key: &str,
    ) -> Result<TargetView, ClientError> {
        let request = Request::AddTarget {
            slug: slug.into(),
            host: host.into(),
            port,
            username: username.into(),
            host_key: host_key.into(),
        };
        rpc!(
            self, request, ResponseData::Target { target } => target,
            t("The gateway did not return the new target", "未收到添加的目标")
        )
    }

    pub async fn remove_target(&self, slug: &str) -> Result<TargetView, ClientError> {
        let request = Request::RemoveTarget { slug: slug.into() };
        rpc!(
            self, request, ResponseData::Target { target } => target,
            t("The gateway did not return the removed target", "未收到移除的目标")
        )
    }

    pub async fn test_target(&self, slug: &str) -> Result<TargetTestResult, ClientError> {
        let request = Request::TestTarget { slug: slug.into() };
        rpc!(
            self, request, ResponseData::TargetTest(result) => result,
            t("Missing target connection test result", "未收到目标连接测试结果")
        )
    }

    pub async fn verify(
        &self,
        username: &str,
        public_key: &str,
        target: Option<&str>,
    ) -> Result<VerifyResult, ClientError> {
        let request = Request::Verify {
            username: username.into(),
            public_key: public_key.into(),
            target: target.map(str::to_owned),
        };
        rpc!(
            self, request, ResponseData::Verify(result) => result,
            t("Missing authorization result", "未收到授权检查结果")
        )
    }

    pub async fn list_sessions(&self) -> Result<Vec<SessionView>, ClientError> {
        rpc!(
            self, Request::ListSessions, ResponseData::Sessions { sessions } => sessions,
            t("Missing session list", "未收到会话列表")
        )
    }

    pub async fn kick_sessions(
        &self,
        session_id: Option<&str>,
        username: Option<&str>,
        target: Option<&str>,
    ) -> Result<Vec<String>, ClientError> {
        let request = Request::KickSessions {
            session_id: session_id.map(str::to_owned),
            username: username.map(str::to_owned),
            target: target.map(str::to_owned),
        };
        rpc!(
            self,
            request,
            ResponseData::Kicked { count, session_ids } if count == session_ids.len() => session_ids,
            t("Incomplete list of disconnected sessions", "未收到完整的断开会话列表"),
        )
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::Arc;

    use tokio::{io::AsyncWriteExt, net::UnixListener};
    use tokio_util::sync::CancellationToken;
    use uuid::Uuid;

    use super::*;
    use crate::config::{load_config, sample_config_yaml};
    use crate::control::ControlServer;
    use crate::keys::GatewayKeys;
    use crate::protocol::MAX_FRAME_BYTES;
    use crate::state::GatewayState;

    struct SocketDir(PathBuf);

    impl SocketDir {
        fn new() -> Self {
            let root = Path::new(env!("CARGO_MANIFEST_DIR")).join(".cache/agent-work");
            fs::create_dir_all(&root).unwrap();
            let dir = root.join(format!("c-{:016x}", Uuid::new_v4().as_u64_pair().0));
            fs::create_dir(&dir).unwrap();
            Self(dir)
        }

        fn client(&self) -> GatewayClient {
            GatewayClient::new(self.0.join("sock"))
        }
    }

    impl Drop for SocketDir {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    async fn accept(listener: &UnixListener, expected: Request) -> UnixStream {
        let (stream, _) = listener.accept().await.unwrap();
        let mut reader = BufReader::new(stream);
        assert_eq!(read_frame(&mut reader).await.unwrap(), Some(expected));
        reader.into_inner()
    }

    #[tokio::test]
    async fn control_server_preserves_data_and_remote_errors_across_connections() {
        let dir = SocketDir::new();
        let client = dir.client();
        let path = dir.0.join("gateway.yaml");
        fs::write(
            &path,
            sample_config_yaml("127.0.0.1:2222", client.socket_path()),
        )
        .unwrap();
        let config = load_config(&path).unwrap();
        let keys = GatewayKeys::load_or_create(&config.host_key, &config.client_key)
            .await
            .unwrap();
        let state = GatewayState::new(path, config, Arc::new(keys));
        let server = ControlServer::bind(client.socket_path().into(), 0o600, state)
            .await
            .unwrap();
        let stop = CancellationToken::new();
        let task = tokio::spawn(server.serve(stop.clone().cancelled_owned()));
        assert_eq!(client.status().await.unwrap().user_count, 0);
        let public_key = client.gateway_key().await.unwrap().public_key;
        let key = client
            .add_key("dev", t("Local", "本机"), &public_key, Some("local"))
            .await
            .unwrap();
        assert_eq!(client.list_users().await.unwrap()[0].key_count, 1);
        assert_eq!(
            client.list_keys(Some("dev")).await.unwrap(),
            std::slice::from_ref(&key)
        );
        let target = client
            .add_target("local", "localhost", 22, "root", &public_key)
            .await
            .unwrap();
        assert_eq!(client.reload().await.unwrap().target_count, 1);
        assert_eq!(
            client.list_targets().await.unwrap(),
            std::slice::from_ref(&target)
        );
        let targets = ["local".to_owned()];
        let granted = client
            .grant_access("dev", &targets, Some("ops"), None)
            .await
            .unwrap();
        assert_eq!(granted[0].remote_username.as_deref(), Some("ops"));
        assert_eq!(client.list_access(Some("dev")).await.unwrap(), granted);
        assert!(client.list_access(Some("bob")).await.unwrap().is_empty());
        assert!(
            client
                .verify("dev", &public_key, Some("local"))
                .await
                .unwrap()
                .authorized
        );
        assert!(client.list_sessions().await.unwrap().is_empty());
        assert!(
            client
                .kick_sessions(None, Some("dev"), None)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            client.remove_key("dev", &key.fingerprint).await.unwrap(),
            key
        );
        assert!(
            !client
                .verify("dev", &public_key, None)
                .await
                .unwrap()
                .authorized
        );
        assert_eq!(client.remove_target("local").await.unwrap(), target);
        assert_eq!(client.list_access(None).await.unwrap(), granted);
        assert_eq!(
            client.revoke_access("dev", &targets).await.unwrap(),
            granted
        );
        assert!(client.list_users().await.unwrap().is_empty());
        assert!(matches!(
            client.test_target("local").await,
            Err(ClientError::Remote { code: ErrorCode::NotFound, message }) if message.contains("local")
        ));
        stop.cancel();
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn wrong_type_missing_frame_and_oversized_response_are_protocol_errors() {
        let dir = SocketDir::new();
        let client = dir.client();
        let listener = UnixListener::bind(client.socket_path()).unwrap();
        let peer = async {
            let mut stream = accept(&listener, Request::Status).await;
            let data = ResponseData::Users { users: vec![] };
            write_frame(&mut stream, &Response::Ok { data })
                .await
                .unwrap();
            drop(accept(&listener, Request::Status).await);
            let mut stream = accept(&listener, Request::Status).await;
            stream
                .write_all(&vec![b' '; MAX_FRAME_BYTES + 1])
                .await
                .unwrap();
        };
        let calls = async {
            for _ in 0..3 {
                assert!(matches!(
                    client.status().await,
                    Err(ClientError::Protocol(_))
                ));
            }
        };
        tokio::join!(peer, calls);
    }

    #[tokio::test]
    async fn request_size_and_time_are_bounded() {
        let dir = SocketDir::new();
        let client = dir.client();
        let _listener = UnixListener::bind(client.socket_path()).unwrap();
        assert!(matches!(
            client.remove_target(&"a".repeat(MAX_FRAME_BYTES)).await,
            Err(ClientError::Protocol(_))
        ));
        assert_eq!(client.timeout, Duration::from_secs(10));
        let client = client.with_timeout(Duration::from_millis(30));
        assert!(matches!(
            client.status().await,
            Err(ClientError::Unavailable { message, .. }) if message.contains(t("timed out", "超过"))
        ));
    }

    #[tokio::test]
    async fn missing_socket_suggests_recovery() {
        let dir = SocketDir::new();
        let client = dir.client();
        let Err(ClientError::Unavailable { socket, message }) = client.status().await else {
            panic!(
                "{}",
                t(
                    "Expected Unavailable for a missing socket",
                    "套接字不可用时应返回 Unavailable",
                )
            );
        };
        assert_eq!(socket, client.socket_path());
        for hint in [
            "letmeaccessd",
            t("socket permissions", "套接字权限"),
            "--socket",
            "LETMEACCESS_SOCK",
        ] {
            assert!(message.contains(hint));
        }
    }

    #[tokio::test]
    async fn refused_connection_reports_socket_path() {
        let dir = SocketDir::new();
        let client = dir.client();
        drop(UnixListener::bind(client.socket_path()).unwrap());
        assert!(matches!(
            client.status().await,
            Err(ClientError::Unavailable { socket, .. }) if socket == client.socket_path()
        ));
    }
}
