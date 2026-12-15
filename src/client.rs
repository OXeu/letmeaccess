use std::fmt;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::{io::BufReader, net::UnixStream, time::timeout};

use crate::protocol::{ErrorCode, Frame, Request, Response, ResponseData};

#[derive(Debug)]
pub enum ClientError {
    Unavailable { socket: PathBuf, message: String },
    Protocol(String),
    Remote { code: ErrorCode, message: String },
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable { socket, message } => {
                f.write_str(&msg::socket_error(message, socket.display()))
            }
            Self::Protocol(message) => f.write_str(&msg::protocol_error(message)),
            Self::Remote { message, .. } => f.write_str(message),
        }
    }
}

impl std::error::Error for ClientError {}

#[derive(Clone)]
pub struct GatewayClient {
    socket_path: PathBuf,
    timeout: Duration,
    cached: Arc<Mutex<Option<Connection>>>,
}

struct Connection {
    stream: BufReader<UnixStream>,
    frame: Frame,
    idle: Instant,
}

impl Connection {
    fn reusable(&self) -> bool {
        // A one-shot peer may already have closed. Never replay a request
        // after sending it, even when reading its response fails.
        self.idle.elapsed() < Duration::from_secs(9)
            && self.stream.buffer().is_empty()
            && self
                .stream
                .get_ref()
                .try_read(&mut [0])
                .is_err_and(|e| e.kind() == ErrorKind::WouldBlock)
    }
}

impl GatewayClient {
    pub fn new(socket_path: PathBuf) -> Self {
        Self {
            socket_path,
            timeout: Duration::from_secs(10),
            cached: Default::default(),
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
        let mut message = msg::unavailable(&cause);
        let socket = match std::path::absolute(&self.socket_path) {
            Ok(path) => path,
            Err(error) => {
                message.push_str(&msg::absolute_path(&error));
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
        ClientError::Protocol(msg::invalid_message(&detail, self.socket_path.display()))
    }

    pub(crate) async fn request<T: TryFrom<ResponseData>>(
        &self,
        request: Request,
        missing: &str,
    ) -> Result<T, ClientError> {
        let exchange = async {
            // Take ownership for the exchange. Cancellation or a bad frame discards
            // the socket, and concurrent calls never share an in-flight response.
            let cached = self.cached.lock().unwrap().take();
            let mut conn = match cached {
                Some(c) if c.reusable() => c,
                _ => Connection {
                    stream: BufReader::new(
                        UnixStream::connect(&self.socket_path)
                            .await
                            .map_err(|e| self.unavailable(e))?,
                    ),
                    frame: Frame::default(),
                    idle: Instant::now(),
                },
            };
            conn.frame
                .write(conn.stream.get_mut(), &request)
                .await
                .map_err(|e| self.frame_error(e))?;
            let response = conn
                .frame
                .read(&mut conn.stream)
                .await
                .map_err(|e| self.frame_error(e))?;
            let result = match response {
                Some(Response::Ok { data }) => {
                    Ok(T::try_from(data).map_err(|_| self.protocol_error(missing))?)
                }
                Some(Response::Err { code, message }) => Err(ClientError::Remote { code, message }),
                None => {
                    return Err(self.protocol_error(msg::closed()));
                }
            };
            conn.idle = Instant::now();
            *self.cached.lock().unwrap() = Some(conn);
            result
        };
        timeout(self.timeout, exchange)
            .await
            .map_err(|_| self.unavailable(msg::timeout(self.timeout.as_secs_f64())))?
    }
}

messages! {
    socket_error(message, path) => "Cannot access control socket {path}. {message}", "无法访问控制套接字 {path}。{message}";
    protocol_error(message) => "{message}. Check that the client and gateway versions match", "{message}。请检查客户端和网关版本是否一致";
    unavailable(cause) => "{cause}. Make sure letmeaccessd is running, check socket permissions, and specify the correct path with --socket or LETMEACCESS_SOCK", "{cause}。请确认 letmeaccessd 正在运行，检查套接字权限，并用 --socket 或 LETMEACCESS_SOCK 指定正确的路径";
    absolute_path(error) => ". Cannot resolve the absolute path. {error}", "。无法解析绝对路径。{error}";
    invalid_message(detail, path) => "Invalid message on control socket {path}. {detail}", "控制套接字 {path} 的消息有误。{detail}";
    closed => "The gateway closed the connection without a response", "网关关闭了连接，未返回响应";
    timeout(seconds) => "Request timed out after {seconds} seconds. The outcome is unknown", "请求超过 {seconds} 秒，操作结果未知";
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
    use crate::i18n::t;
    use crate::keys::GatewayKeys;
    use crate::protocol::{MAX_FRAME_BYTES, read_frame, write_frame};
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
    async fn sequential_requests_reuse_the_socket_after_remote_errors() {
        let dir = SocketDir::new();
        let client = dir.client().with_timeout(Duration::from_secs(1));
        let listener = UnixListener::bind(client.socket_path()).unwrap();
        let peer = async {
            let mut stream = accept(&listener, Request::ListUsers).await;
            write_frame(
                &mut stream,
                &Response::Err {
                    code: ErrorCode::Internal,
                    message: "test".into(),
                },
            )
            .await
            .unwrap();
            let mut reader = BufReader::new(stream);
            assert_eq!(
                read_frame(&mut reader).await.unwrap(),
                Some(Request::ListUsers)
            );
            write_frame(
                reader.get_mut(),
                &Response::Ok {
                    data: ResponseData::Users { users: vec![] },
                },
            )
            .await
            .unwrap();
        };
        let calls = async {
            assert!(matches!(
                client.list_users().await,
                Err(ClientError::Remote { .. })
            ));
            assert!(client.list_users().await.unwrap().is_empty());
        };
        tokio::join!(peer, calls);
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
