use std::fs::{self, Metadata, Permissions};
use std::io::{self, ErrorKind};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use tokio::{
    io::{AsyncBufRead, AsyncWrite, BufReader},
    net::{UnixListener, UnixStream},
    task::JoinSet,
    time::timeout,
};

use crate::{
    protocol::{ErrorCode, Frame, Request, Response, ResponseData},
    state::{GatewayState, StateError},
    validation::{validate_ssh_username, validate_target_pattern},
};

const FRAME_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CLIENTS: usize = 64;

#[cfg(test)]
mod tests;

pub struct ControlServer {
    socket_path: PathBuf,
    listener: UnixListener,
    identity: Metadata,
    state: GatewayState,
}

fn unlink_socket(path: &Path, expected: &Metadata) -> Result<()> {
    let current = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    ensure!(
        current.file_type().is_socket()
            && current.dev() == expected.dev()
            && current.ino() == expected.ino(),
        msg::occupied(path.display())
    );
    fs::remove_file(path)?;
    Ok(())
}

async fn prepare_socket(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        crate::config::private_dir(parent)?;
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    match UnixStream::connect(path).await {
        Ok(_) => bail!(msg::in_use()),
        Err(_) if !meta.file_type().is_socket() => {
            bail!(msg::path_exists())
        }
        Err(e) if e.kind() == ErrorKind::ConnectionRefused => unlink_socket(path, &meta),
        Err(e) => Err(e.into()),
    }
}

impl ControlServer {
    pub async fn bind(socket_path: PathBuf, socket_mode: u32, state: GatewayState) -> Result<Self> {
        let context = || msg::bind_socket(socket_path.display());
        prepare_socket(&socket_path).await.with_context(context)?;
        let listener = UnixListener::bind(&socket_path).with_context(context)?;
        let identity = fs::symlink_metadata(&socket_path).with_context(context)?;
        if let Err(error) = fs::set_permissions(&socket_path, Permissions::from_mode(socket_mode)) {
            unlink_socket(&socket_path, &identity).with_context(context)?;
            return Err(error).with_context(context);
        }
        state.set_socket(socket_path.clone(), socket_mode);
        Ok(Self {
            socket_path,
            listener,
            identity,
            state,
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub async fn serve(self, shutdown: impl Future<Output = ()>) -> Result<()> {
        let mut clients = JoinSet::new();

        tokio::pin!(shutdown);
        let result = loop {
            tokio::select! {
                biased;
                _ = &mut shutdown => break Ok(()),
                Some(result) = clients.join_next() => {
                    if result.is_err() {
                        tracing::error!(event = "control_request", status = "internal");
                    }
                }
                accepted = self.listener.accept(), if clients.len() < MAX_CLIENTS => match accepted {
                    Ok((mut stream, _)) => {
                        let state = self.state.clone();
                        clients.spawn(async move {
                            let (read, write) = stream.split();
                            handle(BufReader::new(read), write, &state).await;
                        });
                    }
                    Err(e) => break Err(e).with_context(|| msg::accept_socket(self.socket_path.display())),
                }
            }
        };
        clients.shutdown().await;
        unlink_socket(&self.socket_path, &self.identity)
            .with_context(|| msg::remove_socket(self.socket_path.display()))?;
        result
    }
}

async fn handle(
    mut reader: impl AsyncBufRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    state: &GatewayState,
) {
    let mut buffer = Frame::default();
    let mut idle = false;
    loop {
        let start = Instant::now();
        let frame = timeout(FRAME_TIMEOUT, buffer.read::<Request>(&mut reader)).await;
        let request = match frame {
            Ok(Ok(Some(request))) => Ok(request),
            Ok(Ok(None)) => return,
            Ok(Err(error)) => Err(error.to_string()),
            Err(_) if idle && buffer.is_empty() => return,
            Err(_) => Err(msg::timeout().to_owned()),
        };
        idle = true;
        let failed = request.is_err();
        let (op, username, target, response) = match request {
            Ok(ref request) => {
                let (op, username, target) = fields(request);
                let response = match request.dispatch(state).await {
                    Ok(data) => Response::Ok { data },
                    Err(StateError { code, message }) => Response::Err { code, message },
                };
                (op, username, target, response)
            }
            Err(message) => (
                "unknown",
                None,
                None,
                Response::Err {
                    code: ErrorCode::InvalidInput,
                    message,
                },
            ),
        };
        let status =
            match timeout(FRAME_TIMEOUT, respond(&mut writer, &response, &mut buffer)).await {
                Ok(Ok(status)) => status,
                _ => "write_failed",
            };
        tracing::info!(
            event = "control_request",
            op,
            username = username.filter(|name| validate_ssh_username(name).is_ok()),
            target = target.filter(|slug| validate_target_pattern(slug).is_ok()),
            status,
            duration_ms = start.elapsed().as_millis() as u64
        );
        if failed || status == "write_failed" {
            return;
        }
    }
}

async fn respond(
    stream: &mut (impl AsyncWrite + Unpin),
    response: &Response,
    buffer: &mut Frame,
) -> io::Result<&'static str> {
    match buffer.write(stream, response).await {
        Err(e) if e.kind() == ErrorKind::InvalidData => {
            buffer
                .write(
                    stream,
                    &Response::Err {
                        code: ErrorCode::Internal,
                        message: msg::too_large(&e),
                    },
                )
                .await?;
            Ok("response_too_large")
        }
        Err(e) => Err(e),
        Ok(()) => Ok(match response {
            Response::Ok {
                data: ResponseData::Verify(result),
            } if !result.authorized => "denied",
            Response::Ok {
                data: ResponseData::TargetTest(result),
            } if !result.reachable => "unreachable",
            Response::Ok { .. } => "ok",
            Response::Err { .. } => "error",
        }),
    }
}

fn fields(request: &Request) -> (&'static str, Option<&str>, Option<&str>) {
    use Request::*;
    let (user, target): (Option<&str>, Option<&str>) = match request {
        ListAccess { username } | ListKeys { username } => (username.as_deref(), None),
        AddKey { username, .. } | RemoveKey { username, .. } => (Some(username), None),
        GrantAccess {
            username, targets, ..
        }
        | RevokeAccess { username, targets } => (
            Some(username),
            match targets.as_slice() {
                [slug] => Some(slug),
                _ => None,
            },
        ),
        AddTarget { slug, .. } | RemoveTarget { slug } | TestTarget { slug } => (None, Some(slug)),
        Verify {
            username, target, ..
        } => (Some(username), target.as_deref()),
        KickSessions {
            username, target, ..
        } => (username.as_deref(), target.as_deref()),
        _ => (None, None),
    };
    (request.op(), user, target)
}

messages! {
    occupied(path) => "Another file now occupies the control socket path {path}. Check the path", "控制套接字路径 {path} 已被其他文件占用，请检查路径";
    in_use => "Another service is using this control socket. Stop it or specify a different path", "已有服务使用此控制套接字，请停止原服务或指定其他路径";
    path_exists => "A file or directory already exists here. Specify a different control socket path", "此路径已被文件或目录占用，请指定其他控制套接字路径";
    bind_socket(path) => "Cannot bind control socket {path}. Check the path and permissions", "无法绑定控制套接字 {path}，请检查路径和权限";
    accept_socket(path) => "Cannot accept connections on control socket {path}. Check system resources", "控制套接字 {path} 无法接收连接，请检查系统资源";
    remove_socket(path) => "Cannot remove control socket {path}. Check directory permissions", "无法删除控制套接字 {path}，请检查目录权限";
    timeout => "Reading the control request timed out after 10 seconds. Resend the complete JSON message", "读取控制请求超过 10 秒，请重新发送完整的 JSON 消息";
    too_large(e) => "Control response too large. Narrow your query. {e}", "控制响应过大，请缩小查询范围。{e}";
}
