use std::fs::{self, Metadata, Permissions};
use std::io::{self, ErrorKind};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use tokio::{
    io::{AsyncBufRead, AsyncWrite, BufReader},
    net::{UnixListener, UnixStream},
    sync::Semaphore,
    task::JoinSet,
    time::timeout,
};

use crate::{
    i18n::t,
    protocol::{ErrorCode, Request, Response, ResponseData, read_frame, write_frame},
    state::{GatewayState, StateError},
    tr_fmt,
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
        tr_fmt!(
            "Another file now occupies the control socket path {}. Check the path",
            "控制套接字路径 {} 已被其他文件占用，请检查路径",
            path.display()
        )
    );
    fs::remove_file(path)?;
    Ok(())
}

async fn prepare_socket(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    match UnixStream::connect(path).await {
        Ok(_) => bail!(t(
            "Another service is using this control socket. Stop it or specify a different path",
            "已有服务使用此控制套接字，请停止原服务或指定其他路径",
        )),
        Err(_) if !meta.file_type().is_socket() => {
            bail!(t(
                "A file or directory already exists here. Specify a different control socket path",
                "此路径已被文件或目录占用，请指定其他控制套接字路径",
            ))
        }
        Err(e) if e.kind() == ErrorKind::ConnectionRefused => unlink_socket(path, &meta),
        Err(e) => Err(e.into()),
    }
}

impl ControlServer {
    pub async fn bind(socket_path: PathBuf, socket_mode: u32, state: GatewayState) -> Result<Self> {
        let context = || {
            tr_fmt!(
                "Cannot bind control socket {}. Check the path and permissions",
                "无法绑定控制套接字 {}，请检查路径和权限",
                socket_path.display()
            )
        };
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
        let slots = Arc::new(Semaphore::new(MAX_CLIENTS));
        tokio::pin!(shutdown);
        let result = loop {
            let permit = tokio::select! {
                biased;
                _ = &mut shutdown => break Ok(()),
                permit = slots.clone().acquire_owned() => permit.unwrap_or_else(|_| {
                    panic!(
                        "{}",
                        t(
                            "The control connection semaphore should never close",
                            "控制连接信号量不会关闭",
                        )
                    )
                }),
            };
            tokio::select! {
                biased;
                _ = &mut shutdown => break Ok(()),
                Some(result) = clients.join_next() => {
                    if result.is_err() {
                        tracing::error!(event = "control_request", status = "internal");
                    }
                }
                accepted = self.listener.accept() => match accepted {
                    Ok((mut stream, _)) => {
                        let state = self.state.clone();
                        clients.spawn(async move {
                            let _permit = permit;
                            let (read, write) = stream.split();
                            handle(BufReader::new(read), write, &state).await;
                        });
                    }
                    Err(e) => break Err(e).with_context(|| tr_fmt!(
                        "Cannot accept connections on control socket {}. Check system resources",
                        "控制套接字 {} 无法接收连接，请检查系统资源",
                        self.socket_path.display()
                    )),
                }
            }
        };
        clients.shutdown().await;
        unlink_socket(&self.socket_path, &self.identity).with_context(|| {
            tr_fmt!(
                "Cannot remove control socket {}. Check directory permissions",
                "无法删除控制套接字 {}，请检查目录权限",
                self.socket_path.display()
            )
        })?;
        result
    }
}

async fn handle(
    mut reader: impl AsyncBufRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    state: &GatewayState,
) {
    let start = Instant::now();
    let frame = timeout(FRAME_TIMEOUT, read_frame::<Request>(&mut reader)).await;
    let request = match frame {
        Ok(Ok(Some(request))) => Ok(request),
        Ok(Ok(None)) => return,
        Ok(Err(error)) => Err(error.to_string()),
        Err(_) => Err(t(
            "Reading the control request timed out after 10 seconds. Resend the complete JSON message",
            "读取控制请求超过 10 秒，请重新发送完整的 JSON 消息",
        ).to_owned()),
    };
    let (op, username, target, response) = match request {
        Ok(ref request) => {
            let (op, username, target) = fields(request);
            let response = match dispatch(state, request).await {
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
    let status = match timeout(FRAME_TIMEOUT, respond(&mut writer, &response)).await {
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
}

async fn respond(
    stream: &mut (impl AsyncWrite + Unpin),
    response: &Response,
) -> io::Result<&'static str> {
    match write_frame(stream, response).await {
        Err(e) if e.kind() == ErrorKind::InvalidData => {
            write_frame(
                stream,
                &Response::Err {
                    code: ErrorCode::Internal,
                    message: tr_fmt!(
                        "Control response too large. Narrow your query. {e}",
                        "控制响应过大，请缩小查询范围。{e}"
                    ),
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

fn single_target(targets: &[String]) -> Option<&str> {
    match targets {
        [target] => Some(target),
        _ => None,
    }
}

fn fields(request: &Request) -> (&'static str, Option<&str>, Option<&str>) {
    match request {
        Request::Status => ("status", None, None),
        Request::GatewayKey => ("gateway_key", None, None),
        Request::Reload => ("reload", None, None),
        Request::ListUsers => ("list_users", None, None),
        Request::ListKeys { username } => ("list_keys", username.as_deref(), None),
        Request::AddKey { username, .. } => ("add_key", Some(username), None),
        Request::RemoveKey { username, .. } => ("remove_key", Some(username), None),
        Request::ListAccess { username } => ("list_access", username.as_deref(), None),
        Request::GrantAccess {
            username, targets, ..
        } => ("grant_access", Some(username), single_target(targets)),
        Request::RevokeAccess { username, targets } => {
            ("revoke_access", Some(username), single_target(targets))
        }
        Request::ListTargets => ("list_targets", None, None),
        Request::AddTarget { slug, .. } => ("add_target", None, Some(slug)),
        Request::RemoveTarget { slug } => ("remove_target", None, Some(slug)),
        Request::TestTarget { slug } => ("test_target", None, Some(slug)),
        Request::Verify {
            username, target, ..
        } => ("verify", Some(username), target.as_deref()),
        Request::ListSessions => ("list_sessions", None, None),
        Request::KickSessions {
            username, target, ..
        } => ("kick_sessions", username.as_deref(), target.as_deref()),
    }
}

async fn dispatch(state: &GatewayState, request: &Request) -> Result<ResponseData, StateError> {
    Ok(match request {
        Request::Status => ResponseData::Status(state.status()),
        Request::GatewayKey => ResponseData::GatewayKey(state.gateway_key()),
        Request::Reload => ResponseData::Status(state.reload().await?),
        Request::ListUsers => ResponseData::Users {
            users: state.list_users(),
        },
        Request::ListKeys { username } => ResponseData::Keys {
            keys: state.list_keys(username.as_deref()),
        },
        Request::AddKey {
            username,
            label,
            public_key,
            id,
        } => ResponseData::Key {
            key: state
                .add_key(username, label, public_key, id.as_deref())
                .await?,
        },
        Request::RemoveKey { username, key } => ResponseData::Key {
            key: state.remove_key(username, key).await?,
        },
        Request::ListAccess { username } => ResponseData::Access {
            grants: state.list_access(username.as_deref()),
        },
        Request::GrantAccess {
            username,
            targets,
            remote_username,
            expires_at,
        } => ResponseData::Access {
            grants: state
                .grant_access(username, targets, remote_username.as_deref(), *expires_at)
                .await?,
        },
        Request::RevokeAccess { username, targets } => ResponseData::Access {
            grants: state.revoke_access(username, targets).await?,
        },
        Request::ListTargets => ResponseData::Targets {
            targets: state.list_targets(),
        },
        Request::AddTarget {
            slug,
            host,
            port,
            username,
            host_key,
        } => ResponseData::Target {
            target: state
                .add_target(slug, host, *port, username, host_key)
                .await?,
        },
        Request::RemoveTarget { slug } => ResponseData::Target {
            target: state.remove_target(slug).await?,
        },
        Request::TestTarget { slug } => ResponseData::TargetTest(state.test_target(slug).await?),
        Request::Verify {
            username,
            public_key,
            target,
        } => ResponseData::Verify(state.verify(username, public_key, target.as_deref())?),
        Request::ListSessions => ResponseData::Sessions {
            sessions: state.list_sessions(),
        },
        Request::KickSessions {
            session_id,
            username,
            target,
        } => {
            let session_ids = state.kick_sessions(
                session_id.as_deref(),
                username.as_deref(),
                target.as_deref(),
            );
            ResponseData::Kicked {
                count: session_ids.len(),
                session_ids,
            }
        }
    })
}
