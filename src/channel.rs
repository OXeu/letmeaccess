use anyhow::{Result, anyhow, bail};
use bytes::Bytes;
use russh::{Channel, ChannelMsg, ChannelReadHalf, ChannelWriteHalf, client, server};
use tokio_util::sync::CancellationToken;

use crate::i18n::t;

pub async fn relay(
    incoming: Channel<server::Msg>,
    guest: Channel<client::Msg>,
    client: server::Handle,
    banner: Option<Bytes>,
    access: CancellationToken,
) {
    let (requests, incoming) = incoming.split();
    let (responses, guest) = guest.split();
    let channel = incoming.id();
    // 两个方向独立等待窗口可写，撤销权限时同时中止读写。
    let result = tokio::select! {
        biased;
        _ = access.cancelled() => Ok(()),
        result = async {
            let responses = send_responses(responses, &incoming, &client);
            tokio::pin!(responses);
            tokio::select! {
                result = &mut responses => result,
                result = send_requests(requests, &guest, &incoming, &client, banner) => {
                    result?;
                    responses.await
                }
            }
        } => result,
    };
    if let Err(error) = result {
        tracing::warn!(event = "ssh_channel_failed", ?channel, %error);
    }
    let (upstream, downstream) = tokio::join!(guest.close(), incoming.close());
    if upstream.is_err() || downstream.is_err() {
        tracing::debug!(
            event = "ssh_channel_disconnected",
            ?channel,
            upstream_closed = upstream.is_err(),
            downstream_closed = downstream.is_err()
        );
    }
}

async fn send_requests(
    mut requests: ChannelReadHalf,
    guest: &ChannelWriteHalf<client::Msg>,
    incoming: &ChannelWriteHalf<server::Msg>,
    client: &server::Handle,
    mut banner: Option<Bytes>,
) -> Result<()> {
    let direct = banner.is_none();
    let mut sent_eof = false;
    while let Some(message) = requests.wait().await {
        match message {
            ChannelMsg::Data { data } => guest.data_bytes(data).await?,
            ChannelMsg::ExtendedData { data, ext } => guest.extended_data_bytes(ext, data).await?,
            ChannelMsg::Eof => {
                guest.eof().await?;
                sent_eof = true;
            }
            ChannelMsg::Close => break,
            ChannelMsg::WindowAdjusted { .. } | ChannelMsg::Open { .. } => {}
            ChannelMsg::RequestX11 { .. } => {
                client.channel_failure(incoming.id()).await.map_err(|_| {
                    anyhow!(t(
                        "Cannot send the X11 rejection to the SSH client",
                        "无法向 SSH 客户端发送 X11 拒绝响应"
                    ))
                })?
            }
            // russh 已通过服务端的 agent_request 返回拒绝响应。
            ChannelMsg::AgentForward { .. } => {}
            _ if direct => bail!(t(
                "Port forwarding channels do not accept SSH session requests",
                "端口转发通道不接受 SSH 会话请求"
            )),
            ChannelMsg::RequestPty {
                want_reply,
                term,
                col_width,
                row_height,
                pix_width,
                pix_height,
                terminal_modes,
            } => {
                guest
                    .request_pty(
                        want_reply,
                        &term,
                        col_width,
                        row_height,
                        pix_width,
                        pix_height,
                        &terminal_modes,
                    )
                    .await?
            }
            ChannelMsg::RequestShell { want_reply } => {
                guest.request_shell(want_reply).await?;
                if let Some(text) = banner.take() {
                    incoming.data_bytes(text).await?;
                }
            }
            ChannelMsg::Exec {
                want_reply,
                command,
            } => guest.exec(want_reply, command).await?,
            ChannelMsg::RequestSubsystem { want_reply, name } => {
                guest.request_subsystem(want_reply, name).await?
            }
            ChannelMsg::WindowChange {
                col_width,
                row_height,
                pix_width,
                pix_height,
            } => {
                guest
                    .window_change(col_width, row_height, pix_width, pix_height)
                    .await?
            }
            ChannelMsg::SetEnv {
                want_reply,
                variable_name,
                variable_value,
            } => {
                guest
                    .set_env(want_reply, variable_name, variable_value)
                    .await?
            }
            ChannelMsg::Signal { signal } => guest.signal(signal).await?,
            _ => bail!(t(
                "The client sent an unsupported SSH message",
                "客户端发送了不支持的 SSH 消息"
            )),
        }
    }
    // EOF 只关闭向目标写入的方向，提前发送 CLOSE 会丢弃尚未收到的响应。
    if !sent_eof {
        guest.eof().await?;
    }
    Ok(())
}

async fn send_responses(
    mut responses: ChannelReadHalf,
    incoming: &ChannelWriteHalf<server::Msg>,
    client: &server::Handle,
) -> Result<()> {
    let id = incoming.id();
    while let Some(message) = responses.wait().await {
        match message {
            ChannelMsg::Data { data } => incoming.data_bytes(data).await?,
            ChannelMsg::ExtendedData { data, ext } => {
                incoming.extended_data_bytes(ext, data).await?
            }
            ChannelMsg::Eof => incoming.eof().await?,
            ChannelMsg::Close => break,
            ChannelMsg::ExitStatus { exit_status } => client
                .exit_status_request(id, exit_status)
                .await
                .map_err(|_| {
                    anyhow!(t(
                        "Cannot send the exit status to the SSH client",
                        "无法向 SSH 客户端发送退出状态"
                    ))
                })?,
            ChannelMsg::ExitSignal {
                signal_name,
                core_dumped,
                error_message,
                lang_tag,
            } => client
                .exit_signal_request(id, signal_name, core_dumped, error_message, lang_tag)
                .await
                .map_err(|_| {
                    anyhow!(t(
                        "Cannot send the exit signal to the SSH client",
                        "无法向 SSH 客户端发送退出信号"
                    ))
                })?,
            ChannelMsg::Success => client.channel_success(id).await.map_err(|_| {
                anyhow!(t(
                    "Cannot send a success response to the SSH client",
                    "无法向 SSH 客户端发送成功响应"
                ))
            })?,
            ChannelMsg::Failure => client.channel_failure(id).await.map_err(|_| {
                anyhow!(t(
                    "Cannot send a failure response to the SSH client",
                    "无法向 SSH 客户端发送失败响应"
                ))
            })?,
            ChannelMsg::XonXoff { client_can_do } => client
                .xon_xoff_request(id, client_can_do)
                .await
                .map_err(|_| {
                    anyhow!(t(
                        "Cannot send a flow control request to the SSH client",
                        "无法向 SSH 客户端发送流量控制请求"
                    ))
                })?,
            ChannelMsg::WindowAdjusted { .. } | ChannelMsg::Open { .. } => {}
            _ => bail!(t(
                "The target host sent an unsupported SSH message",
                "目标主机发送了不支持的 SSH 消息"
            )),
        }
    }
    Ok(())
}
