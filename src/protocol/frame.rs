use std::io::{self, ErrorKind};

use serde::{Serialize, de::DeserializeOwned};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::MAX_FRAME_BYTES;
use crate::{i18n::t, tr_fmt};

fn oversized_frame() -> io::Error {
    io::Error::new(
        ErrorKind::InvalidData,
        tr_fmt!(
            "Control message exceeds {MAX_FRAME_BYTES} bytes. Shorten the message",
            "控制消息超过 {MAX_FRAME_BYTES} 字节，请缩短消息"
        ),
    )
}

/// 在帧边界遇到连接关闭时返回 None。帧不完整、超长或格式无效时，调用方应关闭连接。
pub async fn read_frame<T: DeserializeOwned>(
    reader: &mut (impl AsyncBufRead + Unpin),
) -> io::Result<Option<T>> {
    let mut line = Vec::with_capacity(512);
    let mut limited = reader.take((MAX_FRAME_BYTES + 1) as u64);
    if limited.read_until(b'\n', &mut line).await? == 0 {
        return Ok(None);
    }
    if !line.ends_with(b"\n") {
        if line.len() > MAX_FRAME_BYTES {
            return Err(oversized_frame());
        }
        return Err(io::Error::new(
            ErrorKind::UnexpectedEof,
            t(
                "Control message is missing its final newline. Check the sender",
                "控制消息缺少结尾换行符，请检查发送端",
            ),
        ));
    }
    line.pop();
    serde_json::from_slice(&line).map(Some).map_err(|err| {
        io::Error::new(
            ErrorKind::InvalidData,
            tr_fmt!(
                "Invalid control message. Check the JSON fields and types. {err}",
                "控制消息格式无效，请检查 JSON 字段和类型。{err}"
            ),
        )
    })
}

pub async fn write_frame(
    writer: &mut (impl AsyncWrite + Unpin),
    value: &impl Serialize,
) -> io::Result<()> {
    let mut line = serde_json::to_vec(value)?;
    if line.len() > MAX_FRAME_BYTES {
        return Err(oversized_frame());
    }
    line.push(b'\n');
    writer.write_all(&line).await?;
    writer.flush().await
}
