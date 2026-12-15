use std::io::{self, ErrorKind};

use serde::{Serialize, de::DeserializeOwned};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::MAX_FRAME_BYTES;

fn oversized_frame() -> io::Error {
    io::Error::new(ErrorKind::InvalidData, msg::oversized(MAX_FRAME_BYTES))
}

/// 在帧边界遇到连接关闭时返回 None。帧不完整、超长或格式无效时，调用方应关闭连接。
pub async fn read_frame<T: DeserializeOwned>(
    reader: &mut (impl AsyncBufRead + Unpin),
) -> io::Result<Option<T>> {
    Frame::default().read(reader).await
}

pub async fn write_frame(
    writer: &mut (impl AsyncWrite + Unpin),
    value: &impl Serialize,
) -> io::Result<()> {
    Frame::default().write(writer, value).await
}

#[derive(Default)]
pub(crate) struct Frame(Vec<u8>);

impl Frame {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub async fn read<T: DeserializeOwned>(
        &mut self,
        reader: &mut (impl AsyncBufRead + Unpin),
    ) -> io::Result<Option<T>> {
        let line = &mut self.0;
        line.clear();
        let mut limited = reader.take((MAX_FRAME_BYTES + 1) as u64);
        if limited.read_until(b'\n', line).await? == 0 {
            return Ok(None);
        }
        if !line.ends_with(b"\n") {
            if line.len() > MAX_FRAME_BYTES {
                return Err(oversized_frame());
            }
            return Err(io::Error::new(ErrorKind::UnexpectedEof, msg::newline()));
        }
        line.pop();
        serde_json::from_slice(line)
            .map(Some)
            .map_err(|err| io::Error::new(ErrorKind::InvalidData, msg::invalid(&err)))
    }

    pub async fn write(
        &mut self,
        writer: &mut (impl AsyncWrite + Unpin),
        value: &impl Serialize,
    ) -> io::Result<()> {
        let line = &mut self.0;
        line.clear();
        serde_json::to_writer(&mut *line, value)?;
        if line.len() > MAX_FRAME_BYTES {
            return Err(oversized_frame());
        }
        line.push(b'\n');
        writer.write_all(line).await?;
        writer.flush().await
    }
}

messages! {
    oversized(max_frame_bytes) => "Control message exceeds {max_frame_bytes} bytes. Shorten the message", "控制消息超过 {max_frame_bytes} 字节，请缩短消息";
    newline => "Control message is missing its final newline. Check the sender", "控制消息缺少结尾换行符，请检查发送端";
    invalid(err) => "Invalid control message. Check the JSON fields and types. {err}", "控制消息格式无效，请检查 JSON 字段和类型。{err}";
}
