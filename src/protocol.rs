//! 控制套接字每行传输一个 JSON 对象，帧大小按换行符之前的字节数计算。

use serde::{Deserialize, Serialize};

mod frame;
pub use frame::{read_frame, write_frame};

pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

use crate::client::{ClientError, GatewayClient};
use crate::i18n::t;
use crate::state::{GatewayState, StateError};
pub(crate) use frame::Frame;

macro_rules! arg {
    (owned, Text) => {String};
    (owned, Optional) => {Option<String>};
    (owned, Names) => {Vec<String>};
    (owned, Port) => {u16};
    (owned, Expiry) => {Option<i64>};
    (input, Text) => {&str};
    (input, Optional) => {Option<&str>};
    (input, Names) => {&[String]};
    (input, $kind:ident) => {arg!(owned,$kind)};
    (pack, Optional, $v:ident) => {$v.map(str::to_owned)};
    (pack, Text, $v:ident) => {$v.to_owned()};
    (pack, Names, $v:ident) => {$v.to_vec()};
    (pack, $kind:ident, $v:ident) => {$v};
    (borrow, Optional, $v:ident) => {$v.as_deref()};
    (borrow, Port, $v:ident) => {*$v};
    (borrow, Expiry, $v:ident) => {*$v};
    (borrow, $kind:ident, $v:ident) => {$v};
}

// Each operation defines the wire request, borrowed client API and server call.
macro_rules! operations {
    ($($variant:ident $method:ident $({ $($(#[$attr:meta])* $field:ident : $kind:ident),* })?
        => $mode:ident $ty:ty, $en:literal, $zh:literal;)*) => {
        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(tag = "op", rename_all = "snake_case")]
        pub enum Request {
            $($variant $({$($(#[$attr])* $field:arg!(owned,$kind)),*})?),*
        }
        impl Request {
            pub(crate) fn op(&self) -> &'static str {
                match self { $(Self::$variant {..} => stringify!($method)),* }
            }
            pub(crate) async fn dispatch(&self, state: &GatewayState) -> Result<ResponseData, StateError> {
                Ok(match self {
                    $(Self::$variant $({$($field),*})? => {
                        let result = state.$method($($(arg!(borrow,$kind,$field)),*)?);
                        operations!($mode result).into()
                    }),*
                })
            }
        }
        impl GatewayClient {
            $(pub async fn $method(&self,$($($field:arg!(input,$kind)),*)?) -> Result<$ty, ClientError> {
                let request = Request::$variant $({$($field:arg!(pack,$kind,$field)),*})?;
                self.request(request, t($en, $zh)).await
            })*
        }
    };
    (read $r:ident) => {$r};
    (check $r:ident) => {$r?};
    (wait $r:ident) => {$r.await?};
}

operations! {
    Status status => read StatusView,
        "Missing gateway status", "查询状态时未收到网关状态";
    GatewayKey gateway_key => read GatewayKeyView,
        "Missing gateway client public key", "未收到网关客户端公钥";
    Reload reload => wait StatusView,
        "Missing gateway status after reload", "重新加载配置后未收到网关状态";
    ListUsers list_users => read Vec<UserSummary>,
        "Missing user list", "未收到用户列表";
    ListKeys list_keys { username: Optional } => read Vec<KeyView>,
        "Missing public key list", "未收到公钥列表";
    AddKey add_key { username: Text, label: Text, public_key: Text, id: Optional } => wait KeyView,
        "The gateway did not return the new public key", "未收到添加的公钥";
    RemoveKey remove_key { username: Text, key: Text } => wait KeyView,
        "The gateway did not return the removed public key", "未收到移除的公钥";
    ListAccess list_access { username: Optional } => read Vec<AccessGrantView>,
        "Missing access grants", "未收到目标授权列表";
    GrantAccess grant_access {
        username: Text, targets: Names, remote_username: Optional,
        #[serde(default, skip_serializing_if = "Option::is_none")] expires_at: Expiry
    } => wait Vec<AccessGrantView>,
        "The gateway did not return the updated grants", "未收到更新的目标授权";
    RevokeAccess revoke_access { username: Text, targets: Names } => wait Vec<AccessGrantView>,
        "The gateway did not return the revoked grants", "未收到撤销的目标授权";
    ListTargets list_targets => read Vec<TargetView>,
        "Missing target list", "未收到目标列表";
    AddTarget add_target { slug: Text, host: Text, port: Port, username: Text, host_key: Text } => wait TargetView,
        "The gateway did not return the new target", "未收到添加的目标";
    RemoveTarget remove_target { slug: Text } => wait TargetView,
        "The gateway did not return the removed target", "未收到移除的目标";
    TestTarget test_target { slug: Text } => wait TargetTestResult,
        "Missing target connection test result", "未收到目标连接测试结果";
    Verify verify { username: Text, public_key: Text, target: Optional } => check VerifyResult,
        "Missing authorization result", "未收到授权检查结果";
    ListSessions list_sessions => read Vec<SessionView>,
        "Missing session list", "未收到会话列表";
    KickSessions kick_sessions { session_id: Optional, username: Optional, target: Optional } => read Vec<String>,
        "Incomplete list of disconnected sessions", "未收到完整的断开会话列表";
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Response {
    Ok { data: ResponseData },
    Err { code: ErrorCode, message: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidInput,
    NotFound,
    Conflict,
    ConfigError,
    UpstreamFailed,
    Internal,
}

// A named field wraps lists and individual resources. Other payloads are
// flattened into the tagged object. Both encoders use the same schema.
macro_rules! responses {
    ($($flat:ident($value:ty),)* ; $($nested:ident { $field:ident: $ty:ty },)*) => {
        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(tag = "type", rename_all = "snake_case")]
        pub enum ResponseData {
            $($flat($value),)*
            $($nested { $field: $ty },)*
            Kicked { count: usize, session_ids: Vec<String> },
        }
        $(responses!(@convert $value, value, $flat(value));)*
        $(responses!(@convert $ty, $field, $nested { $field });)*
    };
    (@convert $ty:ty, $v:ident, $name:ident $body:tt) => {
        impl From<$ty> for ResponseData {
            fn from($v: $ty) -> Self { Self::$name $body }
        }
        impl TryFrom<ResponseData> for $ty {
            type Error = ();
            fn try_from(data: ResponseData) -> Result<Self, ()> {
                match data {
                    ResponseData::$name $body => Ok($v),
                    _ => Err(()),
                }
            }
        }
    };
}

responses! {
    Status(StatusView),
    GatewayKey(GatewayKeyView),
    TargetTest(TargetTestResult),
    Verify(VerifyResult),
    ;
    Users { users: Vec<UserSummary> },
    Keys { keys: Vec<KeyView> },
    Key { key: KeyView },
    Access { grants: Vec<AccessGrantView> },
    Targets { targets: Vec<TargetView> },
    Target { target: TargetView },
    Sessions { sessions: Vec<SessionView> },
}

impl From<Vec<String>> for ResponseData {
    fn from(session_ids: Vec<String>) -> Self {
        Self::Kicked {
            count: session_ids.len(),
            session_ids,
        }
    }
}
impl TryFrom<ResponseData> for Vec<String> {
    type Error = ();
    fn try_from(data: ResponseData) -> Result<Self, ()> {
        match data {
            ResponseData::Kicked { count, session_ids } if count == session_ids.len() => {
                Ok(session_ids)
            }
            _ => Err(()),
        }
    }
}

macro_rules! views {
    ($($name:ident { $($(#[$attr:meta])* $field:ident:$ty:ty),* $(,)? })*) => {
        $(#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
        pub struct $name { $($(#[$attr])* pub $field:$ty,)* })*
    };
}

views! {
    StatusView {
        version: String, pid: u32, listen: String, config_path: String, socket_path: String,
        socket_mode: String, gateway_key_fingerprint: String, user_count: usize, key_count: usize,
        target_count: usize, active_sessions: usize, loaded_at: i64,
    }
    GatewayKeyView {
        public_key: String, fingerprint: String, algorithm: String,
    }
    UserSummary {
        username: String, key_count: usize,
        #[serde(default)] target_count: usize,
        #[serde(default)] targets: Vec<TargetGrantView>,
    }
    TargetGrantView {
        target: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        remote_username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")] expires_at: Option<i64>,
    }
    AccessGrantView {
        username: String, target: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        remote_username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")] expires_at: Option<i64>,
    }
    KeyView {
        username: String, id: String, label: String, algorithm: String, public_key: String,
        fingerprint: String, created_at: Option<i64>,
    }
    TargetView {
        slug: String, host: String, port: u16, username: String, host_key: String,
        host_key_fingerprint: String,
    }
    TargetTestResult {
        slug: String, reachable: bool, host_key_fingerprint: Option<String>, duration_ms: u64,
        message: String,
    }
    VerifyResult {
        authorized: bool, username: String, target: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        remote_username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")] expires_at: Option<i64>,
        key_id: Option<String>, label: Option<String>, fingerprint: Option<String>,
        reason: Option<String>,
    }
    SessionView {
        id: String, username: String, target: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        remote_username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")] expires_at: Option<i64>,
        key_id: String, peer_addr: Option<String>, connected_at: i64,
    }
}

#[cfg(test)]
mod tests;
