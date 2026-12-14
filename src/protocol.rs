//! 控制套接字每行传输一个 JSON 对象，帧大小按换行符之前的字节数计算。

use serde::{Deserialize, Serialize};

mod frame;
pub use frame::{read_frame, write_frame};

pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    Status,
    GatewayKey,
    Reload,
    ListUsers,
    ListKeys {
        username: Option<String>,
    },
    AddKey {
        username: String,
        label: String,
        public_key: String,
        id: Option<String>,
    },
    RemoveKey {
        username: String,
        key: String,
    },
    ListAccess {
        username: Option<String>,
    },
    GrantAccess {
        username: String,
        targets: Vec<String>,
        remote_username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_at: Option<i64>,
    },
    RevokeAccess {
        username: String,
        targets: Vec<String>,
    },
    ListTargets,
    AddTarget {
        slug: String,
        host: String,
        port: u16,
        username: String,
        host_key: String,
    },
    RemoveTarget {
        slug: String,
    },
    TestTarget {
        slug: String,
    },
    Verify {
        username: String,
        public_key: String,
        target: Option<String>,
    },
    ListSessions,
    KickSessions {
        session_id: Option<String>,
        username: Option<String>,
        target: Option<String>,
    },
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ResponseData {
    Status(StatusView),
    GatewayKey(GatewayKeyView),
    Users {
        users: Vec<UserSummary>,
    },
    Keys {
        keys: Vec<KeyView>,
    },
    Key {
        key: KeyView,
    },
    Access {
        grants: Vec<AccessGrantView>,
    },
    Targets {
        targets: Vec<TargetView>,
    },
    Target {
        target: TargetView,
    },
    TargetTest(TargetTestResult),
    Verify(VerifyResult),
    Sessions {
        sessions: Vec<SessionView>,
    },
    Kicked {
        count: usize,
        session_ids: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusView {
    pub version: String,
    pub pid: u32,
    pub listen: String,
    pub config_path: String,
    pub socket_path: String,
    /// 八进制权限字符串，保留前导零。
    pub socket_mode: String,
    pub gateway_key_fingerprint: String,
    pub user_count: usize,
    pub key_count: usize,
    pub target_count: usize,
    pub active_sessions: usize,
    pub loaded_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayKeyView {
    pub public_key: String,
    pub fingerprint: String,
    pub algorithm: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserSummary {
    pub username: String,
    pub key_count: usize,
    #[serde(default)]
    pub target_count: usize,
    #[serde(default)]
    pub targets: Vec<TargetGrantView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetGrantView {
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessGrantView {
    pub username: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyView {
    pub username: String,
    pub id: String,
    pub label: String,
    pub algorithm: String,
    pub public_key: String,
    pub fingerprint: String,
    pub created_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetView {
    pub slug: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub host_key: String,
    pub host_key_fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetTestResult {
    pub slug: String,
    pub reachable: bool,
    pub host_key_fingerprint: Option<String>,
    pub duration_ms: u64,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyResult {
    pub authorized: bool,
    pub username: String,
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    pub key_id: Option<String>,
    pub label: Option<String>,
    pub fingerprint: Option<String>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionView {
    pub id: String,
    pub username: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    pub key_id: String,
    pub peer_addr: Option<String>,
    pub connected_at: i64,
}

#[cfg(test)]
mod tests;
