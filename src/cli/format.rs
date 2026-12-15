use std::fmt::Write as _;

use crate::i18n::t;
use crate::protocol::{
    AccessGrantView, GatewayKeyView, KeyView, SessionView, StatusView, TargetTestResult,
    TargetView, UserSummary, VerifyResult,
};
use crate::tr_fmt;

use super::Summary;

// Both formats list fields in the same order. Keep positional placeholders
// and the fields they refer to in a single table.
macro_rules! render {
    ($($name:ident($v:ident: $ty:ty) => $en:literal, $zh:literal, $($arg:expr),+;)*) => {
        $(pub(super) fn $name($v: &$ty) -> String {
            tr_fmt!($en, $zh, $($arg),+)
        })*
    };
}
render! {
    summary(c: Summary) => "Config valid  {}\n{} users, {} keys, {} targets", "配置有效  {}\n{} 个用户，{} 个公钥，{} 个目标",
        c.config_path.display(), c.user_count, c.key_count, c.target_count;
    status(v: StatusView) =>
        "letmeaccessd {}  PID {}\nListen       {}\nConfig       {}\nSocket       {}  {}\nClient key   {}\n{} users, {} keys, {} targets, {} active sessions",
        "letmeaccessd {}  PID {}\n监听地址  {}\n配置文件  {}\n控制套接字  {}  {}\n客户端公钥指纹  {}\n{} 个用户，{} 个公钥，{} 个目标，{} 个当前会话",
        v.version, v.pid, v.listen, v.config_path, v.socket_path, v.socket_mode,
        v.gateway_key_fingerprint, v.user_count, v.key_count, v.target_count, v.active_sessions;
    counts(v: UserSummary) => "{}  {} keys  {} targets", "{}  {} 个公钥  {} 个目标",
        v.username, v.key_count, v.target_count;
    duration(v: TargetTestResult) => "{} ({} ms)", "{}（{} 毫秒）", v.message, v.duration_ms;
    session_header(v: SessionView) => "{}  {}:{}  key ID {}", "{}  {}:{}  公钥 ID {}",
        v.id, v.username, login_target(&v.target, v.remote_username.as_deref(), v.expires_at), v.key_id;
}

pub(super) fn gateway_key(view: &GatewayKeyView) -> String {
    format!("{}\n{}", view.public_key, view.fingerprint)
}

// Gregorian civil date from days since 1970-01-01, using March-based
// 400-year eras (Howard Hinnant's civil_from_days algorithm).
pub(super) fn utc(timestamp: i64) -> String {
    let days = timestamp.div_euclid(86400) + 719468;
    let era = days.div_euclid(146097);
    let day = days.rem_euclid(146097);
    let year = (day - day / 1460 + day / 36524 - day / 146096) / 365;
    let doy = day - (365 * year + year / 4 - year / 100);
    let march_month = (5 * doy + 2) / 153;
    let day = doy - (153 * march_month + 2) / 5 + 1;
    let month = if march_month < 10 {
        march_month + 3
    } else {
        march_month - 9
    };
    let year = era * 400 + year + i64::from(month <= 2);
    let minutes = timestamp.rem_euclid(86400) / 60;
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        minutes / 60,
        minutes % 60
    )
}

fn login_target(target: &str, remote_username: Option<&str>, expires_at: Option<i64>) -> String {
    let mut text = match remote_username {
        Some(user) => tr_fmt!("{target} (as {user})", "{target}（远端用户 {user}）"),
        None => target.to_owned(),
    };
    if let Some(timestamp) = expires_at {
        text.push_str(&tr_fmt!(" until {}", " 至 {}", utc(timestamp)));
    }
    text
}

pub(super) fn access(view: &AccessGrantView) -> String {
    let name = login_target(
        &view.target,
        view.remote_username.as_deref(),
        view.expires_at,
    );
    format!("{}  {name}", view.username)
}

pub(super) fn user(view: &UserSummary) -> String {
    let mut text = counts(view);
    for (i, grant) in view.targets.iter().enumerate() {
        text.push_str(if i == 0 {
            t(": ", "：")
        } else {
            t(", ", "、")
        });
        text.push_str(&login_target(
            &grant.target,
            grant.remote_username.as_deref(),
            grant.expires_at,
        ));
    }
    text
}

pub(super) fn key(view: &KeyView) -> String {
    format!(
        "{}  {}  {}  {}\n{}",
        view.username, view.id, view.label, view.fingerprint, view.public_key
    )
}

pub(super) fn target(view: &TargetView) -> String {
    let host = if view.host.contains(':') {
        format!("[{}]", view.host)
    } else {
        view.host.clone()
    };
    format!(
        "{}  {}@{}:{}  {}\n{}",
        view.slug, view.username, host, view.port, view.host_key_fingerprint, view.host_key
    )
}

pub(super) fn test(result: &TargetTestResult) -> String {
    let mut text = duration(result);
    if let Some(fingerprint) = &result.host_key_fingerprint {
        write!(text, "\n{fingerprint}").unwrap();
    }
    text
}

pub(super) fn verify(result: &VerifyResult) -> String {
    let decision = if result.authorized {
        t("Authorized", "已授权")
    } else {
        t("Denied", "拒绝访问")
    };
    let mut text = format!("{decision}  {}", result.username);
    if let Some(target) = &result.target {
        write!(
            text,
            ":{}",
            login_target(target, result.remote_username.as_deref(), result.expires_at)
        )
        .unwrap();
    }
    for detail in [&result.key_id, &result.label, &result.fingerprint]
        .into_iter()
        .flatten()
    {
        write!(text, "  {detail}").unwrap();
    }
    if let Some(reason) = &result.reason {
        write!(text, "\n{reason}").unwrap();
    }
    text
}

pub(super) fn session(view: &SessionView) -> String {
    let mut text = session_header(view);
    if let Some(peer) = &view.peer_addr {
        write!(text, "  {peer}").unwrap();
    }
    text
}

pub(super) fn kicked(ids: &[String]) -> String {
    if ids.is_empty() {
        t("No matching sessions", "没有匹配的会话").to_owned()
    } else {
        let count = ids.len();
        let header = tr_fmt!("Disconnected {count} sessions", "已断开 {count} 个会话");
        format!("{header}\n{}", ids.join("\n"))
    }
}
