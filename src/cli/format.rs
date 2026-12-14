use std::fmt::Write as _;

use crate::i18n::t;
use crate::protocol::{
    AccessGrantView, GatewayKeyView, KeyView, SessionView, StatusView, TargetTestResult,
    TargetView, UserSummary, VerifyResult,
};
use crate::tr_fmt;

use super::offline::Summary;

pub(super) fn summary(config: &Summary) -> String {
    tr_fmt!(
        "Config valid  {}\n{} users, {} keys, {} targets",
        "配置有效  {}\n{} 个用户，{} 个公钥，{} 个目标",
        config.config_path.display(),
        config.user_count,
        config.key_count,
        config.target_count
    )
}

pub(super) fn status(view: &StatusView) -> String {
    tr_fmt!(
        "letmeaccessd {}  PID {}\nListen       {}\nConfig       {}\nSocket       {}  {}\nClient key   {}\n{} users, {} keys, {} targets, {} active sessions",
        "letmeaccessd {}  PID {}\n监听地址  {}\n配置文件  {}\n控制套接字  {}  {}\n客户端公钥指纹  {}\n{} 个用户，{} 个公钥，{} 个目标，{} 个当前会话",
        view.version,
        view.pid,
        view.listen,
        view.config_path,
        view.socket_path,
        view.socket_mode,
        view.gateway_key_fingerprint,
        view.user_count,
        view.key_count,
        view.target_count,
        view.active_sessions
    )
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
    format!(
        "{}  {}",
        view.username,
        login_target(
            &view.target,
            view.remote_username.as_deref(),
            view.expires_at
        )
    )
}

pub(super) fn user(view: &UserSummary) -> String {
    let mut text = tr_fmt!(
        "{}  {} keys  {} targets",
        "{}  {} 个公钥  {} 个目标",
        view.username,
        view.key_count,
        view.target_count
    );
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
    let mut text = tr_fmt!(
        "{} ({} ms)",
        "{}（{} 毫秒）",
        result.message,
        result.duration_ms
    );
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
    let mut text = tr_fmt!(
        "{}  {}:{}  key ID {}",
        "{}  {}:{}  公钥 ID {}",
        view.id,
        view.username,
        login_target(
            &view.target,
            view.remote_username.as_deref(),
            view.expires_at
        ),
        view.key_id
    );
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
