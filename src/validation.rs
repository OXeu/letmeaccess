use std::fmt::Write;
use std::net::IpAddr;

use russh::keys::{Algorithm, HashAlg, PublicKey};

use crate::i18n::t;

pub fn validate_github_username(username: &str) -> Result<(), String> {
    if !(1..=39).contains(&username.len())
        || username.starts_with('-')
        || username.ends_with('-')
        || username.contains("--")
        || !username
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(t(
            "GitHub usernames must be 1 to 39 ASCII letters or digits with optional single hyphens between them",
            "GitHub 用户名须为 1 至 39 个英文字母或数字，中间可使用单个连字符",
        ).into());
    }
    Ok(())
}

pub fn parse_duration_secs(mut input: &str) -> Result<Option<i64>, String> {
    if matches!(input, "never" | "none") {
        return Ok(None);
    }
    let invalid = || {
        t(
            "Use a positive duration such as 30s, 15m, 1h30m, 7d or 1w, or never",
            "请填写正数时长，例如 30s、15m、1h30m、7d、1w，或使用 never 表示永不过期",
        )
        .to_owned()
    };
    let mut total = 0_i64;
    while !input.is_empty() {
        let len = input.bytes().take_while(u8::is_ascii_digit).count();
        let (digits, rest) = input.split_at(len);
        let value = digits.parse::<i64>().map_err(|_| invalid())?;
        let unit = match rest.as_bytes().first() {
            Some(b's') => 1,
            Some(b'm') => 60,
            Some(b'h') => 3600,
            Some(b'd') => 86400,
            Some(b'w') => 604800,
            _ => return Err(invalid()),
        };
        total = total
            .checked_add(value.checked_mul(unit).ok_or_else(invalid)?)
            .ok_or_else(invalid)?;
        input = &rest[1..];
    }
    if total == 0 {
        return Err(invalid());
    }
    Ok(Some(total))
}

pub fn validate_ssh_username(username: &str) -> Result<(), String> {
    if !(3..=40).contains(&username.len())
        || !username.as_bytes()[0].is_ascii_alphabetic()
        || !username
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(t(
            "SSH usernames must be 3 to 40 characters long, start with an ASCII letter, and use only ASCII letters, digits, dots, underscores, and hyphens",
            "SSH 用户名须为 3 至 40 个字符，以英文字母开头，只能使用英文字母、数字、点、下划线和连字符",
        )
        .into());
    }
    Ok(())
}

pub fn validate_label(label: &str) -> Result<String, String> {
    let label = label.trim();
    if !(1..=80).contains(&label.chars().count()) || label.contains(char::is_control) {
        return Err(t(
            "Public key labels must be 1 to 80 characters long and contain no control characters",
            "公钥标签须为 1 至 80 个字符，请移除控制字符",
        )
        .into());
    }
    Ok(label.to_owned())
}

pub fn validate_target_slug(slug: &str) -> Result<(), String> {
    let alphanumeric = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    let bytes = slug.as_bytes();
    if !(1..=63).contains(&bytes.len())
        || !alphanumeric(bytes[0])
        || !alphanumeric(bytes[bytes.len() - 1])
        || !slug
            .bytes()
            .all(|b| alphanumeric(b) || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(t(
            "Target slugs must be 1 to 63 characters long and start and end with a lowercase ASCII letter or digit. Hyphens, underscores, and dots are also allowed in between",
            "目标标识须为 1 至 63 个字符，首尾须为小写英文字母或数字，中间还可使用连字符、下划线和点",
        )
        .into());
    }
    Ok(())
}

pub fn validate_target_pattern(pattern: &str) -> Result<(), String> {
    if pattern == "*" {
        return Ok(());
    }
    validate_target_slug(pattern).map_err(|_| {
        t(
            "Use a target slug or '*' for all targets",
            "请填写目标标识，或使用 '*' 表示所有目标",
        )
        .into()
    })
}

pub fn validate_host(host: &str) -> Result<String, String> {
    if host.parse::<IpAddr>().is_ok() {
        return Ok(host.to_owned());
    }

    let domain = host.strip_suffix('.').unwrap_or(host);
    let valid_label = |label: &str| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    if domain.len() > 253
        || !domain.split('.').all(valid_label)
        || domain.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    {
        return Err(
            t(
                "Use a valid domain name or IP address for the target host. Remove whitespace, protocol, username, port, and path",
                "目标主机须为有效的域名或 IP 地址，请移除空白字符、协议、用户名、端口和路径",
            )
            .into(),
        );
    }
    Ok(host.to_owned())
}

pub fn validate_port(port: u16) -> Result<u16, String> {
    if port == 0 {
        return Err(t(
            "The target port must be an integer from 1 to 65535",
            "目标端口须为 1 至 65535 之间的整数",
        )
        .into());
    }
    Ok(port)
}

pub fn validate_remote_username(username: &str) -> Result<String, String> {
    if !(1..=64).contains(&username.chars().count())
        || username.contains(char::is_whitespace)
        || username.contains(char::is_control)
    {
        return Err(t(
            "Target usernames must be 1 to 64 characters long and contain no whitespace or control characters",
            "目标用户名须为 1 至 64 个字符，请移除空白字符和控制字符",
        )
        .into());
    }
    Ok(username.to_owned())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedKey {
    pub public_key: String,
    pub fingerprint: String,
    pub algorithm: String,
    pub default_id: String,
    pub key: PublicKey,
}

pub fn normalize_public_key(input: &str) -> Result<NormalizedKey, String> {
    let invalid = || {
        t(
            "Enter a valid OpenSSH public key on a single line",
            "请填写有效的单行 OpenSSH 公钥",
        )
    };
    // 公钥文件可以用一个换行符结束，其他换行均表示有额外的行。
    let line = input
        .strip_suffix("\r\n")
        .or_else(|| input.strip_suffix('\n'))
        .unwrap_or(input);
    if line.trim().is_empty() || line.contains(['\r', '\n', '\u{85}', '\u{2028}', '\u{2029}']) {
        return Err(invalid().into());
    }
    let mut key = PublicKey::from_openssh(line.trim()).map_err(|_| invalid())?;
    key.set_comment("");
    let fp = key.fingerprint(HashAlg::Sha256);
    let mut default_id = String::with_capacity(16);
    default_id.push_str("key-");
    for byte in &fp.as_bytes()[..6] {
        write!(default_id, "{byte:02x}").map_err(|_| invalid())?;
    }
    Ok(NormalizedKey {
        public_key: key.to_openssh().map_err(|_| invalid())?,
        fingerprint: fp.to_string(),
        algorithm: key.algorithm().to_string(),
        default_id,
        key,
    })
}

pub fn parse_host_key_input(input: &str) -> Result<NormalizedKey, String> {
    let invalid = || {
        t(
            "Provide a valid OpenSSH host key or ssh-keyscan output",
            "请提供有效的 OpenSSH 主机公钥或 ssh-keyscan 输出",
        )
        .to_owned()
    };
    let rank = |key: &NormalizedKey| match key.algorithm.as_str() {
        "ssh-ed25519" => 0,
        alg if alg.starts_with("ecdsa-sha2-") => 1,
        _ => 2,
    };
    let mut best = None;
    for line in input.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_ascii_whitespace();
        let first = fields.next().ok_or_else(invalid)?;
        let algorithm = if Algorithm::new(first).is_ok() {
            first
        } else {
            fields.next().ok_or_else(invalid)?
        };
        let data = fields.next().ok_or_else(invalid)?;
        let key = normalize_public_key(&format!("{algorithm} {data}")).map_err(|_| invalid())?;
        if best
            .as_ref()
            .is_none_or(|previous| rank(&key) < rank(previous))
        {
            best = Some(key);
        }
    }
    best.ok_or_else(invalid)
}

pub fn parse_socket_mode(input: &str) -> Result<u32, String> {
    let invalid = || {
        t(
            "Set control socket permissions to an octal value from 0000 to 0777, such as 0600",
            "请使用 0000 至 0777 之间的八进制数设置控制套接字权限，例如 0600",
        )
    };
    let digits = input.strip_prefix("0o").unwrap_or(input);
    if !digits.bytes().all(|b| matches!(b, b'0'..=b'7')) {
        return Err(invalid().into());
    }
    let mode = u32::from_str_radix(digits, 8).map_err(|_| invalid())?;
    if mode > 0o777 {
        return Err(invalid().into());
    }
    if mode & 0o002 != 0 {
        return Err(
            t(
                "The control socket must not be world-writable. Remove write access for others, for example by setting the mode to 0600",
                "控制套接字不能允许其他用户写入，请移除其他用户的写权限，例如设置为 0600",
            )
            .into(),
        );
    }
    Ok(mode)
}

#[cfg(test)]
mod tests;
