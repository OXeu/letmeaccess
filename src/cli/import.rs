use std::collections::HashSet;
use std::process::Command;

use anyhow::{Context, Result, ensure};
use serde::Serialize;

use crate::client::{ClientError, GatewayClient};
use crate::i18n::t;
use crate::protocol::{ErrorCode, KeyView};
use crate::tr_fmt;
use crate::validation::{NormalizedKey, normalize_public_key, validate_github_username};

pub(super) fn key_lines(input: &str) -> impl Iterator<Item = &str> {
    input
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
}

pub(super) fn fetch_github_keys(gh_user: &str) -> Result<Vec<NormalizedKey>> {
    validate_github_username(gh_user).map_err(anyhow::Error::msg)?;
    let base = std::env::var("LETMEACCESS_GITHUB_BASE_URL")
        .unwrap_or_else(|_| "https://github.com".into());
    let url = format!("{}/{gh_user}.keys", base.trim_end_matches('/'));
    let output = Command::new("curl")
        .args([
            "-fsSL",
            "--max-time",
            "15",
            "--max-filesize",
            "1048576",
            "--",
        ])
        .arg(url)
        .output()
        .context(t(
            "Cannot run curl. Install curl to import GitHub keys",
            "无法运行 curl，请安装 curl 以导入 GitHub 公钥",
        ))?;
    ensure!(
        output.status.success(),
        tr_fmt!(
            "GitHub user not found or unreachable ({gh_user}). Check the username and network connection",
            "找不到 GitHub 用户 {gh_user} 或无法访问 GitHub，请检查用户名和网络连接"
        )
    );
    let input = std::str::from_utf8(&output.stdout)
        .context(t("Invalid GitHub key data", "GitHub 公钥数据无效"))?;
    parse_github_keys(gh_user, input)
}

fn parse_github_keys(gh_user: &str, input: &str) -> Result<Vec<NormalizedKey>> {
    let mut keys = Vec::new();
    let mut seen = HashSet::new();
    for line in key_lines(input) {
        let key = normalize_public_key(line).map_err(anyhow::Error::msg)?;
        if seen.insert(key.fingerprint.clone()) {
            keys.push(key);
        }
    }
    ensure!(
        !keys.is_empty(),
        tr_fmt!(
            "GitHub user {gh_user} has no public SSH keys",
            "GitHub 用户 {gh_user} 未添加 SSH 公钥"
        )
    );
    Ok(keys)
}

#[derive(Serialize)]
pub(super) struct Imported {
    pub added: Vec<KeyView>,
    pub skipped: usize,
}

impl Imported {
    pub fn summary(&self) -> String {
        tr_fmt!(
            "Added {} keys, skipped {}",
            "已添加 {} 个公钥，跳过 {} 个",
            self.added.len(),
            self.skipped
        )
    }
}

pub(super) async fn import_keys(
    client: &GatewayClient,
    username: &str,
    label: &str,
    keys: Vec<NormalizedKey>,
    id: Option<&str>,
) -> Result<Imported> {
    ensure!(
        id.is_none() || keys.len() == 1,
        "{}",
        t(
            "Use --id only when importing one key",
            "仅导入单个公钥时可指定 --id"
        )
    );
    let mut added = Vec::new();
    let mut skipped = 0;
    for key in keys {
        match client.add_key(username, label, &key.public_key, id).await {
            Ok(view) => added.push(view),
            Err(ClientError::Remote {
                code: ErrorCode::Conflict,
                ..
            }) => skipped += 1,
            Err(err) => return Err(err.into()),
        }
    }
    Ok(Imported { added, skipped })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn github_keys_ignore_comments_deduplicate_and_reject_bad_input() {
        let key =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XFSqti";
        let keys =
            parse_github_keys("bob", &format!("\n  # comment\n{key} one\r\n{key} two\n")).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].public_key, key);
        assert!(parse_github_keys("bob", "# no keys\n").is_err());
        assert!(parse_github_keys("bob", &format!("{key}\ninvalid")).is_err());
    }
}
