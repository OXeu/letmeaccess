use std::fs::{self, OpenOptions};
use std::io::{self, IsTerminal, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, ensure};
use uuid::Uuid;

use crate::i18n::t;
use crate::protocol::TargetView;
use crate::tr_fmt;
use crate::validation::{NormalizedKey, normalize_public_key};

use crate::client::{ClientError, GatewayClient};
use crate::protocol::{ErrorCode, KeyView};
use crate::validation::validate_github_username;
use serde::Serialize;
use std::collections::HashSet;
pub(super) fn confirm_host_key(
    host: &str,
    port: u16,
    key: &NormalizedKey,
    yes: bool,
    json: bool,
) -> Result<()> {
    eprintln!(
        "{}",
        tr_fmt!(
            "Host key for {host}:{port}  {}  {}",
            "{host}:{port} 的主机公钥  {}  {}",
            key.algorithm,
            key.fingerprint
        )
    );
    if yes {
        return Ok(());
    }
    ensure!(!json && io::stdin().is_terminal(), "{}", msg::confirm());
    eprint!(
        "{} ",
        t("Trust this host key? [y/N]", "是否信任此主机公钥？[y/N]")
    );
    io::stderr().flush()?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    ensure!(
        matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes"),
        "{}",
        msg::untrusted()
    );
    Ok(())
}

fn remote_command(public_key: &str) -> Result<String> {
    // Normalize again at the shell boundary to strip comments and reject invalid input.
    let key = normalize_public_key(public_key)
        .map_err(anyhow::Error::msg)?
        .public_key;
    ensure!(
        !key.contains('\''),
        "{}",
        t("Invalid gateway public key", "网关公钥无效")
    );
    Ok(format!(
        "umask 077 && mkdir -p -m 700 ~/.ssh && touch ~/.ssh/authorized_keys && \
         (grep -qxF -- '{key}' ~/.ssh/authorized_keys || printf '%s\\n' '{key}' >> ~/.ssh/authorized_keys) && \
         chmod 600 ~/.ssh/authorized_keys"
    ))
}

struct KnownHosts(PathBuf);

impl Drop for KnownHosts {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn ssh_command(target: &TargetView, known_hosts: &Path, remote: &str) -> Command {
    let mut ssh = Command::new("ssh");
    ssh.arg("-p")
        .arg(target.port.to_string())
        .args([
            // Ignore local aliases, alternate trust sources and multiplexed connections.
            "-F",
            "none",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "GlobalKnownHostsFile=none",
            "-o",
            "BatchMode=no",
        ])
        // Use the same bracketed lookup name even on the default SSH port.
        .arg("-o")
        .arg(format!("HostKeyAlias=[{}]:{}", target.host, target.port))
        .arg("-o")
        .arg(format!("UserKnownHostsFile={}", known_hosts.display()))
        .arg("--")
        .arg(format!("{}@{}", target.username, target.host))
        .arg(remote);
    ssh
}

pub(super) fn install(target: &TargetView, public_key: &str) -> Result<()> {
    let remote = remote_command(public_key)?;
    let path = std::env::temp_dir().join(format!("letmeaccess-{}.known_hosts", Uuid::new_v4()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .context(msg::create_hosts())?;
    let known_hosts = KnownHosts(path);
    writeln!(
        file,
        "[{}]:{} {}",
        target.host, target.port, target.host_key
    )
    .context(msg::write_hosts())?;
    drop(file);
    let slug = &target.slug;
    let hint = msg::install(slug);
    let status = ssh_command(target, &known_hosts.0, &remote)
        .status()
        .with_context(|| hint.clone())?;
    ensure!(status.success(), "{hint}");
    Ok(())
}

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
        .context(msg::curl())?;
    ensure!(output.status.success(), msg::github(gh_user));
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
    ensure!(!keys.is_empty(), msg::no_keys(gh_user));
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
    ensure!(id.is_none() || keys.len() == 1, "{}", msg::key_id());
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

messages! {
    confirm => "Verify the fingerprint and re-run with --yes, or provide a verified --host-key", "请核实主机公钥指纹后加上 --yes 重新运行，或使用 --host-key 提供已核实的主机公钥";
    untrusted => "Host key not trusted. Target addition aborted", "未信任此主机公钥，已取消添加目标";
    create_hosts => "Cannot create temporary known_hosts file", "无法创建临时 known_hosts 文件";
    write_hosts => "Cannot write temporary known_hosts file", "无法写入临时 known_hosts 文件";
    install(slug) => "Cannot install the gateway key on {slug}. Check your SSH agent or password and retry with letmeaccess targets install-key {slug}, or add the key from letmeaccess gateway-key to authorized_keys manually", "无法在目标 {slug} 上安装网关公钥。请检查 SSH 代理或密码后运行 letmeaccess targets install-key {slug} 重试，或手动将 letmeaccess gateway-key 输出的公钥添加到 authorized_keys";
    curl => "Cannot run curl. Install curl to import GitHub keys", "无法运行 curl，请安装 curl 以导入 GitHub 公钥";
    github(gh_user) => "GitHub user not found or unreachable ({gh_user}). Check the username and network connection", "找不到 GitHub 用户 {gh_user} 或无法访问 GitHub，请检查用户名和网络连接";
    no_keys(gh_user) => "GitHub user {gh_user} has no public SSH keys", "GitHub 用户 {gh_user} 未添加 SSH 公钥";
    key_id => "Use --id only when importing one key", "仅导入单个公钥时可指定 --id";
}

#[cfg(test)]
mod install_tests {
    use super::*;

    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XFSqti";

    #[test]
    fn json_host_key_trust_requires_explicit_confirmation() {
        let key = normalize_public_key(KEY).unwrap();
        let message = confirm_host_key("host", 22, &key, false, true)
            .unwrap_err()
            .to_string();
        assert!(message.contains("--yes") && message.contains("--host-key"));
        confirm_host_key("host", 22, &key, true, true).unwrap();
    }

    #[test]
    fn install_quotes_only_the_canonical_key_and_uses_the_pin() {
        let command = remote_command(&format!("{KEY} '$(oops)'")).unwrap();
        assert!(!command.contains("oops"));
        assert!(command.contains(&format!("grep -qxF -- '{KEY}' ~/.ssh/authorized_keys || printf '%s\\n' '{KEY}' >> ~/.ssh/authorized_keys")));
        assert!(command.contains("mkdir -p -m 700 ~/.ssh"));
        assert!(command.ends_with("chmod 600 ~/.ssh/authorized_keys"));
        assert!(remote_command("bad ' key").is_err());
        let target = TargetView {
            slug: "lab".into(),
            host: "192.168.1.50".into(),
            port: 22,
            username: "ubuntu".into(),
            host_key: KEY.into(),
            host_key_fingerprint: String::new(),
        };
        let ssh = ssh_command(&target, Path::new("/tmp/pin"), &command);
        let args = ssh
            .get_args()
            .map(|arg| arg.to_str().unwrap())
            .collect::<Vec<_>>();
        assert!(args.contains(&"StrictHostKeyChecking=yes"));
        assert!(args.contains(&"HostKeyAlias=[192.168.1.50]:22"));
        assert!(args.contains(&"UserKnownHostsFile=/tmp/pin"));
        assert!(args.ends_with(&["ubuntu@192.168.1.50", command.as_str()]));
    }
}

#[cfg(test)]
mod import_tests {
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
