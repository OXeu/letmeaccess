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
    ensure!(
        !json && io::stdin().is_terminal(),
        "{}",
        t(
            "Verify the fingerprint and re-run with --yes, or provide a verified --host-key",
            "请核实主机公钥指纹后加上 --yes 重新运行，或使用 --host-key 提供已核实的主机公钥"
        )
    );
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
        t(
            "Host key not trusted. Target addition aborted",
            "未信任此主机公钥，已取消添加目标"
        )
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
        .context(t(
            "Cannot create temporary known_hosts file",
            "无法创建临时 known_hosts 文件",
        ))?;
    let known_hosts = KnownHosts(path);
    writeln!(
        file,
        "[{}]:{} {}",
        target.host, target.port, target.host_key
    )
    .context(t(
        "Cannot write temporary known_hosts file",
        "无法写入临时 known_hosts 文件",
    ))?;
    drop(file);
    let slug = &target.slug;
    let hint = tr_fmt!(
        "Cannot install the gateway key on {slug}. Check your SSH agent or password and retry with letmeaccess targets install-key {slug}, or add the key from letmeaccess gateway-key to authorized_keys manually",
        "无法在目标 {slug} 上安装网关公钥。请检查 SSH 代理或密码后运行 letmeaccess targets install-key {slug} 重试，或手动将 letmeaccess gateway-key 输出的公钥添加到 authorized_keys"
    );
    let status = ssh_command(target, &known_hosts.0, &remote)
        .status()
        .with_context(|| hint.clone())?;
    ensure!(status.success(), "{hint}");
    Ok(())
}

#[cfg(test)]
mod tests {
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
