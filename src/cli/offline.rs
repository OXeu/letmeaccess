use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, ensure};
use serde::Serialize;

use crate::config::{load_config, sample_config_yaml, validate_listen, write_file_atomic};
use crate::{i18n::t, tr_fmt};

#[derive(Serialize)]
pub(super) struct Summary {
    pub config_path: PathBuf,
    pub user_count: usize,
    pub key_count: usize,
    pub target_count: usize,
}

pub(super) fn validate(path: &Path) -> Result<Summary> {
    let config = load_config(path)?;
    Ok(Summary {
        config_path: config.path,
        user_count: config.users.len(),
        key_count: config.users.values().map(|user| user.keys.len()).sum(),
        target_count: config.targets.len(),
    })
}

fn validate_init(listen: &str, socket: &Path) -> Result<()> {
    validate_listen(listen)?;
    ensure!(
        socket
            .to_str()
            .is_some_and(|s| !s.is_empty() && !s.contains('\0')),
        tr_fmt!(
            "Invalid socket path {}. Use --socket to specify a nonempty UTF-8 path",
            "套接字路径 {} 无效，请用 --socket 指定非空的 UTF-8 路径",
            socket.display()
        )
    );
    Ok(())
}

pub(super) fn init(path: &Path, socket: &Path, listen: &str, force: bool) -> Result<PathBuf> {
    validate_init(listen, socket).context(t(
        "Check the values of --listen and --socket",
        "请检查 --listen 和 --socket 的值",
    ))?;
    let path = std::path::absolute(path).with_context(|| {
        tr_fmt!(
            "Cannot resolve config path {}. Check the current directory",
            "无法解析配置路径 {}，请检查当前目录",
            path.display()
        )
    })?;
    path.parent().context(t(
        "Use --config to specify a config file name",
        "请用 --config 指定配置文件名",
    ))?;
    let yaml = sample_config_yaml(listen, socket);
    write_file_atomic(&path, yaml.as_bytes(), force)
        .map_err(|err| {
            if !force && err.kind() == ErrorKind::AlreadyExists {
                anyhow!(t(
                    "File already exists. Use --config to specify another path or --force to overwrite it",
                    "文件已存在。请使用 --config 指定其他路径，或使用 --force 覆盖",
                ))
            } else {
                err.into()
            }
        })
        .with_context(|| tr_fmt!("Cannot create config file {}", "无法创建配置文件 {}", path.display()))?;
    Ok(path)
}
