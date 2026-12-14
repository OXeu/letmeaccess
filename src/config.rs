use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, ensure};
use russh::{
    client,
    keys::{Algorithm, PublicKey, ssh_key::public::KeyData},
};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use uuid::Uuid;

use crate::i18n::t;
use crate::tr_fmt;
use crate::validation::{
    normalize_public_key, parse_socket_mode, validate_host, validate_label, validate_port,
    validate_remote_username, validate_ssh_username, validate_target_pattern, validate_target_slug,
};

#[cfg(test)]
mod tests;

pub const SYSTEM_CONFIG_PATH: &str = "/etc/letmeaccess/letmeaccess.yaml";
pub const SYSTEM_SOCKET_PATH: &str = "/run/letmeaccess/letmeaccess.sock";

pub fn is_root() -> bool {
    #[cfg(unix)]
    {
        unsafe extern "C" {
            fn geteuid() -> u32;
        }
        // SAFETY: geteuid takes no arguments and has no preconditions.
        unsafe { geteuid() == 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

pub(crate) fn absolute_env(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

pub fn user_socket_path() -> PathBuf {
    absolute_env("XDG_RUNTIME_DIR")
        .or_else(|| absolute_env("HOME").map(|home| home.join(".letmeaccess")))
        .map(|dir| dir.join("letmeaccess.sock"))
        .unwrap_or_else(|| SYSTEM_SOCKET_PATH.into())
}

pub fn user_config_path() -> PathBuf {
    absolute_env("HOME")
        .map(|home| home.join(".letmeaccess/letmeaccess.yaml"))
        .unwrap_or_else(|| SYSTEM_CONFIG_PATH.into())
}

pub fn default_socket_path() -> PathBuf {
    if is_root() {
        SYSTEM_SOCKET_PATH.into()
    } else {
        user_socket_path()
    }
}

pub fn default_config_path() -> PathBuf {
    if is_root() {
        SYSTEM_CONFIG_PATH.into()
    } else {
        user_config_path()
    }
}

// 版本只属于磁盘格式，写入时始终使用当前支持的版本。
#[derive(Debug, Clone, Copy, Default)]
struct Version1;

impl Serialize for Version1 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u32(1)
    }
}

impl<'de> Deserialize<'de> for Version1 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match u32::deserialize(deserializer)? {
            1 => Ok(Self),
            n => Err(de::Error::custom(tr_fmt!(
                "Unsupported config version {n}. Set version to 1",
                "不支持配置版本 {n}，请设置 version 为 1"
            ))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct YamlConfig {
    version: Version1,
    pub listen: String,
    pub host_key: PathBuf,
    pub client_key: PathBuf,
    pub socket: PathBuf,
    pub socket_mode: String,
    #[serde(deserialize_with = "unique_entries")]
    pub users: BTreeMap<String, UserConfig>,
    #[serde(deserialize_with = "unique_entries")]
    pub targets: BTreeMap<String, TargetConfig>,
}

// BTreeMap 默认用最后一项覆盖同名配置，会丢失前面声明的授权或目标。
fn unique_entries<'de, D, T>(deserializer: D) -> Result<BTreeMap<String, T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Entries<T>(std::marker::PhantomData<T>);

    impl<'de, T: Deserialize<'de>> de::Visitor<'de> for Entries<T> {
        type Value = BTreeMap<String, T>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(t(
                "a mapping keyed by username or target slug",
                "以用户名或目标标识为键的映射",
            ))
        }

        fn visit_map<M: de::MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
            let mut entries = BTreeMap::new();
            while let Some(name) = map.next_key::<String>()? {
                if entries.contains_key(&name) {
                    return Err(de::Error::custom(tr_fmt!(
                        "Found duplicate name {name:?}. Merge the entries with this name",
                        "名称 {name:?} 重复，请合并同名配置"
                    )));
                }
                entries.insert(name, map.next_value()?);
            }
            Ok(entries)
        }
    }
    deserializer.deserialize_map(Entries(std::marker::PhantomData))
}

impl Default for YamlConfig {
    fn default() -> Self {
        default_config("127.0.0.1:2222", &default_socket_path())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserConfig {
    #[serde(default)]
    pub keys: Vec<KeyConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<TargetGrantConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum TargetGrantConfig {
    Target(String),
    Detailed {
        target: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        expires_at: Option<i64>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub label: String,
    pub public_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetConfig {
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_username")]
    pub username: String,
    pub host_key: String,
}

fn default_port() -> u16 {
    22
}

fn default_username() -> String {
    "root".into()
}

#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub path: PathBuf,
    pub listen: String,
    pub host_key: PathBuf,
    pub client_key: PathBuf,
    pub socket: PathBuf,
    pub socket_mode: u32,
    pub users: BTreeMap<String, LoadedUser>,
    pub targets: BTreeMap<String, LoadedTarget>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoadedUser {
    pub keys: Vec<LoadedKey>,
    pub targets: BTreeMap<String, LoadedGrant>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoadedGrant {
    pub username: Option<String>,
    pub expires_at: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedAccess<'a> {
    pub remote_username: &'a str,
    pub expires_at: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessDenial {
    NotGranted,
    Expired(i64),
}

impl LoadedUser {
    /// An exact grant takes precedence even when expired or without a username override.
    pub fn resolve_access<'a>(
        &'a self,
        target: &'a LoadedTarget,
        now: i64,
    ) -> Result<ResolvedAccess<'a>, AccessDenial> {
        let grant = self
            .targets
            .get(&target.slug)
            .or_else(|| self.targets.get("*"))
            .ok_or(AccessDenial::NotGranted)?;
        if let Some(expiry) = grant.expires_at
            && expiry <= now
        {
            return Err(AccessDenial::Expired(expiry));
        }
        Ok(ResolvedAccess {
            remote_username: grant.username.as_deref().unwrap_or(&target.username),
            expires_at: grant.expires_at,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty() && self.targets.is_empty()
    }

    fn yaml_targets(&self) -> Vec<TargetGrantConfig> {
        self.targets
            .iter()
            .map(|(target, grant)| match grant {
                LoadedGrant {
                    username: None,
                    expires_at: None,
                } => TargetGrantConfig::Target(target.clone()),
                _ => TargetGrantConfig::Detailed {
                    target: target.clone(),
                    username: grant.username.clone(),
                    expires_at: grant.expires_at,
                },
            })
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedKey {
    pub username: String,
    pub id: String,
    pub label: String,
    pub public_key: String,
    pub fingerprint: String,
    pub algorithm: String,
    pub key_data: KeyData,
    pub created_at: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct LoadedTarget {
    pub slug: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub host_key: String,
    pub host_key_fingerprint: String,
    pub parsed_host_key: PublicKey,
    pub client_config: Arc<client::Config>,
}

impl PartialEq for LoadedTarget {
    fn eq(&self, other: &Self) -> bool {
        self.slug == other.slug
            && self.host == other.host
            && self.port == other.port
            && self.username == other.username
            && self.host_key == other.host_key
            && self.host_key_fingerprint == other.host_key_fingerprint
    }
}

impl Eq for LoadedTarget {}

impl LoadedConfig {
    pub fn to_yaml(&self) -> YamlConfig {
        let users = self
            .users
            .iter()
            .map(|(name, user)| {
                let keys = user
                    .keys
                    .iter()
                    .map(|key| KeyConfig {
                        id: Some(key.id.clone()),
                        label: key.label.clone(),
                        public_key: key.public_key.clone(),
                        created_at: key.created_at,
                    })
                    .collect();
                (
                    name.clone(),
                    UserConfig {
                        keys,
                        targets: user.yaml_targets(),
                    },
                )
            })
            .collect();
        let targets = self
            .targets
            .iter()
            .map(|(slug, target)| {
                (
                    slug.clone(),
                    TargetConfig {
                        host: target.host.clone(),
                        port: target.port,
                        username: target.username.clone(),
                        host_key: target.host_key.clone(),
                    },
                )
            })
            .collect();
        YamlConfig {
            version: Version1,
            listen: self.listen.clone(),
            host_key: self.host_key.clone(),
            client_key: self.client_key.clone(),
            socket: self.socket.clone(),
            socket_mode: format!("{:04o}", self.socket_mode),
            users,
            targets,
        }
    }
}

pub fn validate_listen(listen: &str) -> Result<()> {
    let invalid = || {
        anyhow!(tr_fmt!(
            "Invalid listen address {listen:?}. Specify a host and port, such as 127.0.0.1:2222 or [::1]:2222",
            "监听地址 {listen:?} 无效，请填写主机和端口，例如 127.0.0.1:2222 或 [::1]:2222"
        ))
    };
    let port = if let Ok(address) = listen.parse::<SocketAddr>() {
        address.port()
    } else {
        let (host, port) = listen.split_once(':').ok_or_else(invalid)?;
        validate_host(host).map_err(|_| invalid())?;
        ensure!(port.bytes().all(|b| b.is_ascii_digit()), "{}", invalid());
        port.parse().map_err(|_| invalid())?
    };
    validate_port(port).map_err(|_| invalid())?;
    Ok(())
}

fn load_user(username: &str, user: UserConfig) -> Result<LoadedUser> {
    validate_ssh_username(username).map_err(anyhow::Error::msg)?;
    let mut ids = BTreeSet::new();
    let mut fingerprints = BTreeSet::new();
    let mut keys = Vec::with_capacity(user.keys.len());
    for (index, key) in user.keys.into_iter().enumerate() {
        let label = validate_label(&key.label).map_err(|err| {
            anyhow!(tr_fmt!(
                "Invalid label for public key {}. {err}",
                "第 {} 个公钥的标签无效。{err}",
                index + 1
            ))
        })?;
        let normalized = normalize_public_key(&key.public_key).map_err(|err| {
            anyhow!(tr_fmt!(
                "Invalid public key '{label}'. {err}",
                "公钥「{label}」无效。{err}"
            ))
        })?;
        ensure!(
            fingerprints.insert(normalized.fingerprint.clone()),
            tr_fmt!(
                "Found duplicate public key {}. Keep only one entry",
                "公钥 {} 重复，请只保留一条记录",
                normalized.fingerprint
            )
        );
        let id = match key.id {
            Some(id) => {
                ensure!(
                    !id.trim().is_empty() && !id.contains(char::is_control),
                    tr_fmt!(
                        "Give public key '{label}' a nonempty ID without control characters",
                        "请为公钥「{label}」填写非空标识并移除控制字符"
                    )
                );
                id
            }
            None => normalized.default_id,
        };
        ensure!(
            ids.insert(id.clone()),
            tr_fmt!(
                "Found duplicate key ID {id}. Assign a unique ID to each public key",
                "公钥标识 {id} 重复，请为每个公钥设置不同的 id"
            )
        );
        keys.push(LoadedKey {
            username: username.into(),
            id,
            label,
            public_key: normalized.public_key,
            fingerprint: normalized.fingerprint,
            algorithm: normalized.algorithm,
            key_data: normalized.key.key_data().clone(),
            created_at: key.created_at,
        });
    }
    let mut targets = BTreeMap::new();
    for grant in user.targets {
        let (target, username, expires_at) = match grant {
            TargetGrantConfig::Target(target) => (target, None, None),
            TargetGrantConfig::Detailed {
                target,
                username,
                expires_at,
            } => (target, username, expires_at),
        };
        validate_target_pattern(&target).map_err(anyhow::Error::msg)?;
        let username = username
            .as_deref()
            .map(validate_remote_username)
            .transpose()
            .map_err(anyhow::Error::msg)?;
        ensure!(
            !targets.contains_key(&target),
            tr_fmt!(
                "Duplicate target grant {target:?}. Keep only one entry",
                "目标授权 {target:?} 重复，请只保留一条记录"
            )
        );
        ensure!(
            expires_at.is_none_or(|expiry| expiry > 0),
            tr_fmt!(
                "Grant for {target} requires a positive Unix timestamp in expires_at",
                "目标 {target} 的授权到期时间 expires_at 须为正整数 Unix 时间戳"
            )
        );
        targets.insert(
            target,
            LoadedGrant {
                username,
                expires_at,
            },
        );
    }
    Ok(LoadedUser { keys, targets })
}

pub fn client_config_for(algorithm: &Algorithm) -> Arc<client::Config> {
    let mut config = client::Config {
        nodelay: true,
        channel_buffer_size: 32,
        keepalive_interval: Some(Duration::from_secs(30)),
        keepalive_max: 3,
        inactivity_timeout: Some(Duration::from_secs(3600)),
        ..Default::default()
    };
    // 同一主机可同时提供多种主机密钥，只协商配置中指定的类型。
    config.preferred.key.to_mut().retain(|candidate| {
        candidate == algorithm
            || matches!(
                (candidate, algorithm),
                (Algorithm::Rsa { .. }, Algorithm::Rsa { .. })
            )
    });
    Arc::new(config)
}

fn load_target(slug: &str, target: TargetConfig) -> Result<LoadedTarget> {
    validate_target_slug(slug).map_err(anyhow::Error::msg)?;
    let host = validate_host(&target.host).map_err(anyhow::Error::msg)?;
    let port = validate_port(target.port).map_err(anyhow::Error::msg)?;
    let username = validate_remote_username(&target.username).map_err(anyhow::Error::msg)?;
    let key = normalize_public_key(&target.host_key).map_err(|err| {
        anyhow!(tr_fmt!(
            "Invalid host key in host_key. {err}",
            "主机公钥 host_key 无效。{err}"
        ))
    })?;
    Ok(LoadedTarget {
        slug: slug.into(),
        host,
        port,
        username,
        host_key: key.public_key,
        host_key_fingerprint: key.fingerprint,
        client_config: client_config_for(&key.key.algorithm()),
        parsed_host_key: key.key,
    })
}

fn resolve(path: &Path, yaml: YamlConfig) -> Result<LoadedConfig> {
    let parent = path
        .parent()
        .context(t("Specify a config file name", "请指定配置文件名"))?;
    let resolve_path = |name: &str, value: &Path| -> Result<PathBuf> {
        ensure!(
            !value.as_os_str().is_empty() && !value.as_os_str().as_encoded_bytes().contains(&0),
            tr_fmt!(
                "Specify a valid file path for {name}",
                "请为 {name} 指定有效的文件路径"
            )
        );
        Ok(parent.join(value))
    };
    validate_listen(&yaml.listen)?;
    let socket_mode = parse_socket_mode(&yaml.socket_mode).map_err(anyhow::Error::msg)?;
    let mut users = BTreeMap::new();
    for (name, user) in yaml.users {
        let user = load_user(&name, user).map_err(|err| {
            anyhow!(tr_fmt!(
                "Invalid configuration for user {name:?}. {err}",
                "用户 {name:?} 的配置无效。{err}"
            ))
        })?;
        users.insert(name, user);
    }
    let mut targets = BTreeMap::new();
    for (slug, config) in yaml.targets {
        let target = load_target(&slug, config).map_err(|err| {
            anyhow!(tr_fmt!(
                "Invalid configuration for target {slug:?}. {err}",
                "目标 {slug:?} 的配置无效。{err}"
            ))
        })?;
        targets.insert(slug, target);
    }
    Ok(LoadedConfig {
        path: path.into(),
        listen: yaml.listen,
        host_key: resolve_path("host_key", &yaml.host_key)?,
        client_key: resolve_path("client_key", &yaml.client_key)?,
        socket: resolve_path("socket", &yaml.socket)?,
        socket_mode,
        users,
        targets,
    })
}

pub fn load_config(path: &Path) -> Result<LoadedConfig> {
    let path = std::path::absolute(path)?;
    let bytes = fs::read(&path).map_err(|err| {
        anyhow!(tr_fmt!(
            "Cannot read config file {}. Check the path and read permissions. {err}",
            "无法读取配置文件 {}，请检查路径和读取权限。{err}",
            path.display()
        ))
    })?;
    let yaml = serde_yaml_ng::from_slice(&bytes).map_err(|err| {
        anyhow!(tr_fmt!(
            "Cannot parse config file {}. Check the YAML syntax and fields. {err}",
            "无法解析配置文件 {}，请检查 YAML 格式和字段。{err}",
            path.display()
        ))
    })?;
    resolve(&path, yaml).map_err(|err| {
        anyhow!(tr_fmt!(
            "Invalid config file {}. {err}",
            "配置文件 {} 无效。{err}",
            path.display()
        ))
    })
}

pub fn save_config_atomic(path: &Path, config: &YamlConfig) -> Result<()> {
    save_yaml_atomic(path, config)
}

pub fn save_loaded_config_atomic(path: &Path, config: &LoadedConfig) -> Result<()> {
    #[derive(Serialize)]
    struct ConfigView<'a> {
        version: Version1,
        listen: &'a str,
        host_key: &'a Path,
        client_key: &'a Path,
        socket: &'a Path,
        socket_mode: String,
        users: BTreeMap<&'a str, UserView<'a>>,
        targets: BTreeMap<&'a str, TargetView<'a>>,
    }

    #[derive(Serialize)]
    struct UserView<'a> {
        keys: Vec<KeyView<'a>>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        targets: Vec<TargetGrantConfig>,
    }

    #[derive(Serialize)]
    struct KeyView<'a> {
        id: &'a str,
        label: &'a str,
        public_key: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        created_at: Option<i64>,
    }

    #[derive(Serialize)]
    struct TargetView<'a> {
        host: &'a str,
        port: u16,
        username: &'a str,
        host_key: &'a str,
    }

    let users = config
        .users
        .iter()
        .map(|(name, user)| {
            let keys = user
                .keys
                .iter()
                .map(|key| KeyView {
                    id: &key.id,
                    label: &key.label,
                    public_key: &key.public_key,
                    created_at: key.created_at,
                })
                .collect();
            (
                name.as_str(),
                UserView {
                    keys,
                    targets: user.yaml_targets(),
                },
            )
        })
        .collect();
    let targets = config
        .targets
        .iter()
        .map(|(slug, target)| {
            let target = TargetView {
                host: &target.host,
                port: target.port,
                username: &target.username,
                host_key: &target.host_key,
            };
            (slug.as_str(), target)
        })
        .collect();
    let view = ConfigView {
        version: Version1,
        listen: &config.listen,
        host_key: &config.host_key,
        client_key: &config.client_key,
        socket: &config.socket,
        socket_mode: format!("{:04o}", config.socket_mode),
        users,
        targets,
    };
    save_yaml_atomic(path, &view)
}

fn save_yaml_atomic(path: &Path, config: &impl Serialize) -> Result<()> {
    let path = std::path::absolute(path)?;
    let yaml = serde_yaml_ng::to_string(config).map_err(|err| {
        anyhow!(tr_fmt!(
            "Cannot generate config file {}. Check the configuration fields. {err}",
            "无法生成配置文件 {}，请检查配置字段。{err}",
            path.display()
        ))
    })?;
    write_file_atomic(&path, yaml.as_bytes(), true).map_err(|err| {
        anyhow!(tr_fmt!(
            "Cannot save config file {}. Check directory permissions and available disk space. {err}",
            "无法保存配置文件 {}，请检查目录权限和可用空间。{err}",
            path.display()
        ))
    })
}

pub fn write_file_atomic(path: &Path, bytes: &[u8], overwrite: bool) -> io::Result<()> {
    write_file_atomic_with_mode(path, bytes, overwrite, 0o600)
}

pub(crate) fn write_file_atomic_with_mode(
    path: &Path,
    bytes: &[u8],
    overwrite: bool,
    mode: u32,
) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            t("Specify a config file name", "请指定配置文件名"),
        )
    })?;
    if mode == 0o600 {
        // The default user config and socket can share this directory.
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
    } else {
        fs::create_dir_all(parent)?;
    }
    let tmp = parent.join(format!(".letmeaccess-{}.tmp", Uuid::new_v4()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let result = (|| {
        file.write_all(bytes)?;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.sync_all()?;
        if overwrite {
            fs::rename(&tmp, path)
        } else {
            fs::hard_link(&tmp, path)?;
            fs::remove_file(&tmp)
        }
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

pub fn sample_config_yaml(listen: &str, socket: &Path) -> String {
    let config = default_config(listen, socket);
    let yaml = serde_yaml_ng::to_string(&config).unwrap_or_else(|_| {
        panic!(
            "{}",
            t(
                "Sample config paths must be valid UTF-8",
                "示例配置路径须为有效的 UTF-8 文本",
            )
        )
    });
    tr_fmt!(
        "# Relative paths resolve from the config directory. Missing keys are generated on first startup.\n{yaml}\n\
        # Under users, add keys by username. Each key requires label and public_key.\n\
        # Set targets under each user to grant access, e.g. [demo, {{target: prod, username: ops}}]. Omit to deny all, or use ['*'] for all targets.\n\
        # Optional expires_at is a positive Unix timestamp in seconds. An expired exact grant overrides '*'.\n\
        # Under targets, set host and the verified host_key for each slug. Defaults are root and port 22.\n",
        "# 相对路径以配置文件所在目录为准。首次启动时自动生成缺失的密钥。\n{yaml}\n\
        # 在 users 下按用户名添加 keys，每个公钥需填写 label 和 public_key。\n\
        # 在每个用户下设置 targets 授权，例如 [demo, {{target: prod, username: ops}}]。省略时拒绝所有目标，['*'] 表示允许所有目标。\n\
        # 可选的 expires_at 是以秒为单位的正整数 Unix 时间戳。已过期的精确授权仍优先于 '*'。\n\
        # 在 targets 下按目标标识填写 host 和已核实的 host_key，默认使用 root 和端口 22。\n"
    )
}

pub fn default_config(listen: &str, socket: &Path) -> YamlConfig {
    YamlConfig {
        version: Version1,
        listen: listen.into(),
        host_key: "keys/ssh-host-ed25519".into(),
        client_key: "keys/ssh-client-ed25519".into(),
        socket: socket.into(),
        socket_mode: "0600".into(),
        users: BTreeMap::new(),
        targets: BTreeMap::new(),
    }
}
