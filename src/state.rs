use std::collections::HashMap;
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use russh::keys::ssh_key::public::KeyData;
use tokio::sync::Mutex;

use crate::config::{
    LoadedConfig, LoadedKey, LoadedTarget, load_config, save_loaded_config_atomic,
};
use crate::i18n::t;
use crate::keys::GatewayKeys;
use crate::protocol::{
    ErrorCode, GatewayKeyView, KeyView, StatusView, TargetTestResult, TargetView, UserSummary,
    VerifyResult,
};
use crate::{tr_fmt, upstream, validation};

mod sessions;
#[cfg(test)]
mod tests;
pub(crate) use sessions::SessionId;
pub use sessions::{ResolvedLogin, SessionGuard};

#[derive(Debug)]
pub struct StateError {
    pub code: ErrorCode,
    pub message: String,
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for StateError {}

impl StateError {
    fn invalid(message: String) -> Self {
        Self {
            code: ErrorCode::InvalidInput,
            message,
        }
    }

    fn config(error: anyhow::Error) -> Self {
        Self {
            code: ErrorCode::ConfigError,
            message: format!("{error:#}"),
        }
    }

    fn missing_target(slug: &str) -> Self {
        Self {
            code: ErrorCode::NotFound,
            message: tr_fmt!(
                "Target {slug} was not found. Check the target slug",
                "未找到目标 {slug}，请检查目标标识"
            ),
        }
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_else(|_| {
            panic!(
                "{}",
                t(
                    "System time is before the Unix epoch",
                    "系统时间早于 Unix 纪元",
                )
            )
        })
        .as_secs() as i64
}

struct Endpoints {
    listen: String,
    socket: PathBuf,
    socket_mode: u32,
}

struct ConfigSnapshot {
    config: LoadedConfig,
    loaded_at: i64,
    key_index: HashMap<String, HashMap<KeyData, usize>>,
}

impl ConfigSnapshot {
    fn new(config: LoadedConfig) -> Self {
        let key_index = config
            .users
            .iter()
            .map(|(username, keys)| {
                let index = keys
                    .iter()
                    .enumerate()
                    .map(|(i, key)| (key.key_data.clone(), i))
                    .collect();
                (username.clone(), index)
            })
            .collect();
        Self {
            config,
            loaded_at: now(),
            key_index,
        }
    }

    fn find_key(&self, username: &str, data: &KeyData) -> Option<&LoadedKey> {
        let index = *self.key_index.get(username)?.get(data)?;
        self.config.users.get(username)?.get(index)
    }
}

#[derive(Clone)]
pub struct GatewayState {
    config_path: PathBuf,
    keys: Arc<GatewayKeys>,
    endpoints: Arc<RwLock<Endpoints>>,
    snapshot: Arc<RwLock<Arc<ConfigSnapshot>>>,
    sessions: sessions::Sessions,
    writer: Arc<Mutex<()>>,
}

impl GatewayState {
    pub fn new(config_path: PathBuf, loaded: LoadedConfig, keys: Arc<GatewayKeys>) -> Self {
        let endpoints = Endpoints {
            listen: loaded.listen.clone(),
            socket: loaded.socket.clone(),
            socket_mode: loaded.socket_mode,
        };
        Self {
            config_path,
            keys,
            endpoints: Arc::new(RwLock::new(endpoints)),
            snapshot: Arc::new(RwLock::new(Arc::new(ConfigSnapshot::new(loaded)))),
            sessions: Default::default(),
            writer: Arc::new(Mutex::new(())),
        }
    }

    pub(crate) fn set_listener(&self, listen: String) {
        self.endpoints.write().unwrap().listen = listen;
    }

    pub(crate) fn set_socket(&self, path: PathBuf, mode: u32) {
        let mut endpoints = self.endpoints.write().unwrap();
        endpoints.socket = path;
        endpoints.socket_mode = mode;
    }

    fn config(&self) -> Arc<ConfigSnapshot> {
        self.snapshot.read().unwrap().clone()
    }

    pub fn status(&self) -> StatusView {
        let (snapshot, active_sessions) = {
            let snapshot = self.snapshot.read().unwrap();
            (snapshot.clone(), self.sessions.lock().unwrap().len())
        };
        let config = &snapshot.config;
        let endpoints = self.endpoints.read().unwrap();
        StatusView {
            version: env!("CARGO_PKG_VERSION").into(),
            pid: std::process::id(),
            listen: endpoints.listen.clone(),
            config_path: self.config_path.display().to_string(),
            socket_path: endpoints.socket.display().to_string(),
            socket_mode: format!("{:04o}", endpoints.socket_mode),
            gateway_key_fingerprint: self.keys.client_fingerprint.clone(),
            user_count: config.users.len(),
            key_count: config.users.values().map(Vec::len).sum(),
            target_count: config.targets.len(),
            active_sessions,
            loaded_at: snapshot.loaded_at,
        }
    }

    pub fn gateway_key(&self) -> GatewayKeyView {
        GatewayKeyView {
            public_key: self.keys.client_public_key.clone(),
            fingerprint: self.keys.client_fingerprint.clone(),
            algorithm: self.keys.client_algorithm.clone(),
        }
    }

    async fn update<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&Self) -> Result<(LoadedConfig, T), StateError> + Send + 'static,
    ) -> Result<T, StateError> {
        let lock = self.writer.clone().lock_owned().await;
        let state = self.clone();
        // 写盘和发布配置由同一个任务持锁完成，调用方断开也不会中断两步之间的操作。
        tokio::task::spawn_blocking(move || {
            let (config, result) = operation(&state)?;
            let next = Arc::new(ConfigSnapshot::new(config));
            // 与登记会话的锁顺序一致，发布配置和撤销旧授权不可分割。
            let (previous, handles) = {
                let mut current = state.snapshot.write().unwrap();
                let mut sessions = state.sessions.lock().unwrap();
                let handles = sessions::revoke_changed(&mut sessions, &current, &next);
                (std::mem::replace(&mut *current, next), handles)
            };
            drop(lock);
            sessions::disconnect(handles);
            drop(previous);
            Ok(result)
        })
        .await
        .map_err(|_| StateError {
            code: ErrorCode::Internal,
            message: tr_fmt!(
                "The task updating config file {} stopped unexpectedly. Check the gateway status",
                "更新配置 {} 的任务异常终止，请检查网关运行状态",
                self.config_path.display()
            ),
        })?
    }

    async fn edit<T: Send + 'static>(
        &self,
        edit: impl FnOnce(&mut LoadedConfig) -> Result<T, StateError> + Send + 'static,
    ) -> Result<T, StateError> {
        self.update(move |state| {
            let mut config = state.config().config.clone();
            let result = edit(&mut config)?;
            save_loaded_config_atomic(&state.config_path, &config).map_err(StateError::config)?;
            Ok((config, result))
        })
        .await
    }

    pub async fn reload(&self) -> Result<StatusView, StateError> {
        self.update(|state| {
            let config = load_config(&state.config_path).map_err(StateError::config)?;
            Ok((config, ()))
        })
        .await?;
        Ok(self.status())
    }

    pub fn list_users(&self) -> Vec<UserSummary> {
        self.config()
            .config
            .users
            .iter()
            .map(|(username, keys)| UserSummary {
                username: username.clone(),
                key_count: keys.len(),
            })
            .collect()
    }

    pub fn list_keys(&self, username: Option<&str>) -> Vec<KeyView> {
        self.config()
            .config
            .users
            .iter()
            .filter(|(name, _)| username.is_none_or(|user| user == *name))
            .flat_map(|(_, keys)| keys.iter().map(KeyView::from))
            .collect()
    }

    pub async fn add_key(
        &self,
        username: &str,
        label: &str,
        public_key: &str,
        id: Option<&str>,
    ) -> Result<KeyView, StateError> {
        validation::validate_ssh_username(username).map_err(StateError::invalid)?;
        let label = validation::validate_label(label).map_err(StateError::invalid)?;
        let key = validation::normalize_public_key(public_key).map_err(StateError::invalid)?;
        let id = match id {
            Some(id) if id.trim().is_empty() || id.contains(char::is_control) => {
                return Err(StateError::invalid(
                    t(
                        "Enter a nonempty public key ID without control characters",
                        "请填写非空的公钥 ID，并移除控制字符",
                    )
                    .into(),
                ));
            }
            Some(id) => id.to_owned(),
            None => key.default_id,
        };
        let entry = LoadedKey {
            username: username.into(),
            id,
            label,
            public_key: key.public_key,
            key_data: key.key.key_data().clone(),
            fingerprint: key.fingerprint,
            algorithm: key.algorithm,
            created_at: Some(now()),
        };
        self.edit(move |config| {
            let keys = config.users.entry(entry.username.clone()).or_default();
            if keys
                .iter()
                .any(|k| k.id == entry.id || k.public_key == entry.public_key)
            {
                return Err(StateError {
                    code: ErrorCode::Conflict,
                    message: tr_fmt!(
                        "User {} already has this public key or key ID. Check the key list",
                        "用户 {} 已登记相同的公钥或 ID，请检查公钥列表",
                        entry.username
                    ),
                });
            }
            let view = KeyView::from(&entry);
            keys.push(entry);
            Ok(view)
        })
        .await
    }

    pub async fn remove_key(&self, username: &str, key: &str) -> Result<KeyView, StateError> {
        validation::validate_ssh_username(username).map_err(StateError::invalid)?;
        let username = username.to_owned();
        let key = key.to_owned();
        self.edit(move |config| {
            let missing = || StateError {
                code: ErrorCode::NotFound,
                message: tr_fmt!(
                    "No matching public key for {username}. Check the username, key ID, or fingerprint",
                    "未找到用户 {username} 的公钥，请检查用户名、公钥 ID 或指纹"
                ),
            };
            let keys = config.users.get_mut(&username).ok_or_else(missing)?;
            let mut matches = keys
                .iter()
                .enumerate()
                .filter(|(_, k)| k.id == key || k.fingerprint == key);
            let (index, _) = matches.next().ok_or_else(missing)?;
            if matches.next().is_some() {
                return Err(StateError {
                    code: ErrorCode::Conflict,
                    message: tr_fmt!(
                        "A key ID for {username} matches another key's fingerprint. Use a unique ID or fingerprint",
                        "用户 {username} 的公钥 ID 与另一把公钥的指纹相同，请使用能唯一标识公钥的 ID 或指纹"
                    ),
                });
            }
            let removed = keys.remove(index);
            if keys.is_empty() {
                config.users.remove(&username);
            }
            Ok(KeyView::from(&removed))
        })
        .await
    }

    pub fn list_targets(&self) -> Vec<TargetView> {
        self.config()
            .config
            .targets
            .values()
            .map(TargetView::from)
            .collect()
    }

    pub async fn add_target(
        &self,
        slug: &str,
        host: &str,
        port: u16,
        username: &str,
        host_key: &str,
    ) -> Result<TargetView, StateError> {
        validation::validate_target_slug(slug).map_err(StateError::invalid)?;
        let key = validation::normalize_public_key(host_key).map_err(StateError::invalid)?;
        let target = LoadedTarget {
            slug: slug.into(),
            host: validation::validate_host(host).map_err(StateError::invalid)?,
            port: validation::validate_port(port).map_err(StateError::invalid)?,
            username: validation::validate_remote_username(username)
                .map_err(StateError::invalid)?,
            host_key: key.public_key,
            host_key_fingerprint: key.fingerprint,
            parsed_host_key: key.key.clone(),
            client_config: crate::config::client_config_for(&key.key.algorithm()),
        };
        self.edit(move |config| {
            if config.targets.contains_key(&target.slug) {
                return Err(StateError {
                    code: ErrorCode::Conflict,
                    message: tr_fmt!(
                        "Target {} already exists. Choose a different slug",
                        "目标 {} 已存在，请使用其他目标标识",
                        target.slug
                    ),
                });
            }
            let view = TargetView::from(&target);
            config.targets.insert(target.slug.clone(), target);
            Ok(view)
        })
        .await
    }

    pub async fn remove_target(&self, slug: &str) -> Result<TargetView, StateError> {
        validation::validate_target_slug(slug).map_err(StateError::invalid)?;
        let slug = slug.to_owned();
        self.edit(move |config| {
            let target = config
                .targets
                .remove(&slug)
                .ok_or_else(|| StateError::missing_target(&slug))?;
            Ok(TargetView::from(&target))
        })
        .await
    }

    pub async fn test_target(&self, slug: &str) -> Result<TargetTestResult, StateError> {
        let snapshot = self.config();
        let target = snapshot
            .config
            .targets
            .get(slug)
            .ok_or_else(|| StateError::missing_target(slug))?;
        let start = Instant::now();
        let result = upstream::test_target(self.keys.client_private_key(), target).await;
        let (host_key_fingerprint, message) = match result {
            Ok(fingerprint) => (
                Some(fingerprint),
                tr_fmt!(
                    "SSH authentication succeeded for target {slug}",
                    "已通过目标 {slug} 的 SSH 身份验证"
                ),
            ),
            Err(error) => (
                None,
                tr_fmt!(
                    "Failed to connect to target {slug}. {error:#}",
                    "连接目标 {slug} 失败。{error:#}"
                ),
            ),
        };
        Ok(TargetTestResult {
            slug: slug.into(),
            reachable: host_key_fingerprint.is_some(),
            host_key_fingerprint,
            duration_ms: start.elapsed().as_millis() as u64,
            message,
        })
    }

    pub fn verify(
        &self,
        username: &str,
        public_key: &str,
        target: Option<&str>,
    ) -> Result<VerifyResult, StateError> {
        validation::validate_ssh_username(username).map_err(StateError::invalid)?;
        if let Some(slug) = target {
            validation::validate_target_slug(slug).map_err(StateError::invalid)?;
        }
        let key = validation::normalize_public_key(public_key).map_err(StateError::invalid)?;
        let snapshot = self.config();
        let config = &snapshot.config;
        let registered = snapshot.find_key(username, key.key.key_data());
        let reason = if !config.users.contains_key(username) {
            Some(tr_fmt!(
                "User {username} is not registered. Check the username",
                "未登记用户 {username}，请检查用户名"
            ))
        } else if registered.is_none() {
            Some(tr_fmt!(
                "This public key is not registered for {username}. Check the key fingerprint",
                "用户 {username} 未登记此公钥，请检查公钥指纹"
            ))
        } else {
            target
                .filter(|slug| !config.targets.contains_key(*slug))
                .map(|slug| StateError::missing_target(slug).message)
        };
        Ok(VerifyResult {
            authorized: reason.is_none(),
            username: username.into(),
            target: target.map(str::to_owned),
            key_id: registered.map(|k| k.id.clone()),
            label: registered.map(|k| k.label.clone()),
            fingerprint: Some(key.fingerprint),
            reason,
        })
    }
}

impl From<&LoadedKey> for KeyView {
    fn from(key: &LoadedKey) -> Self {
        Self {
            username: key.username.clone(),
            id: key.id.clone(),
            label: key.label.clone(),
            public_key: key.public_key.clone(),
            fingerprint: key.fingerprint.clone(),
            algorithm: key.algorithm.clone(),
            created_at: key.created_at,
        }
    }
}

impl From<&LoadedTarget> for TargetView {
    fn from(target: &LoadedTarget) -> Self {
        Self {
            slug: target.slug.clone(),
            host: target.host.clone(),
            port: target.port,
            username: target.username.clone(),
            host_key: target.host_key.clone(),
            host_key_fingerprint: target.host_key_fingerprint.clone(),
        }
    }
}
