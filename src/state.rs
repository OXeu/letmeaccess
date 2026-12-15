use arc_swap::ArcSwap;
use std::fmt;
use std::fs::File;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use russh::keys::ssh_key::public::KeyData;
use tokio::sync::Mutex;

use crate::config::LoadedUser;
use crate::config::{
    AccessDenial, LoadedConfig, LoadedGrant, LoadedKey, LoadedTarget, load_config, save_loaded,
};
use crate::i18n::t;
use crate::keys::GatewayKeys;
use crate::protocol::{
    AccessGrantView, ErrorCode, GatewayKeyView, KeyView, StatusView, TargetGrantView,
    TargetTestResult, TargetView, UserSummary, VerifyResult,
};
use crate::{upstream, validation};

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

impl From<String> for StateError {
    fn from(message: String) -> Self {
        Self {
            code: ErrorCode::InvalidInput,
            message,
        }
    }
}
impl StateError {
    fn missing(message: String) -> Self {
        Self {
            message,
            code: ErrorCode::NotFound,
        }
    }
    fn conflict(message: String) -> Self {
        Self {
            message,
            code: ErrorCode::Conflict,
        }
    }
    fn config(error: anyhow::Error) -> Self {
        Self {
            code: ErrorCode::ConfigError,
            message: format!("{error:#}"),
        }
    }

    fn missing_target(slug: &str) -> Self {
        Self::missing(msg::missing_target(slug))
    }
}

fn access_targets(username: &str, targets: &[String]) -> Result<Vec<String>, StateError> {
    validation::validate_ssh_username(username)?;
    if targets.is_empty() {
        return Err(StateError::from(
            t("Specify at least one target", "请至少指定一个目标").to_owned(),
        ));
    }
    let mut seen = std::collections::HashSet::new();
    let mut patterns = Vec::new();
    for target in targets {
        validation::validate_target_pattern(target)?;
        if seen.insert(target) {
            patterns.push(target.clone());
        }
    }
    Ok(patterns)
}

pub(crate) fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_else(|_| panic!("{}", msg::clock()))
        .as_secs() as i64
}

struct Endpoints {
    listen: String,
    socket: PathBuf,
    socket_mode: u32,
}

enum Change {
    User(Arc<str>),
    Target(Arc<str>),
    Reload,
}

struct ConfigSnapshot {
    config: LoadedConfig,
    loaded_at: i64,
    key_count: usize,
}

impl ConfigSnapshot {
    fn new(config: LoadedConfig) -> Self {
        let key_count = config.users.values().map(|u| u.keys.len()).sum();
        Self {
            config,
            key_count,
            loaded_at: now(),
        }
    }

    fn users(&self, name: Option<&str>) -> impl Iterator<Item = (&Arc<str>, &Arc<LoadedUser>)> {
        use std::ops::Bound::*;
        let bounds = name.map_or((Unbounded, Unbounded), |n| (Included(n), Included(n)));
        self.config.users.range::<str, _>(bounds)
    }

    fn find_key(&self, username: &str, data: &KeyData) -> Option<&Arc<LoadedKey>> {
        self.config.users.get(username)?.find(data)
    }
}

#[derive(Clone)]
pub struct GatewayState {
    config_path: PathBuf,
    keys: Arc<GatewayKeys>,
    endpoints: Arc<RwLock<Endpoints>>,
    snapshot: Arc<ArcSwap<ConfigSnapshot>>,
    sessions: sessions::Sessions,
    writer: Arc<Mutex<Option<(File, Instant)>>>,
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
            snapshot: Arc::new(ArcSwap::from_pointee(ConfigSnapshot::new(loaded))),
            sessions: Default::default(),
            writer: Default::default(),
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

    fn config(&self) -> arc_swap::Guard<Arc<ConfigSnapshot>> {
        self.snapshot.load()
    }

    pub fn status(&self) -> StatusView {
        let sessions = self.sessions.lock().unwrap();
        let snapshot = self.config();
        let active_sessions = sessions.active.len();
        drop(sessions);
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
            key_count: snapshot.key_count,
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

    // Serialize the rename and publication even if the requesting client disconnects.
    async fn edit<T: Send + 'static>(
        &self,
        change: Change,
        apply: impl FnOnce(&mut LoadedConfig) -> Result<T, StateError> + Send + 'static,
    ) -> Result<T, StateError> {
        let mut pending = self.writer.clone().lock_owned().await;
        let state = self.clone();
        tokio::task::spawn_blocking(move || {
            let current = state.config();
            let mut config = match change {
                Change::Reload => load_config(&state.config_path).map_err(StateError::config)?,
                _ => current.config.clone(),
            };
            let result = apply(&mut config)?;
            if !matches!(change, Change::Reload) {
                let file =
                    save_loaded(&state.config_path, &config, false).map_err(StateError::config)?;
                if pending.replace((file, Instant::now())).is_none() {
                    let state = state.clone();
                    tokio::spawn(async move { state.sync(true).await });
                }
            }
            let next = Arc::new(ConfigSnapshot::new(config));
            let mut sessions = state.sessions.lock().unwrap();
            state.snapshot.store(next.clone());
            sessions.revoke_changed(&change, &current, &next);
            Ok(result)
        })
        .await
        .map_err(|_| StateError {
            code: ErrorCode::Internal,
            message: msg::update(self.config_path.display()),
        })?
    }

    async fn sync(&self, debounce: bool) {
        loop {
            let mut pending = self.writer.clone().lock_owned().await;
            let Some((_, last)) = *pending else { return };
            if debounce && let Some(delay) = Duration::from_millis(50).checked_sub(last.elapsed()) {
                drop(pending);
                tokio::time::sleep(delay).await;
                continue;
            }
            let path = self.config_path.clone();
            let result = tokio::task::spawn_blocking(move || {
                let (file, _) = pending.take().unwrap();
                file.sync_all()?;
                let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
                File::open(parent.unwrap_or_else(|| std::path::Path::new(".")))?.sync_all()
            })
            .await;
            if !matches!(result, Ok(Ok(()))) {
                tracing::error!(event = "config_sync_failed", ?result);
            }
            return;
        }
    }

    /// Wait for any in-flight rename and sync the latest file and directory.
    pub async fn flush_sync(&self) {
        self.sync(false).await;
    }

    pub async fn reload(&self) -> Result<StatusView, StateError> {
        self.edit(Change::Reload, |_| Ok(())).await?;
        Ok(self.status())
    }

    async fn edit_user<T: Send + 'static>(
        &self,
        name: &str,
        apply: impl FnOnce(&str, &mut LoadedUser, bool) -> Result<T, StateError> + Send + 'static,
    ) -> Result<T, StateError> {
        let name: Arc<str> = name.into();
        self.edit(Change::User(name.clone()), move |config| {
            let exists = config.users.contains_key(&name);
            let user = Arc::make_mut(config.users.entry(name.clone()).or_default());
            let value = apply(&name, user, exists)?;
            if user.is_empty() {
                config.users.remove(&name);
            }
            Ok(value)
        })
        .await
    }

    pub fn list_users(&self) -> Vec<UserSummary> {
        self.config()
            .config
            .users
            .iter()
            .map(|(username, user)| UserSummary {
                username: username.to_string(),
                key_count: user.keys.len(),
                target_count: user.targets.len(),
                targets: user
                    .targets
                    .iter()
                    .map(|(target, grant)| TargetGrantView {
                        target: target.clone(),
                        remote_username: grant.username.clone(),
                        expires_at: grant.expires_at,
                    })
                    .collect(),
            })
            .collect()
    }

    pub fn list_keys(&self, username: Option<&str>) -> Vec<KeyView> {
        self.config()
            .users(username)
            .flat_map(|(_, user)| user.keys.iter().map(|k| k.view.clone()))
            .collect()
    }

    pub async fn add_key(
        &self,
        username: &str,
        label: &str,
        public_key: &str,
        id: Option<&str>,
    ) -> Result<KeyView, StateError> {
        validation::validate_ssh_username(username)?;
        let label = validation::validate_label(label)?;
        let key = validation::normalize_public_key(public_key)?;
        if id.is_some_and(|id| id.trim().is_empty() || id.contains(char::is_control)) {
            return Err(msg::invalid_id().to_owned().into());
        }
        let id = id.unwrap_or(&key.default_id).to_owned();
        let entry = LoadedKey::new(username, id, label, key, Some(now()));
        self.edit_user(username, move |_, user, _| {
            if user.index.contains_key(&entry.key_data)
                || user.keys.iter().any(|k| k.id == entry.id)
            {
                return Err(StateError::conflict(msg::duplicate_key(&entry.username)));
            }
            let view = entry.view.clone();
            Arc::make_mut(&mut user.index).insert(entry.key_data.clone(), user.keys.len());
            Arc::make_mut(&mut user.keys).push(Arc::new(entry));
            Ok(view)
        })
        .await
    }

    pub async fn remove_key(&self, username: &str, key: &str) -> Result<KeyView, StateError> {
        validation::validate_ssh_username(username)?;
        let key = key.to_owned();
        self.edit_user(username, move |username, user, _| {
            let missing = || StateError::missing(msg::missing_key(username));
            let mut matches = user
                .keys
                .iter()
                .enumerate()
                .filter(|(_, k)| k.id == key || k.fingerprint == key);
            let (index, _) = matches.next().ok_or_else(missing)?;
            if matches.next().is_some() {
                return Err(StateError::conflict(msg::ambiguous_id(username)));
            }
            let removed = Arc::make_mut(&mut user.keys).remove(index);
            let lookup = Arc::make_mut(&mut user.index);
            lookup.remove(&removed.key_data);
            for (i, k) in user.keys.iter().enumerate().skip(index) {
                *lookup.get_mut(&k.key_data).unwrap() = i;
            }

            Ok(removed.view.clone())
        })
        .await
    }

    pub fn list_access(&self, username: Option<&str>) -> Vec<AccessGrantView> {
        self.config()
            .users(username)
            .flat_map(|(name, user)| {
                user.targets.iter().map(|(target, grant)| AccessGrantView {
                    username: name.to_string(),
                    target: target.clone(),
                    remote_username: grant.username.clone(),
                    expires_at: grant.expires_at,
                })
            })
            .collect()
    }

    pub async fn grant_access(
        &self,
        username: &str,
        targets: &[String],
        remote_username: Option<&str>,
        expires_at: Option<i64>,
    ) -> Result<Vec<AccessGrantView>, StateError> {
        let targets = access_targets(username, targets)?;
        let username_override = remote_username
            .map(validation::validate_remote_username)
            .transpose()?;
        self.change_access(
            username,
            targets,
            Some(LoadedGrant {
                username: username_override,
                expires_at,
            }),
        )
        .await
    }

    pub async fn revoke_access(
        &self,
        username: &str,
        targets: &[String],
    ) -> Result<Vec<AccessGrantView>, StateError> {
        self.change_access(username, access_targets(username, targets)?, None)
            .await
    }

    async fn change_access(
        &self,
        username: &str,
        targets: Vec<String>,
        grant: Option<LoadedGrant>,
    ) -> Result<Vec<AccessGrantView>, StateError> {
        self.edit_user(username, move |username, user, exists| {
            if let Some(LoadedGrant {
                expires_at: Some(expiry),
                ..
            }) = &grant
                && *expiry <= now()
            {
                return Err(msg::past_expiry().to_owned().into());
            }
            if !exists && grant.is_none() {
                return Err(StateError::missing(msg::missing_user(username)));
            }
            let mut grants = Vec::with_capacity(targets.len());
            for target in targets {
                let value = if let Some(value) = &grant {
                    user.targets.insert(target.clone(), value.clone());
                    value.clone()
                } else {
                    user.targets
                        .remove(&target)
                        .ok_or_else(|| StateError::missing(msg::missing_grant(username, &target)))?
                };
                grants.push(AccessGrantView {
                    username: username.to_string(),
                    target,
                    remote_username: value.username,
                    expires_at: value.expires_at,
                });
            }

            Ok(grants)
        })
        .await
    }

    pub fn list_targets(&self) -> Vec<TargetView> {
        self.config()
            .config
            .targets
            .values()
            .map(|t| t.view.clone())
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
        validation::validate_target_slug(slug)?;
        let key = validation::normalize_public_key(host_key)?;
        let target = LoadedTarget::new(
            slug,
            validation::validate_host(host)?,
            validation::validate_port(port)?,
            validation::validate_remote_username(username)?,
            key,
        );
        self.edit(Change::Target(slug.into()), move |config| {
            if config.targets.contains_key(target.slug.as_str()) {
                return Err(StateError::conflict(msg::duplicate_target(&target.slug)));
            }
            let view = target.view.clone();
            config
                .targets
                .insert(target.slug.as_str().into(), Arc::new(target));
            Ok(view)
        })
        .await
    }

    pub async fn remove_target(&self, slug: &str) -> Result<TargetView, StateError> {
        validation::validate_target_slug(slug)?;
        let slug: Arc<str> = slug.into();
        self.edit(Change::Target(slug.clone()), move |config| {
            let target = config
                .targets
                .remove(&slug)
                .ok_or_else(|| StateError::missing_target(&slug))?;
            Ok(target.view.clone())
        })
        .await
    }

    pub async fn test_target(&self, slug: &str) -> Result<TargetTestResult, StateError> {
        let target = self
            .config()
            .config
            .targets
            .get(slug)
            .cloned()
            .ok_or_else(|| StateError::missing_target(slug))?;
        let start = Instant::now();
        let result = upstream::test_target(self.keys.client_private_key(), &target).await;
        let (host_key_fingerprint, message) = match result {
            Ok(fingerprint) => (Some(fingerprint), msg::authenticated(slug)),
            Err(error) => (None, msg::connect_failed(slug, &error)),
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
        validation::validate_ssh_username(username)?;
        if let Some(slug) = target {
            validation::validate_target_slug(slug)?;
        }
        let key = validation::normalize_public_key(public_key)?;
        let snapshot = self.config();
        let config = &snapshot.config;
        let registered = snapshot.find_key(username, key.key.key_data());
        let mut remote_username = None;
        let mut expires_at = None;
        let reason = match (config.users.get(username), registered, target) {
            (None, _, _) => Some(msg::unknown_user(username)),
            (_, None, _) => Some(msg::unknown_key(username)),
            (_, _, None) => None,
            (Some(user), _, Some(slug)) => match config.targets.get(slug) {
                None => Some(StateError::missing_target(slug).message),
                Some(target) => match user.resolve_access(target, now()) {
                    Ok(access) => {
                        remote_username = Some(access.remote_username.to_owned());
                        expires_at = access.expires_at;
                        None
                    }
                    Err(AccessDenial::NotGranted) => Some(msg::denied(username, slug)),
                    Err(AccessDenial::Expired(_)) => Some(msg::expired(slug, username)),
                },
            },
        };
        Ok(VerifyResult {
            authorized: reason.is_none(),
            username: username.into(),
            target: target.map(str::to_owned),
            remote_username,
            expires_at,
            key_id: registered.map(|k| k.id.clone()),
            label: registered.map(|k| k.label.clone()),
            fingerprint: Some(key.fingerprint),
            reason,
        })
    }
}

messages! {
    missing_target(slug) => "Target {slug} was not found. Check the target slug", "未找到目标 {slug}，请检查目标标识";
    clock => "System time is before the Unix epoch", "系统时间早于 Unix 纪元";
    update(path) => "The task updating config file {path} stopped unexpectedly. Check the gateway status", "更新配置 {path} 的任务异常终止，请检查网关运行状态";
    invalid_id => "Enter a nonempty public key ID without control characters", "请填写非空的公钥 ID，并移除控制字符";
    duplicate_key(username) => "User {username} already has this public key or key ID. Check the key list", "用户 {username} 已登记相同的公钥或 ID，请检查公钥列表";
    missing_key(username) => "No matching public key for {username}. Check the username, key ID, or fingerprint", "未找到用户 {username} 的公钥，请检查用户名、公钥 ID 或指纹";
    ambiguous_id(username) => "A key ID for {username} matches another key's fingerprint. Use a unique ID or fingerprint", "用户 {username} 的公钥 ID 与另一把公钥的指纹相同，请使用能唯一标识公钥的 ID 或指纹";
    past_expiry => "Grant expiry must be in the future", "授权到期时间必须晚于当前时间";
    missing_user(username) => "User {username} was not found", "未找到用户 {username}";
    missing_grant(username, target) => "User {username} has no grant for target {target}", "用户 {username} 没有目标 {target} 的授权";
    duplicate_target(slug) => "Target {slug} already exists. Choose a different slug", "目标 {slug} 已存在，请使用其他目标标识";
    authenticated(slug) => "SSH authentication succeeded for target {slug}", "已通过目标 {slug} 的 SSH 身份验证";
    connect_failed(slug, error) => "Failed to connect to target {slug}. {error:#}", "连接目标 {slug} 失败。{error:#}";
    unknown_user(username) => "User {username} is not registered. Check the username", "未登记用户 {username}，请检查用户名";
    unknown_key(username) => "This public key is not registered for {username}. Check the key fingerprint", "用户 {username} 未登记此公钥，请检查公钥指纹";
    denied(username, slug) => "User {username} is not authorized to access target {slug}", "用户 {username} 无权访问目标 {slug}";
    expired(slug, username) => "Access to target {slug} for {username} has expired", "用户 {username} 对目标 {slug} 的授权已过期";
}
