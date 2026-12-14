use std::collections::{HashMap, hash_map::Entry};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use russh::{Disconnect, keys::PublicKey, server};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::{ConfigSnapshot, GatewayState, LoadedKey, LoadedTarget, now};
use crate::config::ResolvedAccess;
use crate::i18n::t;
use crate::protocol::SessionView;

#[derive(Debug, Clone)]
pub struct ResolvedLogin {
    pub username: String,
    pub slug: String,
    pub key_id: String,
    pub target: LoadedTarget,
    pub remote_username: String,
    pub expires_at: Option<i64>,
}

pub(super) type Sessions = Arc<Mutex<HashMap<Uuid, ActiveSession>>>;

pub(super) struct ActiveSession {
    username: String,
    target: String,
    remote_username: String,
    expires_at: Option<i64>,
    key_id: String,
    peer_addr: Option<SocketAddr>,
    connected_at: i64,
    token: CancellationToken,
    handle: Option<server::Handle>,
}

impl ActiveSession {
    fn cancel(&mut self, handles: &mut Vec<server::Handle>) {
        self.token.cancel();
        if let Some(handle) = self.handle.take() {
            handles.push(handle);
        }
    }
}

#[derive(Clone)]
pub(crate) struct SessionId {
    registry: Sessions,
    expiry_notify: Arc<Notify>,
    id: Uuid,
}

impl SessionId {
    fn remove(&self) -> Option<ActiveSession> {
        let removed = self.registry.lock().unwrap().remove(&self.id);
        if removed
            .as_ref()
            .is_some_and(|session| session.expires_at.is_some())
        {
            self.expiry_notify.notify_one();
        }
        removed
    }

    pub(crate) fn disconnect(&self) {
        if let Some(handle) = self.remove().and_then(|s| s.handle) {
            disconnect(vec![handle]);
        }
    }
}

pub struct SessionGuard {
    pub(crate) session: SessionId,
    token: CancellationToken,
}

impl SessionGuard {
    pub fn token(&self) -> CancellationToken {
        self.token.clone()
    }

    pub fn attach_handle(&self, handle: server::Handle) {
        {
            let mut sessions = self.session.registry.lock().unwrap();
            if !self.token.is_cancelled()
                && let Some(session) = sessions.get_mut(&self.session.id)
            {
                session.handle = Some(handle);
                return;
            }
        }
        disconnect(vec![handle]);
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.session.remove();
        self.token.cancel();
    }
}

pub(super) fn disconnect(handles: Vec<server::Handle>) {
    if handles.is_empty() {
        return;
    }
    tokio::spawn(async move {
        for handle in handles {
            if handle
                .disconnect(
                    Disconnect::ByApplication,
                    t("Session ended", "会话已结束").into(),
                    String::new(),
                )
                .await
                .is_err()
            {
                tracing::debug!(event = "ssh_client_already_disconnected");
            }
        }
    });
}

impl ConfigSnapshot {
    fn key_by_id(&self, username: &str, id: &str) -> Option<&LoadedKey> {
        self.config
            .users
            .get(username)?
            .keys
            .iter()
            .find(|key| key.id == id)
    }

    fn authorized_target(
        &self,
        username: &str,
        slug: &str,
    ) -> Option<(&LoadedTarget, ResolvedAccess<'_>)> {
        let target = self.config.targets.get(slug)?;
        let user = self.config.users.get(username)?;
        Some((target, user.resolve_access(target, now()).ok()?))
    }

    fn authorized_login(
        &self,
        login: &str,
        public_key: &PublicKey,
    ) -> Option<(&LoadedKey, &LoadedTarget, ResolvedAccess<'_>)> {
        let (username, slug) = login.split_once(':')?;
        if username.is_empty() || slug.is_empty() || slug.contains(':') {
            return None;
        }
        let key = self.find_key(username, public_key.key_data())?;
        let (target, access) = self.authorized_target(username, slug)?;
        Some((key, target, access))
    }
}

pub(super) fn revoke_changed(
    sessions: &mut HashMap<Uuid, ActiveSession>,
    current: &ConfigSnapshot,
    next: &ConfigSnapshot,
    expiry_notify: &Notify,
) -> Vec<server::Handle> {
    let mut handles = Vec::new();
    sessions.retain(|_, session| {
        if let Some((target, access)) = next.authorized_target(&session.username, &session.target)
            && current.config.targets.get(&session.target) == Some(target)
            && access.remote_username == session.remote_username
            && current
                .key_by_id(&session.username, &session.key_id)
                .and_then(|key| next.find_key(&session.username, &key.key_data))
                .is_some_and(|key| key.id == session.key_id)
        {
            if session.expires_at != access.expires_at {
                session.expires_at = access.expires_at;
                expiry_notify.notify_one();
            }
            return true;
        }
        if session.expires_at.is_some() {
            expiry_notify.notify_one();
        }
        session.cancel(&mut handles);
        false
    });
    handles
}

impl GatewayState {
    pub fn is_authorized_key(&self, login: &str, public_key: &PublicKey) -> bool {
        self.config().authorized_login(login, public_key).is_some()
    }

    pub fn resolve_login(&self, login: &str, public_key: &PublicKey) -> Option<ResolvedLogin> {
        let snapshot = self.config();
        let (key, target, access) = snapshot.authorized_login(login, public_key)?;
        Some(ResolvedLogin {
            username: key.username.clone(),
            slug: target.slug.clone(),
            key_id: key.id.clone(),
            target: target.clone(),
            remote_username: access.remote_username.to_owned(),
            expires_at: access.expires_at,
        })
    }

    pub fn register_session(
        &self,
        login: ResolvedLogin,
        peer_addr: Option<SocketAddr>,
    ) -> SessionGuard {
        self.register_checked(login, peer_addr, None)
    }

    pub(crate) fn register_checked(
        &self,
        login: ResolvedLogin,
        peer_addr: Option<SocketAddr>,
        public_key: Option<&PublicKey>,
    ) -> SessionGuard {
        let guard = self.prepare_session();
        self.register_guard(&guard, login, peer_addr, public_key);
        guard
    }

    pub(crate) fn prepare_session(&self) -> SessionGuard {
        SessionGuard {
            session: SessionId {
                registry: self.sessions.clone(),
                expiry_notify: self.expiry_notify.clone(),
                id: Uuid::new_v4(),
            },
            token: CancellationToken::new(),
        }
    }

    pub(crate) fn register_guard(
        &self,
        guard: &SessionGuard,
        login: ResolvedLogin,
        peer_addr: Option<SocketAddr>,
        public_key: Option<&PublicKey>,
    ) {
        // 一直持有配置读锁到登记完成，防止重载在校验和登记之间撤销授权。
        let snapshot = self.snapshot.read().unwrap();
        let registered = match public_key {
            Some(key) => snapshot.find_key(&login.username, key.key_data()),
            None => snapshot.key_by_id(&login.username, &login.key_id),
        };
        let Some((_, access)) = snapshot
            .authorized_target(&login.username, &login.slug)
            .filter(|(target, access)| {
                *target == &login.target
                    && access.remote_username == login.remote_username
                    && registered.is_some_and(|key| key.id == login.key_id)
            })
        else {
            guard.token.cancel();
            return;
        };
        let session = ActiveSession {
            username: login.username,
            target: login.slug,
            remote_username: login.remote_username,
            expires_at: access.expires_at,
            key_id: login.key_id,
            peer_addr,
            connected_at: now(),
            token: guard.token(),
            handle: None,
        };
        let mut sessions = self.sessions.lock().unwrap();
        if !guard.token.is_cancelled() {
            sessions.insert(guard.session.id, session);
            if access.expires_at.is_some() {
                self.expiry_notify.notify_one();
            }
        }
    }

    pub fn list_sessions(&self) -> Vec<SessionView> {
        let mut views: Vec<_> = self
            .sessions
            .lock()
            .unwrap()
            .iter()
            .map(|(id, session)| SessionView {
                id: id.to_string(),
                username: session.username.clone(),
                target: session.target.clone(),
                remote_username: Some(session.remote_username.clone()),
                expires_at: session.expires_at,
                key_id: session.key_id.clone(),
                peer_addr: session.peer_addr.map(|addr| addr.to_string()),
                connected_at: session.connected_at,
            })
            .collect();
        views.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        views
    }

    /// Remove due sessions atomically, then cancel their channels and SSH connections.
    pub fn kick_expired(&self) -> usize {
        let mut sessions = self.sessions.lock().unwrap();
        let timestamp = now();
        let expired: Vec<_> = sessions
            .extract_if(|_, session| session.expires_at.is_some_and(|expiry| expiry <= timestamp))
            .collect();
        drop(sessions);
        let count = expired.len();
        let mut handles = Vec::new();
        for (_, mut session) in expired {
            session.cancel(&mut handles);
        }
        disconnect(handles);
        count
    }

    /// Wait for the next deadline or a schedule change. No timer runs while idle.
    pub async fn run_expiry_watcher(&self, shutdown: CancellationToken) {
        loop {
            let earliest = self
                .sessions
                .lock()
                .unwrap()
                .values()
                .filter_map(|session| session.expires_at)
                .min();
            let wait = async {
                let Some(expiry) = earliest else {
                    return std::future::pending().await;
                };
                let deadline = Duration::from_secs(expiry as u64);
                let elapsed = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default();
                tokio::time::sleep(deadline.saturating_sub(elapsed)).await;
            };
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = self.expiry_notify.notified() => {},
                _ = wait => {},
            }
            self.kick_expired();
        }
    }

    pub fn kick_sessions(
        &self,
        session_id: Option<&str>,
        username: Option<&str>,
        target: Option<&str>,
    ) -> Vec<String> {
        let Ok(id) = session_id.map(Uuid::parse_str).transpose() else {
            return Vec::new();
        };
        let matches = |session: &ActiveSession| {
            username.is_none_or(|u| u == session.username)
                && target.is_none_or(|t| t == session.target)
        };
        let mut kicked = Vec::new();
        let mut handles = Vec::new();
        {
            let mut sessions = self.sessions.lock().unwrap();
            if let Some(id) = id {
                if let Entry::Occupied(entry) = sessions.entry(id)
                    && matches(entry.get())
                {
                    entry.remove().cancel(&mut handles);
                    kicked.push(id);
                }
            } else {
                sessions.retain(|id, session| {
                    if !matches(session) {
                        return true;
                    }
                    session.cancel(&mut handles);
                    kicked.push(*id);
                    false
                });
            }
        }
        if !kicked.is_empty() {
            self.expiry_notify.notify_one();
        }
        disconnect(handles);
        kicked.sort_unstable();
        kicked.into_iter().map(|id| id.to_string()).collect()
    }
}
