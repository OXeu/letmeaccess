use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use russh::{Disconnect, keys::PublicKey, server};
use rustc_hash::{FxHashMap, FxHashSet};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::{Change, ConfigSnapshot, GatewayState, LoadedKey, LoadedTarget, now};
use crate::i18n::t;
use crate::protocol::SessionView;

#[derive(Debug, Clone)]
pub struct ResolvedLogin {
    pub username: Arc<str>,
    pub slug: Arc<str>,
    pub key_id: Arc<str>,
    pub target: Arc<LoadedTarget>,
    pub remote_username: Arc<str>,
    pub expires_at: Option<i64>,
    key: Arc<LoadedKey>,
}

impl ResolvedLogin {
    fn recheck(&mut self, snapshot: &ConfigSnapshot, keys_unchanged: bool) -> bool {
        let Some(user) = snapshot.config.users.get(&self.username) else {
            return false;
        };
        if !keys_unchanged
            && !user
                .find(&self.key.key_data)
                .is_some_and(|key| key.id == *self.key_id)
        {
            return false;
        }
        let Some(target) = snapshot.config.targets.get(&self.slug) else {
            return false;
        };
        if !Arc::ptr_eq(target, &self.target) && *target != self.target {
            return false;
        }
        let Ok(access) = user.resolve_access(target, now()) else {
            return false;
        };
        if access.remote_username != &*self.remote_username {
            return false;
        }
        self.expires_at = access.expires_at;
        true
    }
}

type Index = FxHashMap<Arc<str>, FxHashSet<Uuid>>;
pub(super) type Sessions = Arc<Mutex<SessionRegistry>>;

fn indexed(index: &Index, name: &str) -> Vec<Uuid> {
    index.get(name).into_iter().flatten().copied().collect()
}

#[derive(Default)]
pub(super) struct SessionRegistry {
    pub(super) active: FxHashMap<Uuid, ActiveSession>,
    by_user: Index,
    by_target: Index,
    expiries: BTreeSet<(i64, Uuid)>,
    reschedule: Arc<Notify>,
}

pub(super) struct ActiveSession {
    login: ResolvedLogin,
    peer_addr: Option<SocketAddr>,
    connected_at: i64,
    token: CancellationToken,
    handle: Option<server::Handle>,
}

fn disconnect(handle: server::Handle) {
    tokio::spawn(async move {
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
    });
}

impl SessionRegistry {
    fn insert(&mut self, id: Uuid, session: ActiveSession) {
        let login = &session.login;
        self.by_user
            .entry(login.username.clone())
            .or_default()
            .insert(id);
        self.by_target
            .entry(login.slug.clone())
            .or_default()
            .insert(id);
        if let Some(time) = login.expires_at {
            self.expiries.insert((time, id));
            self.reschedule.notify_one();
        }
        self.active.insert(id, session);
    }

    fn remove(&mut self, id: Uuid, kick: bool) {
        let Some(session) = self.active.remove(&id) else {
            return;
        };
        let login = session.login;
        for (index, name) in [
            (&mut self.by_user, login.username),
            (&mut self.by_target, login.slug),
        ] {
            let ids = index.get_mut(&name).unwrap();
            ids.remove(&id);
            if ids.is_empty() {
                index.remove(&name);
            }
        }
        if let Some(time) = login.expires_at {
            self.expiries.remove(&(time, id));
            self.reschedule.notify_one();
        }
        session.token.cancel();
        if kick && let Some(handle) = session.handle {
            disconnect(handle);
        }
    }

    fn expire(&mut self) -> usize {
        if self.expiries.is_empty() {
            return 0;
        }
        let timestamp = now();
        let mut count = 0;
        while let Some(&(expiry, id)) = self.expiries.first()
            && expiry <= timestamp
        {
            self.remove(id, true);
            count += 1;
        }
        count
    }

    pub(super) fn revoke_changed(
        &mut self,
        change: &Change,
        current: &ConfigSnapshot,
        next: &ConfigSnapshot,
    ) {
        // A local edit touches exactly one indexed bucket. Reload can change
        // every record; in that case visit each active session once.
        let (affected, keys_unchanged) = match change {
            Change::User(name) => {
                let users = current
                    .config
                    .users
                    .get(name)
                    .zip(next.config.users.get(name));
                let shared = users.is_some_and(|(a, b)| Arc::ptr_eq(&a.index, &b.index));
                (indexed(&self.by_user, name), shared)
            }
            Change::Target(name) => (indexed(&self.by_target, name), true),
            Change::Reload => (self.active.keys().copied().collect(), false),
        };
        for id in affected {
            let login = &mut self.active.get_mut(&id).unwrap().login;
            let old = login.expires_at;
            if !login.recheck(next, keys_unchanged) {
                self.remove(id, true);
            } else if old != login.expires_at {
                self.reschedule.notify_one();
                if let Some(time) = old {
                    self.expiries.remove(&(time, id));
                }
                if let Some(time) = login.expires_at {
                    self.expiries.insert((time, id));
                }
            }
        }
        self.expire();
    }
}

#[derive(Clone)]
pub(crate) struct SessionId {
    registry: Sessions,
    id: Uuid,
}

impl SessionId {
    pub(crate) fn disconnect(&self) {
        self.registry.lock().unwrap().remove(self.id, true);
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
        let mut sessions = self.session.registry.lock().unwrap();
        if !self.token.is_cancelled()
            && let Some(session) = sessions.active.get_mut(&self.session.id)
        {
            session.handle = Some(handle);
        } else {
            disconnect(handle);
        }
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.session
            .registry
            .lock()
            .unwrap()
            .remove(self.session.id, false);
        self.token.cancel();
    }
}

impl GatewayState {
    pub fn is_authorized_key(&self, login: &str, public_key: &PublicKey) -> bool {
        let Some((name, slug)) = login.split_once(':') else {
            return false;
        };
        let snapshot = self.config();
        let config = &snapshot.config;
        matches!((config.users.get(name),config.targets.get(slug)),(Some(user),Some(target))
            if user.find(public_key.key_data()).is_some() && user.resolve_access(target,now()).is_ok())
    }

    pub fn resolve_login(&self, login: &str, public_key: &PublicKey) -> Option<ResolvedLogin> {
        let (name, slug) = login.split_once(':')?;
        let snapshot = self.config();
        let (username, user) = snapshot.config.users.get_key_value(name)?;
        let (slug, target) = snapshot.config.targets.get_key_value(slug)?;
        let key = user.find(public_key.key_data())?;
        let access = user.resolve_access(target, now()).ok()?;
        Some(ResolvedLogin {
            username: username.clone(),
            slug: slug.clone(),
            key_id: key.id.as_str().into(),
            target: target.clone(),
            remote_username: access.remote_username.into(),
            expires_at: access.expires_at,
            key: key.clone(),
        })
    }

    pub fn register_session(&self, login: ResolvedLogin, peer: Option<SocketAddr>) -> SessionGuard {
        self.register_checked(login, peer, None)
    }

    pub(crate) fn register_checked(
        &self,
        login: ResolvedLogin,
        peer: Option<SocketAddr>,
        key: Option<&PublicKey>,
    ) -> SessionGuard {
        let guard = self.prepare_session();
        self.register_guard(&guard, login, peer, key);
        guard
    }

    pub(crate) fn prepare_session(&self) -> SessionGuard {
        SessionGuard {
            session: SessionId {
                registry: self.sessions.clone(),
                id: Uuid::new_v4(),
            },
            token: CancellationToken::new(),
        }
    }

    pub(crate) fn register_guard(
        &self,
        guard: &SessionGuard,
        mut login: ResolvedLogin,
        peer_addr: Option<SocketAddr>,
        key: Option<&PublicKey>,
    ) {
        // Publication holds this same lock. Always load the snapshot after locking.
        let mut sessions = self.sessions.lock().unwrap();
        if guard.token.is_cancelled()
            || key.is_some_and(|k| k.key_data() != &login.key.key_data)
            || !login.recheck(&self.config(), false)
        {
            guard.token.cancel();
            return;
        }
        sessions.insert(
            guard.session.id,
            ActiveSession {
                login,
                peer_addr,
                connected_at: now(),
                token: guard.token(),
                handle: None,
            },
        );
    }

    pub fn list_sessions(&self) -> Vec<SessionView> {
        let mut views: Vec<_> = self
            .sessions
            .lock()
            .unwrap()
            .active
            .iter()
            .map(|(id, s)| SessionView {
                id: id.to_string(),
                username: s.login.username.to_string(),
                target: s.login.slug.to_string(),
                remote_username: Some(s.login.remote_username.to_string()),
                expires_at: s.login.expires_at,
                key_id: s.login.key_id.to_string(),
                peer_addr: s.peer_addr.map(|addr| addr.to_string()),
                connected_at: s.connected_at,
            })
            .collect();
        views.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        views
    }

    pub fn kick_expired(&self) -> usize {
        self.sessions.lock().unwrap().expire()
    }

    pub async fn run_expiry_watcher(&self, shutdown: CancellationToken) {
        let reschedule = self.sessions.lock().unwrap().reschedule.clone();
        loop {
            let next = self.sessions.lock().unwrap().expiries.first().copied();
            let wait = async {
                let Some((expiry, _)) = next else {
                    return std::future::pending().await;
                };
                let elapsed = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default();
                tokio::time::sleep(Duration::from_secs(expiry as u64).saturating_sub(elapsed))
                    .await;
            };
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = reschedule.notified() => continue,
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
        let mut sessions = self.sessions.lock().unwrap();
        let mut ids: Vec<_> = if let Some(id) = session_id {
            Uuid::parse_str(id).into_iter().collect()
        } else if let Some(name) = username {
            indexed(&sessions.by_user, name)
        } else if let Some(slug) = target {
            indexed(&sessions.by_target, slug)
        } else {
            sessions.active.keys().copied().collect()
        };
        ids.retain(|id| {
            sessions.active.get(id).is_some_and(|s| {
                username.is_none_or(|u| u == &*s.login.username)
                    && target.is_none_or(|t| t == &*s.login.slug)
            })
        });
        for id in &ids {
            sessions.remove(*id, true);
        }
        drop(sessions);
        ids.sort_unstable();
        ids.into_iter().map(|id| id.to_string()).collect()
    }
}
