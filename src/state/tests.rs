use std::fs;
use std::path::Path;

use russh::keys::PublicKey;
use uuid::Uuid;

use super::*;
use crate::config::{default_config, save_config_atomic};

struct Fixture {
    dir: PathBuf,
    state: GatewayState,
    key: String,
    host: String,
}

impl Fixture {
    async fn new() -> Self {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(".cache/agent-work/letmeaccess-tests")
            .join(Uuid::new_v4().to_string());
        let path = dir.join("gateway.yaml");
        save_config_atomic(
            &path,
            &default_config("127.0.0.1:2222", Path::new("gateway.sock")),
        )
        .unwrap();
        let config = load_config(&path).unwrap();
        let keys = GatewayKeys::load_or_create(&config.host_key, &config.client_key)
            .await
            .unwrap();
        let key = keys.client_public_key.clone();
        let host = keys.server_config().keys[0]
            .public_key()
            .to_openssh()
            .unwrap();
        let state = GatewayState::new(path, config, Arc::new(keys));
        Self {
            dir,
            state,
            key,
            host,
        }
    }

    async fn authorize(&self) -> ResolvedLogin {
        let state = &self.state;
        let (key, target) = tokio::join!(
            state.add_key("alice", "工作机", &self.key, Some("work")),
            state.add_target("demo", "127.0.0.1", 22, "root", &self.host),
        );
        key.unwrap();
        target.unwrap();
        state
            .grant_access("alice", &["demo".into()], None)
            .await
            .unwrap();
        let saved = load_config(&state.config_path).unwrap();
        assert_eq!(saved.users["alice"].keys[0].id, "work");
        assert_eq!(saved.targets["demo"].port, 22);
        let public = PublicKey::from_openssh(&self.key).unwrap();
        state.resolve_login("alice:demo", &public).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.dir).unwrap();
    }
}

#[tokio::test]
async fn failed_write_and_failed_reload_preserve_access() {
    let fixture = Fixture::new().await;
    let state = &fixture.state;
    let session = state.register_session(fixture.authorize().await, None);
    let before = state.status();
    fs::write(&state.config_path, "users: [").unwrap();
    assert_eq!(
        state.reload().await.unwrap_err().code,
        ErrorCode::ConfigError
    );
    fs::remove_file(&state.config_path).unwrap();
    fs::create_dir(&state.config_path).unwrap();
    assert_eq!(
        state.remove_target("demo").await.unwrap_err().code,
        ErrorCode::ConfigError
    );
    assert_eq!(before, state.status());
    assert!(
        state
            .verify("alice", &fixture.key, Some("demo"))
            .unwrap()
            .authorized
    );
    assert!(!session.token().is_cancelled());
}

#[tokio::test]
async fn reload_checks_key_material_and_preserves_bound_endpoints() {
    let fixture = Fixture::new().await;
    let state = &fixture.state;
    let login = fixture.authorize().await;
    let session = state.register_session(login.clone(), None);
    let mut config = state.config().config.to_yaml();
    config.listen = "127.0.0.1:2223".into();
    config.socket = fixture.dir.join("new.sock");
    config.socket_mode = "0660".into();
    config.users.get_mut("alice").unwrap().keys[0].label = "新标签".into();
    save_config_atomic(&state.config_path, &config).unwrap();
    let status = state.reload().await.unwrap();
    assert_eq!(status.listen, "127.0.0.1:2222");
    assert_eq!(status.socket_mode, "0600");
    assert_eq!(
        Path::new(&status.socket_path),
        fixture.dir.join("gateway.sock")
    );
    assert_eq!(status.active_sessions, 1);
    assert!(!session.token().is_cancelled());

    config.users.get_mut("alice").unwrap().keys[0].public_key = fixture.host.clone();
    save_config_atomic(&state.config_path, &config).unwrap();
    assert_eq!(state.reload().await.unwrap().active_sessions, 0);
    assert!(session.token().is_cancelled());
    let old_key = PublicKey::from_openssh(&fixture.key).unwrap();
    let new_key = PublicKey::from_openssh(&fixture.host).unwrap();
    assert!(!state.is_authorized_key("alice:demo", &old_key));
    assert!(state.is_authorized_key("alice:demo", &new_key));
    let stale = state.register_checked(login, None, Some(&old_key));
    assert!(stale.token().is_cancelled());
    assert!(state.list_sessions().is_empty());
}

#[tokio::test]
async fn guards_and_revocations_affect_only_matching_sessions() {
    let fixture = Fixture::new().await;
    let state = &fixture.state;
    let login = fixture.authorize().await;
    let first = state.register_session(login.clone(), None);
    let second = state.register_session(login.clone(), None);
    drop(first);
    let sessions = state.list_sessions();
    assert_eq!(sessions.len(), 1);
    let id = &sessions[0].id;
    assert!(state.kick_sessions(Some("invalid"), None, None).is_empty());
    assert!(state.kick_sessions(Some(id), Some("bob"), None).is_empty());
    assert!(
        state
            .kick_sessions(Some(id), None, Some("other"))
            .is_empty()
    );
    assert!(!second.token().is_cancelled());
    let compact = Uuid::parse_str(id).unwrap().simple().to_string();
    assert_eq!(
        state.kick_sessions(Some(&compact), Some("alice"), Some("demo")),
        [sessions[0].id.clone()]
    );
    assert!(second.token().is_cancelled());
    let guard = state.register_session(login, None);
    state
        .add_target("other", "localhost", 22, "root", &fixture.host)
        .await
        .unwrap();
    let key = PublicKey::from_openssh(&fixture.key).unwrap();
    state
        .grant_access("alice", &["other".into()], None)
        .await
        .unwrap();
    let other = state.resolve_login("alice:other", &key).unwrap();
    let unaffected = state.register_session(other, None);
    state.remove_target("demo").await.unwrap();
    assert!(guard.token().is_cancelled());
    assert!(!unaffected.token().is_cancelled());
    let fingerprint = state.list_keys(None).remove(0).fingerprint;
    state.remove_key("alice", &fingerprint).await.unwrap();
    assert!(unaffected.token().is_cancelled());
    assert_eq!(state.status().active_sessions, 0);
}

#[tokio::test]
async fn checked_registration_binds_the_key_to_its_id_and_target() {
    let fixture = Fixture::new().await;
    let state = &fixture.state;
    let login = fixture.authorize().await;
    state
        .add_key("alice", "备用", &fixture.host, Some("other"))
        .await
        .unwrap();
    let work = PublicKey::from_openssh(&fixture.key).unwrap();
    let other = PublicKey::from_openssh(&fixture.host).unwrap();
    assert!(state.is_authorized_key("alice:demo", &other));
    let wrong_id = state.register_checked(login.clone(), None, Some(&other));
    assert!(wrong_id.token().is_cancelled());
    let mut changed = login.clone();
    changed.target.port += 1;
    let wrong_target = state.register_checked(changed, None, Some(&work));
    assert!(wrong_target.token().is_cancelled());
    assert!(state.list_sessions().is_empty());

    let session = state.register_checked(login, None, Some(&work));
    assert!(!session.token().is_cancelled());
    assert_eq!(state.list_sessions()[0].key_id, "work");
}

#[tokio::test]
async fn ambiguous_key_selector_does_not_remove_either_key() {
    let fixture = Fixture::new().await;
    let state = &fixture.state;
    let key = state
        .add_key("alice", "工作机", &fixture.key, None)
        .await
        .unwrap();
    state
        .add_key("alice", "备用", &fixture.host, Some(&key.fingerprint))
        .await
        .unwrap();
    let error = state
        .remove_key("alice", &key.fingerprint)
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Conflict);
    assert_eq!(state.reload().await.unwrap().key_count, 2);
    assert_eq!(state.remove_key("alice", &key.id).await.unwrap(), key);
}

#[tokio::test]
async fn login_and_verification_require_a_registered_key_and_target() {
    let fixture = Fixture::new().await;
    let state = &fixture.state;
    fixture.authorize().await;
    let public = PublicKey::from_openssh(&fixture.key).unwrap();
    for login in [
        "alice",
        "alice:",
        ":demo",
        "alice:demo:other",
        "alice:missing",
        "bob:demo",
    ] {
        assert!(state.resolve_login(login, &public).is_none());
        assert!(!state.is_authorized_key(login, &public));
    }
    let annotated = format!("{} laptop", fixture.key);
    assert!(state.is_authorized_key("alice:demo", &PublicKey::from_openssh(&annotated).unwrap()));
    assert!(
        state
            .verify("alice", &annotated, Some("demo"))
            .unwrap()
            .authorized
    );
    for (name, key, target) in [
        ("bob", &fixture.key, None),
        ("alice", &fixture.host, None),
        ("alice", &fixture.key, Some("absent")),
    ] {
        let result = state.verify(name, key, target).unwrap();
        assert!(!result.authorized);
        assert!(result.reason.is_some_and(|r| !r.is_empty()));
    }
    assert_eq!(
        state.test_target("missing").await.unwrap_err().code,
        ErrorCode::NotFound
    );
}

#[tokio::test]
async fn registered_keys_alone_cannot_access_targets() {
    let fixture = Fixture::new().await;
    let state = &fixture.state;
    let public = PublicKey::from_openssh(&fixture.key).unwrap();
    state
        .add_key("alice", "work", &fixture.key, None)
        .await
        .unwrap();
    state
        .add_target("demo", "localhost", 22, "remote", &fixture.host)
        .await
        .unwrap();
    state
        .grant_access("bob", &["*".into()], Some("ops"))
        .await
        .unwrap();
    state.reload().await.unwrap();
    assert!(!state.is_authorized_key("alice:demo", &public));
    assert!(state.resolve_login("alice:demo", &public).is_none());
    let key_only = state.verify("alice", &fixture.key, None).unwrap();
    assert!(key_only.authorized);
    assert_eq!(key_only.remote_username, None);
    for locale in [crate::i18n::Locale::En, crate::i18n::Locale::Zh] {
        crate::i18n::with_locale(locale, || {
            let denied = state.verify("alice", &fixture.key, Some("demo")).unwrap();
            assert!(!denied.authorized);
            assert_eq!(denied.remote_username, None);
            assert_eq!(
                denied.reason.as_deref(),
                Some(t(
                    "User alice is not authorized to access target demo",
                    "用户 alice 无权访问目标 demo"
                ))
            );
            let missing = state
                .verify("alice", &fixture.key, Some("missing"))
                .unwrap();
            assert_eq!(
                missing.reason,
                Some(StateError::missing_target("missing").message)
            );
        });
    }
}

#[tokio::test]
async fn grants_follow_effective_username_during_registration_and_revocation() {
    let fixture = Fixture::new().await;
    let state = &fixture.state;
    let login = fixture.authorize().await;
    let public = PublicKey::from_openssh(&fixture.key).unwrap();
    let demo = ["demo".into()];
    let wildcard = ["*".into()];
    let exact = state.register_session(login.clone(), None);
    state
        .grant_access("alice", &wildcard, Some("ops"))
        .await
        .unwrap();
    state
        .add_target("other", "localhost", 22, "default", &fixture.host)
        .await
        .unwrap();
    for (slug, username) in [("demo", "root"), ("other", "ops")] {
        let resolved = state
            .resolve_login(&format!("alice:{slug}"), &public)
            .unwrap();
        assert_eq!(resolved.remote_username, username);
        let result = state.verify("alice", &fixture.key, Some(slug)).unwrap();
        assert!(result.authorized);
        assert_eq!(result.remote_username.as_deref(), Some(username));
    }
    let other_login = state.resolve_login("alice:other", &public).unwrap();
    let other = state.register_session(other_login.clone(), None);
    assert!(!exact.token().is_cancelled());
    state
        .grant_access("alice", &demo, Some("root"))
        .await
        .unwrap();
    assert!(!exact.token().is_cancelled());
    state
        .grant_access("alice", &demo, Some("deploy"))
        .await
        .unwrap();
    assert!(exact.token().is_cancelled());
    assert!(
        state
            .register_checked(login, None, Some(&public))
            .token()
            .is_cancelled()
    );
    assert!(!other.token().is_cancelled());
    let deploy = state.resolve_login("alice:demo", &public).unwrap();
    assert_eq!(deploy.remote_username, "deploy");
    let changed = state.register_session(deploy, None);
    state.revoke_access("alice", &demo).await.unwrap();
    assert!(changed.token().is_cancelled());
    let fallback = state.resolve_login("alice:demo", &public).unwrap();
    assert_eq!(fallback.remote_username, "ops");
    let same = state.register_session(fallback, None);
    state
        .grant_access("alice", &demo, Some("ops"))
        .await
        .unwrap();
    state.revoke_access("alice", &wildcard).await.unwrap();
    assert!(!same.token().is_cancelled());
    assert!(other.token().is_cancelled());
    assert!(
        state
            .register_session(other_login, None)
            .token()
            .is_cancelled()
    );
    assert_eq!(
        state.list_sessions()[0].remote_username.as_deref(),
        Some("ops")
    );
    let mut yaml = state.config().config.to_yaml();
    yaml.users.get_mut("alice").unwrap().targets.clear();
    save_config_atomic(&state.config_path, &yaml).unwrap();
    state.reload().await.unwrap();
    assert!(same.token().is_cancelled());
    assert!(state.list_sessions().is_empty());
}

#[tokio::test]
async fn access_edits_are_atomic_and_prune_only_empty_users() {
    let fixture = Fixture::new().await;
    let state = &fixture.state;
    let demo = ["demo".into()];
    let both = ["demo".into(), "future".into()];
    assert_eq!(
        state.revoke_access("alice", &demo).await.unwrap_err().code,
        ErrorCode::NotFound
    );
    for bad in [vec![], vec!["demo".into(), "bad*".into()]] {
        assert_eq!(
            state
                .grant_access("alice", &bad, None)
                .await
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );
        assert_eq!(
            state.revoke_access("alice", &bad).await.unwrap_err().code,
            ErrorCode::InvalidInput
        );
    }
    assert_eq!(
        state
            .grant_access("alice", &demo, Some("a b"))
            .await
            .unwrap_err()
            .code,
        ErrorCode::InvalidInput
    );
    assert_eq!(
        state
            .grant_access("ab", &demo, None)
            .await
            .unwrap_err()
            .code,
        ErrorCode::InvalidInput
    );
    assert!(state.list_users().is_empty());
    let granted = state
        .grant_access("alice", &demo, Some("ops"))
        .await
        .unwrap();
    let before = fs::read(&state.config_path).unwrap();
    assert_eq!(
        state.revoke_access("alice", &both).await.unwrap_err().code,
        ErrorCode::NotFound
    );
    assert_eq!(fs::read(&state.config_path).unwrap(), before);
    assert_eq!(state.list_access(None), granted);
    let key = state
        .add_key("alice", "work", &fixture.key, None)
        .await
        .unwrap();
    state
        .add_target("demo", "localhost", 22, "root", &fixture.host)
        .await
        .unwrap();
    state.remove_target("demo").await.unwrap();
    assert_eq!(state.list_access(None), granted);
    assert_eq!(state.revoke_access("alice", &demo).await.unwrap(), granted);
    assert_eq!(state.list_keys(None), std::slice::from_ref(&key));
    let grants = state.grant_access("alice", &both, None).await.unwrap();
    state.remove_key("alice", &key.id).await.unwrap();
    let status = state.reload().await.unwrap();
    assert_eq!((status.user_count, status.key_count), (1, 0));
    assert_eq!(state.list_access(Some("alice")), grants);
    let user = &state.list_users()[0];
    assert_eq!((user.key_count, user.target_count), (0, 2));
    assert_eq!(user.targets[1].target, "future");
    assert_eq!(state.revoke_access("alice", &both).await.unwrap(), grants);
    assert_eq!(state.reload().await.unwrap().user_count, 0);
}
