use std::sync::Arc;

use uuid::Uuid;

use super::*;
use crate::config::{default_config, load_config, save_config_atomic};
use crate::keys::GatewayKeys;

async fn exchange(state: &GatewayState, request: &[u8]) -> Response {
    let mut bytes = Vec::new();
    handle(request, &mut bytes, state).await;
    let mut reader = bytes.as_slice();
    let response = read_frame(&mut reader).await.unwrap().unwrap();
    assert!(read_frame::<Response>(&mut reader).await.unwrap().is_none());
    response
}

#[test]
fn access_audit_fields_include_only_single_patterns() {
    let username = "alice".to_owned();
    assert_eq!(
        fields(&Request::ListAccess {
            username: Some(username.clone())
        }),
        ("list_access", Some("alice"), None)
    );
    assert_eq!(
        fields(&Request::GrantAccess {
            username: username.clone(),
            targets: vec!["*".into()],
            expires_at: None,
            remote_username: None,
        }),
        ("grant_access", Some("alice"), Some("*"))
    );
    assert_eq!(
        fields(&Request::RevokeAccess {
            username,
            targets: vec!["demo".into(), "prod".into()],
        }),
        ("revoke_access", Some("alice"), None)
    );
}

#[tokio::test]
async fn one_response_per_request_and_frame_and_state_errors() {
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
    let state = GatewayState::new(path, config, Arc::new(keys));
    assert_eq!(
        exchange(&state, b"{\"op\":\"status\"}\n{\"op\":\"reload\"}\n").await,
        Response::Ok {
            data: ResponseData::Status(state.status())
        }
    );
    assert!(matches!(
        exchange(&state, b"{\"op\":\"test_target\",\"slug\":\"missing\"}\n").await,
        Response::Err {
            code: ErrorCode::NotFound,
            ..
        }
    ));
    assert!(matches!(
        exchange(
            &state,
            b"{\"op\":\"grant_access\",\"username\":\"alice\",\"targets\":[]}\n"
        )
        .await,
        Response::Err {
            code: ErrorCode::InvalidInput,
            ..
        }
    ));
    let granted = exchange(&state, b"{\"op\":\"grant_access\",\"username\":\"alice\",\"targets\":[\"*\",\"demo\"],\"remote_username\":\"ops\"}\n").await;
    assert!(
        matches!(&granted, Response::Ok { data: ResponseData::Access { grants } }
        if grants.len() == 2 && grants[0].target == "*" && grants[1].remote_username.as_deref() == Some("ops"))
    );
    assert_eq!(
        exchange(&state, b"{\"op\":\"list_access\",\"username\":\"alice\"}\n").await,
        granted
    );
    assert_eq!(
        exchange(
            &state,
            b"{\"op\":\"revoke_access\",\"username\":\"alice\",\"targets\":[\"*\",\"demo\"]}\n"
        )
        .await,
        granted
    );
    assert!(state.list_users().is_empty());
    let oversized = vec![b'x'; crate::protocol::MAX_FRAME_BYTES + 1];
    for request in [b"{\n".as_slice(), b"{\"op\":\"status\"}", &oversized] {
        assert!(matches!(
            exchange(&state, request).await,
            Response::Err {
                code: ErrorCode::InvalidInput,
                ..
            }
        ));
    }
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn socket_parent_is_created_privately() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(".cache/agent-work/letmeaccess-tests")
        .join(Uuid::new_v4().to_string());
    let parent = dir.join("runtime");
    prepare_socket(&parent.join("control.sock")).await.unwrap();
    assert_eq!(fs::metadata(&parent).unwrap().mode() & 0o777, 0o700);
    fs::remove_dir_all(dir).unwrap();
}
