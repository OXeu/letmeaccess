use std::sync::Arc;

use uuid::Uuid;

use super::*;
use crate::config::{default_config, load_config, save_config_atomic};
use crate::keys::GatewayKeys;
use crate::protocol::read_frame;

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
    let mut bytes = Vec::new();
    handle(
        b"{\"op\":\"status\"}\n{\"op\":\"reload\"}\n".as_slice(),
        &mut bytes,
        &state,
    )
    .await;
    let mut reader = bytes.as_slice();
    for _ in 0..2 {
        let Some(Response::Ok {
            data: ResponseData::Status(status),
        }) = read_frame(&mut reader).await.unwrap()
        else {
            panic!("expected status")
        };
        let mut expected = state.status();
        expected.loaded_at = status.loaded_at;
        assert_eq!(status, expected);
    }
    assert!(reader.is_empty());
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

struct FailingWriter;

impl AsyncWrite for FailingWriter {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::task::Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken")))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn socket_lifecycle_and_response_edge_cases() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(".cache/agent-work/letmeaccess-tests")
        .join(Uuid::new_v4().to_string());
    let sock_dir = PathBuf::from(format!(
        "/tmp/lma-ctrl-{:016x}",
        Uuid::new_v4().as_u64_pair().0
    ));
    fs::create_dir_all(&sock_dir).unwrap();
    let sock = sock_dir.join("c.sock");
    let config_path = dir.join("gateway.yaml");
    save_config_atomic(&config_path, &default_config("127.0.0.1:2222", &sock)).unwrap();
    let config = load_config(&config_path).unwrap();
    let keys = GatewayKeys::load_or_create(&config.host_key, &config.client_key)
        .await
        .unwrap();
    let state = GatewayState::new(config_path, config, Arc::new(keys));

    let server = ControlServer::bind(sock.clone(), 0o600, state.clone())
        .await
        .unwrap();
    assert_eq!(server.socket_path(), sock.as_path());
    let identity = fs::symlink_metadata(&sock).unwrap();
    drop(server);

    fs::remove_file(&sock).unwrap();
    unlink_socket(&sock, &identity).unwrap();

    fs::write(&sock, b"regular file").unwrap();
    assert!(unlink_socket(&sock, &identity).is_err());
    assert!(prepare_socket(&sock).await.is_err());

    let mut empty_out = Vec::new();
    handle(b"".as_slice(), &mut empty_out, &state).await;
    assert!(empty_out.is_empty());

    handle(b"{\"op\":\"status\"}\n".as_slice(), FailingWriter, &state).await;

    let mut oversized_status = state.status();
    oversized_status.listen = "x".repeat(crate::protocol::MAX_FRAME_BYTES + 1);
    let mut out = Vec::new();
    let status = respond(
        &mut out,
        &Response::Ok {
            data: ResponseData::Status(oversized_status),
        },
        &mut Frame::default(),
    )
    .await
    .unwrap();
    assert_eq!(status, "response_too_large");
    let mut reader = out.as_slice();
    assert!(matches!(
        read_frame::<Response>(&mut reader).await.unwrap(),
        Some(Response::Err {
            code: ErrorCode::Internal,
            ..
        })
    ));

    fs::remove_dir_all(dir).unwrap();
    fs::remove_dir_all(sock_dir).unwrap();
}
