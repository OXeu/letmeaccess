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
